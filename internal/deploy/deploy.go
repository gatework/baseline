// Package deploy executes reviewed baseline remediation using the netops rollout
// and journal. A journaled write denotes one whole native configuration stage.
package deploy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/gatework/netops/operator"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/lease"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/rollout"
	"github.com/gatework/netops/secret"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"
	leasefile "github.com/gatework/netops/store/lease"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/remediate"
)

// Session is a verified inventory endpoint. Apply sends a complete native
// configuration block and awaits the device's acknowledgement.
type Session interface {
	Config(ctx context.Context) (string, error)
	// PreflightStages reviews all non-empty native blocks, lock operations
	// and persistence before dispatch. No blocks means a save-only retry.
	PreflightStages(ctx context.Context, stages [][]change.Command) error
	Apply(ctx context.Context, lines []change.Command) (Ack, error)
	Save(ctx context.Context) error
}

// Ack contains only non-sensitive confirmed line counts or commit evidence.
type Ack struct {
	Accepted  int  `json:"accepted"`
	Committed bool `json:"committed,omitempty"`
}

// OpenSession authorizes the reviewed inventory identity before opening SSH.
type OpenSession struct {
	Fingerprint func(context.Context, device.Device, string) (evidence.Digest, error)
	Communities func(context.Context, device.Device, string) ([]baseline.Community, error)
	Authorize   func(device.Device) error
	Open        func(context.Context, device.Device, func(context.Context, Session) error) (error, error)
}

// Assessment checks a reviewed action against one observed configuration. A
// non-nil stage checks intermediate targets before a destructive transition.
type Assessment func(remediate.Action, *remediate.Stage) (bool, error)

// AssessFunc parses one fresh readback and evaluates the selected policy once.
type AssessFunc func(context.Context, remediate.DevicePlan, string) (Assessment, error)

// Options are operator-owned services, outside the reviewed plan.
type Options struct {
	Configure      func(*Options) error // resolves live services after the durable binding
	CheckCommunity func(context.Context, device.Device, secret.Secret) error
	LeaseDir       string
	StateDir       string
	Confirm        string
	VerifyOnly     bool
	Origin         string // original execution selected for read-only reconciliation
	Open           OpenSession
	Assess         AssessFunc
	Probe          ProbeFunc
	Resolve        ResolveFunc
}

// Report preserves netops wave and per-device receipts, plus native stage acknowledgements.
type Report struct {
	Actions    map[remediate.Status]int  `json:"action_counts"`
	Plan       string                    `json:"plan"`
	Run        string                    `json:"execution_id"`
	Origin     string                    `json:"source_execution_id,omitempty"`
	Operation  string                    `json:"operation"`
	Records    []apply.Record            `json:"records,omitempty"`
	Failure    failure.Code              `json:"failure,omitempty"`
	Status     string                    `json:"status"`
	Deployment ops.DeployReport          `json:"deployment"`
	Devices    map[string]*DeviceReceipt `json:"devices"`
}

// DeviceReceipt attaches evidence to individual native configuration stages.
type DeviceReceipt struct {
	Observed         evidence.Digest        `json:"observed,omitempty"`
	Restored         bool                   `json:"restored,omitempty"`
	Actions          map[int]*ActionReceipt `json:"actions,omitempty"`
	BusinessRequired bool                   `json:"business_required"`

	PreviousRun    string         `json:"previous_run,omitempty"`
	PreviousStages []StageReceipt `json:"previous_stages,omitempty"`
	Recovery       *RecoveryPlan  `json:"recovery,omitempty"`

	Stages           []StageReceipt `json:"stages,omitempty"`
	ConfigVerified   bool           `json:"config_verified"`
	BusinessVerified bool           `json:"business_verified"`
	Persisted        bool           `json:"persisted"`
	Problem          string         `json:"problem,omitempty"`
}

// ActionReceipt distinguishes actual business evidence from an unused port's
// configuration-only check. Keys in DeviceReceipt.Actions index the reviewed plan.
type ActionReceipt struct {
	ConfigVerified bool   `json:"config_verified"`
	Business       string `json:"business"`
}

// StageReceipt identifies an action and stage in the original reviewed plan.
type StageReceipt struct {
	ConfigVerified bool   `json:"config_verified"`
	Business       string `json:"business"`
	Action         int    `json:"action"`
	Stage          int    `json:"stage"`
	Ack            Ack    `json:"ack"`
	Verified       bool   `json:"verified"`
}

type model struct {
	Digest    evidence.Digest
	Satisfied bool
}
type stageKey struct{ action, stage int }
type operation struct {
	Manifest string
	Device   string
	steps    []stageKey
}

func (o operation) Kind() change.Kind      { return "baseline.remediate" }
func (o operation) Validate() error        { return nil }
func (o operation) Eligible(model) error   { return nil }
func (o operation) Satisfied(m model) bool { return m.Satisfied }
func (o operation) Render(model) (change.Script, error) {
	commands := make([]change.Command, len(o.steps))
	for i := range commands {
		commands[i].Text = strconv.Itoa(i)
	}
	return change.Script{Commands: commands}, nil
}

// Run validates the manifest and uses the reviewed waves and devices verbatim.
// VerifyOnly collects fresh evidence without issuing configuration or save commands.
func Run(ctx context.Context, p remediate.Plan, opt Options) (r Report, resultErr error) {
	r = Report{Plan: p.Digest, Origin: opt.Origin, Operation: "apply", Devices: make(map[string]*DeviceReceipt)}
	if err := p.Validate(); err != nil {
		return r, err
	}
	if opt.VerifyOnly {
		r.Operation = "verify"
		if opt.Origin == "" {
			return r, errors.New("deploy: verification requires an apply attempt")
		}
	} else if opt.Confirm != p.Digest {
		return r, errors.New("deploy: confirmation does not match reviewed plan")
	}
	if opt.StateDir == "" {
		return r, errors.New("deploy: missing private state directory")
	}
	if opt.Origin != "" {
		origin, err := Show(ctx, opt.StateDir, opt.Origin)
		if err != nil {
			return r, err
		}
		if !opt.VerifyOnly || origin.Plan != p.Digest || origin.Operation != "apply" {
			return r, errors.New("deploy: source execution is not an apply of this plan")
		}
	}
	files, err := store.Open(opt.StateDir)
	if err != nil {
		return r, err
	}
	j, err := journal.StartAttempt(ctx, files.Root(), p.Digest)
	if err != nil {
		return r, err
	}
	r.Run, r.Status = j.ID, "running"
	path := "runs/" + r.Run + "/report.json"
	if _, err := files.WriteJSON(ctx, path, r); err != nil {
		return r, err
	}
	defer func() {
		r.Status = "complete"
		if resultErr != nil {
			r.Status = "incomplete"
			r.Failure = failure.Primary(resultErr)
		}
		_, err := files.WriteJSON(context.WithoutCancel(ctx), path, r)
		resultErr = errors.Join(resultErr, err)
	}()
	return execute(ctx, p, opt, r, files, j)
}

func execute(ctx context.Context, p remediate.Plan, opt Options, r Report, files *store.Store, j *journal.Attempt) (Report, error) {
	r.Actions = make(map[remediate.Status]int)
	for _, d := range p.Devices {
		for _, a := range d.Actions {
			r.Actions[a.Status]++
		}
	}
	if !p.HasStages(opt.VerifyOnly) {
		if r.Actions[remediate.Blocked]+r.Actions[remediate.Manual] > 0 {
			return r, errors.New("deploy: outstanding actions have no executable or verifiable stages")
		}
		return r, nil
	}
	if opt.Configure != nil {
		if err := opt.Configure(&opt); err != nil {
			return r, err
		}
	}
	if opt.Assess == nil {
		return r, errors.New("deploy: missing assessment")
	}
	ls, err := leasefile.Open(cmp.Or(opt.LeaseDir, files.Root()))
	if err != nil {
		return r, err
	}
	dial := &batchDialer{open: opt.Open, devices: make(map[string]*stageSession)}
	req := ops.DeployRequest[model]{
		Dialer: dial, Authorize: opt.Open.Authorize,
		Leases: lease.NewManager(ls, nil), Holder: lease.Holder{Tool: "baseline", Actor: operator.ManagedActor(ctx), Purpose: r.Run},
		Read: func(ctx context.Context, s ops.Session, _ *change.Plan[model]) (model, error) {
			stage, ok := s.(*stageSession)
			if !ok {
				return model{}, errors.New("deploy: incorrect session type")
			}
			return stage.read(ctx)
		},
		Journal: func(c *change.Plan[model]) apply.Journal { return j.Execution(c.Meta().ID, c.Target().ID) },
		Mode:    apply.ModeExecute, Save: true,
	}
	if opt.VerifyOnly {
		req.Mode = apply.ModeDryRun
		req.Save = false
		req.Strategy.MaxFailures = len(p.Devices)
	}
	if err := dial.addPlans(p, opt, r, files, &req); err != nil {
		return r, err
	}
	if len(req.Plans) == 0 {
		return r, nil
	}
	if opt.Open.Authorize == nil || opt.Open.Open == nil {
		return r, errors.New("deploy: trusted inventory required")
	}
	req.Waves, err = dial.waves(p, opt, req.Plans)
	if err != nil {
		return r, err
	}
	r.Deployment, err = ops.Deploy(ctx, req)
	if err == nil && !r.Deployment.Succeeded() {
		err = errors.New("deploy: verification or deployment incomplete")
		for _, wave := range r.Deployment.Waves {
			if slices.ContainsFunc(wave.Outcomes, func(o ops.Outcome) bool {
				return o.Record.Unconfirmed || o.Record.Status == apply.StatusUncertain || slices.Contains(o.Codes, failure.CodeUnconfirmed)
			}) {
				return r, failure.Wrap(failure.CodeUnconfirmed, "deploy", err)
			}
		}
	}
	return r, err
}

// Show reads the original attempt, including the most recent device evidence
// if the process stopped before it could publish the final wave report.
func Show(ctx context.Context, root, id string) (Report, error) {
	attempt, err := journal.OpenAttempt(ctx, root, id)
	if err != nil {
		return Report{}, err
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		return Report{}, err
	}
	var r Report
	if err := files.ReadJSON(ctx, "runs/"+id+"/report.json", 0, &r); errors.Is(err, store.ErrNotFound) {
		return Report{Run: attempt.ID, Plan: attempt.Plan, Status: "incomplete"}, nil
	} else if err != nil {
		return r, err
	}
	if r.Plan != attempt.Plan || r.Run != attempt.ID {
		return r, errors.New("deploy: invalid attempt binding")
	}
	r.Records, err = attempt.Records(ctx, attempt.Plan)
	if err != nil {
		return r, err
	}
	if r.Devices == nil {
		r.Devices = make(map[string]*DeviceReceipt)
	}
	for _, rec := range r.Records {
		if rec.Identity.PlanID != attempt.Plan {
			return r, errors.New("deploy: invalid device record binding")
		}
		var d DeviceReceipt
		id := rec.Identity.Device.ID
		err := files.ReadJSON(ctx, "runs/"+r.Run+"/devices/"+store.Name(id)+".json", 0, &d)
		if err == nil {
			if r.Status == "running" || r.Devices[id] == nil {
				r.Devices[id] = &d
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return r, err
		}
	}
	return r, nil
}

type batchDialer struct {
	open    OpenSession
	devices map[string]*stageSession
}

func (b *batchDialer) CanConnect(_ context.Context, d device.Device) bool {
	return b.open.Authorize(d) == nil
}
func (b *batchDialer) Open(ctx context.Context, d device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	// Bound total lease use below the one-hour netops lease TTL.
	ctx, cancel := context.WithTimeout(ctx, 50*time.Minute)
	defer cancel()
	return b.open.Open(ctx, d, func(ctx context.Context, session Session) error {
		s := b.devices[d.ID]
		s.native = session
		return errors.Join(fn(ctx, s), s.record(ctx))
	})
}

func (b *batchDialer) addPlans(p remediate.Plan, opt Options, r Report, files *store.Store, req *ops.DeployRequest[model]) error {
	for _, d := range p.Devices {
		var steps []stageKey
		for i, a := range d.Actions {
			if a.Status != remediate.Ready && !(opt.VerifyOnly && a.Status == remediate.Manual) {
				continue
			}
			for k := range a.Stages {
				steps = append(steps, stageKey{i, k})
			}
		}
		if len(steps) == 0 {
			continue
		}
		s := &stageSession{opt: opt, d: d, steps: steps, plan: p.Digest, files: files, run: r.Run, receipt: &DeviceReceipt{Actions: make(map[int]*ActionReceipt)}}
		r.Devices[d.Device.ID] = s.receipt
		b.devices[d.Device.ID] = s
		target, err := change.NewPlan(change.Meta{ID: p.Digest, Created: time.Now().UTC()}, d.Device, model{Digest: s.baseline()},
			operation{p.Digest, d.Device.ID, steps}, func(m model) evidence.Digest { return m.Digest })
		if err != nil {
			return err
		}
		req.Plans = append(req.Plans, target)
	}
	return nil
}

func (b *batchDialer) waves(p remediate.Plan, opt Options, plans []*change.Plan[model]) ([]rollout.Wave, error) {
	if opt.VerifyOnly {
		targets := make([]device.Device, 0, len(plans))
		for _, t := range plans {
			targets = append(targets, t.Target())
		}
		return rollout.Schedule(targets, rollout.Strategy{WaveSize: 4})
	}
	var out []rollout.Wave
	for i, ids := range p.Waves {
		w := rollout.Wave{Index: i + 1}
		for _, id := range ids {
			s := b.devices[id]
			if s == nil {
				return nil, fmt.Errorf("deploy: unplanned wave member %q", id)
			}
			w.Devices = append(w.Devices, s.d.Device)
		}
		out = append(out, w)
	}
	if len(out) == 0 {
		return nil, errors.New("deploy: missing reviewed waves")
	}
	return out, nil
}
