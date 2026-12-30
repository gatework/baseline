// Package deploy executes reviewed baseline remediation using the netops rollout
// and journal. A write denotes one native stage or an explicit save-only retry.
package deploy

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/governance"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"
	leasefile "github.com/gatework/netops/v2/store/lease"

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
	ops.ReviewedSaver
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

// DefaultMaxDevices limits a single reviewed execution across all waves.
const DefaultMaxDevices = 16

// Options are operator-owned services, outside the reviewed plan.
type Options struct {
	Actor          string
	Ticket         string
	Policy         governance.Policy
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

// Run validates the manifest and uses the reviewed waves and devices verbatim.
// VerifyOnly collects fresh evidence without issuing configuration or save commands.
func Run(ctx context.Context, p remediate.Plan, opt Options) (Report, error) {
	r := Report{Actor: cmp.Or(operator.ManagedActor(ctx), opt.Actor), Ticket: opt.Ticket, Plan: p.Digest, Origin: opt.Origin, Operation: "apply", Devices: make(map[string]*DeviceReceipt)}
	if opt.VerifyOnly {
		r.Operation = "verify"
	}
	if err := p.Validate(); err != nil {
		return r, err
	}
	if opt.VerifyOnly {
		if opt.Origin == "" {
			return r, errors.New("deploy: verification requires an apply attempt or manual registration")
		}
	} else if p.Schema != remediate.PlanSchema || p.SavePolicy != 1 {
		return r, errors.New("deploy: historical plan is read-only; regenerate for deployment")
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
		if !opt.VerifyOnly || origin.Plan != p.Digest || !origin.VerificationSource() || (origin.Operation == ManualRegistration && !ManualOnly(p)) {
			return r, errors.New("deploy: source execution does not belong to this plan")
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
	defer j.Close()
	r.Run, r.Status = j.ID, "running"
	r.initialize(p)
	path := reportPath(files.Root(), r.Run)
	if _, err := files.WriteJSONLimit(ctx, path, r, store.DefaultLimit); err != nil {
		r.Status, r.Failure = "incomplete", failure.CodeStorage
		return r, failure.Wrap(failure.CodeStorage, "deploy: start report", err)
	}
	r, err = execute(ctx, p, opt, r, files, j)
	if err == nil && r.outstanding() {
		err = failure.New(failure.CodeIncomplete, "deploy: plan has unresolved actions")
	}
	return finishReport(ctx, path, r, err, func(ctx context.Context, path string, value any) (store.Receipt, error) {
		return files.WriteJSONLimit(ctx, path, value, store.DefaultLimit)
	})
}

func execute(ctx context.Context, p remediate.Plan, opt Options, r Report, files *store.Store, j *journal.Attempt) (Report, error) {
	if !p.HasStages(opt.VerifyOnly) {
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
		Dialer: dial, Authorize: opt.Open.Authorize, Reauthorize: opt.Open.Authorize,
		Leases: lease.NewManager(ls, nil), Holder: lease.Holder{Tool: "baseline", Actor: r.Actor, Purpose: r.Run},
		Read: func(ctx context.Context, s ops.Session, _ *change.Plan[model]) (model, error) {
			stage, ok := s.(*stageSession)
			if !ok {
				return model{}, errors.New("deploy: incorrect session type")
			}
			return stage.read(ctx)
		},
		Journal: func(c *change.Plan[model]) apply.Journal {
			id := c.Target().ID
			return deviceJournal{sink: j.Execution(c.Meta().ID, id), session: dial.devices[id]}
		},
		Mode: apply.ModeExecute, Save: true,
	}
	if opt.VerifyOnly {
		req.Mode = apply.ModeDryRun
		req.Save = false
		req.Strategy.MaxFailures = len(p.Devices)
	} else {
		// Cap the complete operation, independent of the requested wave sizes.
		policy := opt.Policy
		if policy.MaxDevices == nil {
			policy.MaxDevices = map[governance.Class]int{governance.ClassNormal: DefaultMaxDevices}
		}
		if policy.MaxDevices[governance.ClassNormal] <= 0 {
			return r, errors.New("deploy: positive device limit required")
		}
		req.Governance = &ops.Governance{Request: governance.Request{Class: governance.ClassNormal, Ticket: opt.Ticket}, Policy: policy}
	}
	if err := dial.addPlans(ctx, p, opt, r, files, &req); err != nil {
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
	if !r.Deployment.Succeeded() {
		if err == nil {
			err = failure.New(failure.CodeIncomplete, "deploy: verification or deployment incomplete")
		}
		for _, wave := range r.Deployment.Waves {
			if slices.ContainsFunc(wave.Outcomes, func(o ops.Outcome) bool {
				return o.Record.Unconfirmed || o.Record.Status == apply.StatusUncertain || o.Record.Failure == failure.CodeUnconfirmed || slices.Contains(o.Codes, failure.CodeUnconfirmed)
			}) {
				return r, failure.Wrap(failure.CodeUnconfirmed, "deploy", err)
			}
		}
	}
	return r, err
}
