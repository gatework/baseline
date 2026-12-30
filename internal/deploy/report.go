package deploy

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/baseline/remediate"
)

// Report preserves netops wave and per-device receipts, plus native stage acknowledgements.
type Report struct {
	RecordedAt time.Time                 `json:"recorded_at,omitzero"`
	Source     *ManualSource             `json:"publication_origin,omitempty"`
	Ticket     string                    `json:"ticket,omitempty"`
	Actor      string                    `json:"actor,omitempty"`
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
	SaveOnly         bool                   `json:"save_only,omitempty"`
	SaveAttempted    bool                   `json:"save_attempted,omitempty"`
	SaveAcknowledged bool                   `json:"save_acknowledged,omitempty"`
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
	Status         string `json:"status"`
	ConfigVerified bool   `json:"config_verified"`
	Business       string `json:"business"`
}

// StageReceipt identifies an action and stage in the original reviewed plan.
type StageReceipt struct {
	Observed       evidence.Digest `json:"observed,omitempty"`
	ConfigVerified bool            `json:"config_verified"`
	Business       string          `json:"business"`
	Action         int             `json:"action"`
	Stage          int             `json:"stage"`
	Ack            Ack             `json:"ack"`
	Verified       bool            `json:"verified"`
}

// The plan's immutable status (action_counts) and the attempt's disposition
// answer different questions. Include even items outside the scheduled waves.
func (r *Report) initialize(p remediate.Plan) {
	r.Actions = make(map[remediate.Status]int)
	for _, d := range p.Devices {
		if len(d.Actions) == 0 {
			continue
		}
		dr := &DeviceReceipt{Actions: make(map[int]*ActionReceipt, len(d.Actions))}
		for i, a := range d.Actions {
			r.Actions[a.Status]++
			status := string(a.Status)
			if a.Status == remediate.Ready {
				status = "pending"
			}
			dr.Actions[i] = &ActionReceipt{Status: status, Business: "not_checked"}
		}
		r.Devices[d.Device.ID] = dr
	}
}

func (r *Report) outstanding() bool {
	for _, d := range r.Devices {
		for _, a := range d.Actions {
			if a.Status != "verified" && a.Status != string(remediate.NotApplicable) {
				return true
			}
		}
	}
	return false
}

func (d *DeviceReceipt) markVerified() {
	for _, a := range d.Actions {
		if a.ConfigVerified && (a.Business == "verified" || a.Business == "not_applicable") {
			a.Status = "verified"
		}
	}
}

func reportPath(root, id string) string {
	return filepath.Join(store.AttemptDir(root, "baseline", id, "runs"), "report.json")
}

func deviceReceiptPath(root, id, device string) string {
	return filepath.Join(store.AttemptDir(root, "baseline", id, "runs"), "devices", store.Name(device)+".json")
}

func finishReport(ctx context.Context, path string, r Report, runErr error, write func(ctx context.Context, path string, value any) (store.Receipt, error)) (Report, error) {
	r.RecordedAt = time.Now().UTC()
	r.Status = "complete"
	if r.Operation == ManualRegistration {
		r.Status = Registered
	}
	if runErr != nil {
		r.Status, r.Failure = "incomplete", failure.Primary(runErr)
	}
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	receipt, err := write(persist, path, r)
	if err == nil && receipt.Durable {
		return r, runErr
	}
	r.Status, r.Failure = "incomplete", failure.CodeStorage
	reason := "report_replace_failed"
	if receipt.Committed {
		// The replacement may already be visible despite a failed directory
		// sync. Correct that copy once, without repeating any device work.
		reason = "report_sync_failed"
		_, correctionErr := write(persist, path, r)
		err = errors.Join(err, correctionErr)
	}
	return r, errors.Join(failure.Wrap(failure.CodeStorage, "deploy: finish report", err).Because(reason), runErr)
}

// Show reads the original attempt, including the most recent device evidence
// if the process stopped before it could publish the final wave report.
func Show(ctx context.Context, root, id string) (Report, error) {
	attempt, err := journal.OpenAttempt(ctx, root, id)
	if err != nil {
		return Report{}, err
	}
	defer attempt.Close()
	files, err := store.OpenExisting(root)
	if err != nil {
		return Report{}, err
	}
	var r Report
	if err := files.ReadJSON(ctx, reportPath(files.Root(), id), 0, &r); errors.Is(err, store.ErrNotFound) {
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
		err := files.ReadJSON(ctx, deviceReceiptPath(files.Root(), r.Run, id), 0, &d)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return r, err
		}
		// A complete summary must agree with the independently saved device
		// receipt. An interrupted run can still display the latest evidence.
		if r.Status == "complete" && (err != nil || !reflect.DeepEqual(r.Devices[id], &d)) {
			r.Status, r.Failure = "incomplete", failure.CodeUnconfirmed
		}
		if err == nil && (r.Status == "running" || r.Devices[id] == nil) {
			r.Devices[id] = &d
		}
	}
	if r.Status == "complete" && !r.confirmed() {
		r.Status, r.Failure = "incomplete", failure.CodeUnconfirmed
	}
	return r, nil
}

// A summary cannot attest to an execution whose journal is missing or
// contradicts it. This also covers older attempts without per-action statuses.
func (r *Report) confirmed() bool {
	want := r.Actions[remediate.Ready] + r.Actions[remediate.Manual]
	if r.Actions[remediate.Blocked] != 0 || r.Failure != "" || (want != 0 && !r.Deployment.Succeeded()) {
		return false
	}
	seen := make(map[string]bool, len(r.Records))
	for _, rec := range r.Records {
		id := rec.Identity.Device.ID
		d := r.Devices[id]
		if d == nil || seen[id] || rec.Unconfirmed || !rec.Status.Success() || !d.ConfigVerified ||
			!d.Persisted || (d.BusinessRequired && !d.BusinessVerified) {
			return false
		}
		seen[id] = true
		for _, a := range d.Actions {
			if a == nil {
				return false
			}
			if a.Status == string(remediate.NotApplicable) {
				continue
			}
			if (a.Status != "" && a.Status != "verified") || !a.ConfigVerified ||
				(a.Business != "verified" && a.Business != "not_applicable") {
				return false
			}
			want--
		}
	}
	return want == 0
}
