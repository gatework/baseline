package cli

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"maps"
	"slices"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	envindex "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
)

// Manual progress is a separate read model. It never changes a registration,
// a saved report, a business probe or the result of an offline recheck.
type manualProgress struct {
	Device           string    `json:"device,omitempty"`
	Registration     string    `json:"registration_id"`
	RegisteredAt     time.Time `json:"registered_at,omitzero"`
	Verification     string    `json:"verification_id,omitempty"`
	VerifiedAt       time.Time `json:"verification_at,omitzero"`
	Reason           string    `json:"reason_code"`
	Next             string    `json:"next_step"`
	Config           bool      `json:"config_verified"`
	Runtime          string    `json:"runtime"`
	RuntimeOperation string    `json:"runtime_operation,omitempty"`
	RuntimeReceipt   string    `json:"runtime_receipt_id,omitempty"`
	Manual           bool      `json:"manual,omitempty"`
	ticket           string    // Local queue label only. Never exported to JSON.
	singleFinding    bool
	runtimeKey       string
	Business         string `json:"business"`
	Persisted        bool   `json:"persisted"`
}

type progressFilter struct {
	historyOnly                              bool
	env, plan, registration, finding, ticket string
	report                                   evidence.Digest
	selected                                 map[string]device.Device
	at                                       time.Time
	current                                  func(device.Device) bool
	layout                                   nboot.Env
	standard                                 evidence.Digest
}

type progressVisitor func(device.Device, manualProgress)

func (a *app) walkProgress(ctx context.Context, f progressFilter, visit progressVisitor) bool {
	f.layout = a.runtimeEnv()
	root := f.layout.DatabaseTarget(f.env)
	if f.env == "" || root == "" {
		return false
	}
	known := a.bindProgress(ctx, &f)
	if !known {
		if !f.historyOnly || ctx.Err() != nil {
			return true
		}
		// Local historical lookup may still identify a registration. Never
		// project a current verification from an unresolvable inventory.
		f.current = func(device.Device) bool { return false }
		record := visit
		visit = func(d device.Device, p manualProgress) {
			p.block("scope_unverified", "review_plan")
			record(d, p)
		}
	}
	partial := a.walkExternal(ctx, f, visit)
	path := a.remediationStateFor(f.env)
	return f.walkPlans(ctx, root, path, visit) || partial || !known
}

func (a *app) bindProgress(ctx context.Context, f *progressFilter) bool {
	cfg, err := a.settings(ctx)
	if err != nil {
		return false
	}
	policy, err := cfg.CompiledPolicy(ctx)
	if err != nil {
		return false
	}
	f.standard = policy.Digest()
	_, env, inv, err := a.snapshotInventory(ctx)
	if err != nil || inv == nil || env != f.env {
		return false
	}
	f.current = func(reviewed device.Device) bool {
		d, ok := inv.ByAddr(reviewed.Mgmt)
		return ok && matchesReviewedDevice(cfg.Classify(d), reviewed)
	}
	return true
}

type attemptRef struct {
	run, indexedStatus string
}

type planHistory struct {
	attempts []attemptRef
	partial  bool
}

// The environment index dates observations, not registrations. Reconcile its
// lightweight references against the module journal before filtering by date.
// A missing index row must not hide either an original registration or a
// later interrupted verification. Do not expose a partial SQLite generation.
func (f progressFilter) history(ctx context.Context, root, path string) (map[string]*planHistory, bool) {
	type binding struct{ plan, id string }
	index := map[binding]string{}
	err := envindex.VisitChangeHistory(ctx, root, f.env, "baseline", f.plan, func(e envindex.ChangeEntry) error {
		index[binding{e.PlanID, e.ID}] = e.Status
		return nil
	})
	partial := err != nil && !errors.Is(err, fs.ErrNotExist)
	if err != nil {
		clear(index)
	}
	log, err := journal.OpenExisting(ctx, path)
	if err != nil {
		return nil, partial || len(index) != 0 || !errors.Is(err, fs.ErrNotExist)
	}
	defer log.Close()
	plans := map[string]*planHistory{}
	get := func(id string) *planHistory {
		if plans[id] == nil {
			plans[id] = new(planHistory)
		}
		return plans[id]
	}
	err = log.VisitAttempts(ctx, f.plan, func(plan, id string) error {
		b := binding{plan, id}
		h := get(plan)
		status, ok := index[b]
		if !ok {
			h.partial = true
		}
		h.attempts = append(h.attempts, attemptRef{id, status})
		delete(index, b)
		return nil
	})
	if err != nil {
		return nil, true
	}
	for b := range index {
		get(b.plan).partial = true
	}
	return plans, partial
}

func (f progressFilter) walkPlans(ctx context.Context, root, path string, visit progressVisitor) bool {
	plans, partial := f.history(ctx, root, path)
	for _, id := range slices.Sorted(maps.Keys(plans)) {
		if ctx.Err() != nil {
			return true
		}
		h := plans[id]
		p, err := repairfile.ByDigest(ctx, path, id)
		if err != nil || p.Environment != f.env {
			partial = true
			continue
		}
		if f.report != "" && (p.ReportDigest != f.report || !slices.Contains(p.SelectedFindings, f.finding)) {
			continue
		}
		if f.selected != nil && !slices.ContainsFunc(p.Devices, func(d remediate.DevicePlan) bool {
			_, ok := f.selected[d.Device.ID]
			return ok
		}) {
			continue
		}
		partial = partial || h.partial
		if !deploy.ManualOnly(p) {
			if slices.ContainsFunc(h.attempts, func(ref attemptRef) bool { return ref.indexedStatus == deploy.Registered }) {
				partial = true
			}
			continue
		}
		if !f.inspect(ctx, path, p, h, visit) {
			partial = true
		}
	}
	return partial
}

func (f progressFilter) inspect(ctx context.Context, path string, p remediate.Plan, history *planHistory, visit progressVisitor) bool {
	registrations, latest, valid := f.readProgressReports(ctx, path, p, history)
	origin, err := repairfile.IssuedOrigin(ctx, path, p.Digest, p.Environment)
	valid = valid && err == nil && !origin.CredentialsUnbound && origin.Standard == p.StandardDigest
	for _, r := range registrations {
		if r.Source == nil || r.Source.Channel != origin.Channel || r.Source.Issuer != origin.Issuer || r.Source.Request != origin.Request {
			valid = false
		}
	}
	complete := valid
	for _, r := range registrations {
		for _, d := range p.Devices {
			if len(d.Actions) == 0 {
				continue
			}
			current, selected := f.selected[d.Device.ID]
			if f.selected != nil && !selected {
				continue
			}
			progress := registrationProgress(p, r, latest[r.Run], d, f.standard, valid)
			if !f.current(d.Device) || selected && !matchesReviewedDevice(current, d.Device) {
				progress.block("inventory_changed", "review_plan")
			}
			if progress.Reason == "runtime_pending" {
				progress.applyClockReceipt(ctx, path, p, d, latest[r.Run], f.at, f.layout)
			}
			if progress.Reason == "receipt_unverified" {
				complete = false
			}
			if !selected {
				current = d.Device
			}
			visit(current, progress)
		}
	}
	return complete
}

func (f progressFilter) readProgressReports(ctx context.Context, path string, p remediate.Plan, history *planHistory) (registrations []deploy.Report, latest map[string]deploy.Report, valid bool) {
	valid = !history.partial
	latest = map[string]deploy.Report{}
	registered := map[string]time.Time{}
	for _, e := range history.attempts {
		r, err := deploy.Show(ctx, path, e.run)
		if err != nil || r.Plan != p.Digest || r.RecordedAt.After(f.at) {
			valid = false
			continue
		}
		if r.Status != e.indexedStatus {
			valid = false
		}
		switch r.Operation {
		case deploy.ManualRegistration:
			if !r.VerificationSource() || r.RecordedAt.IsZero() {
				valid = false
				continue
			}
			registered[r.Run] = r.RecordedAt
			if (f.registration == "" || f.registration == r.Run) && (f.ticket == "" || f.ticket == r.Ticket) {
				registrations = append(registrations, deploy.Report{Run: r.Run, RecordedAt: r.RecordedAt, Source: r.Source, Ticket: r.Ticket})
			}
		case "verify":
			if r.RecordedAt.IsZero() || r.Origin == "" {
				valid = false
				continue
			}
			prev := latest[r.Origin]
			if prev.Run != "" && prev.RecordedAt.Equal(r.RecordedAt) {
				valid = false
			}
			if r.RecordedAt.After(prev.RecordedAt) {
				latest[r.Origin] = r
			}
		default:
			valid = false
		}
	}
	return registrations, latest, valid && validVerificationOrigins(registered, latest)
}

func validVerificationOrigins(registered map[string]time.Time, latest map[string]deploy.Report) bool {
	for origin, r := range latest {
		if at, ok := registered[origin]; !ok || !r.RecordedAt.After(at) {
			return false
		}
	}
	return true
}

func (v *manualProgress) block(reason, next string) {
	v.Reason, v.Next = reason, next
}

func registrationProgress(plan remediate.Plan, r, check deploy.Report, d remediate.DevicePlan, standard evidence.Digest, valid bool) manualProgress {
	v := manualProgress{Registration: r.Run, ticket: r.Ticket, RegisteredAt: r.RecordedAt, Reason: "awaiting_verification", Next: "verify_change", Business: "not_verified", Runtime: "not_applicable"}
	// An NTP business probe is independent of a paired runtime observation.
	// Only a separate, bound clock receipt can satisfy that requirement.
	for _, action := range d.Actions {
		if slices.ContainsFunc(action.Stages, func(s remediate.Stage) bool { return s.Verify == "ntp_sync" }) {
			v.Runtime, v.RuntimeOperation = "not_verified", "netops.clock.check"
			v.runtimeKey = cache.DeviceKey(d.Device, d.Device.Labels["view"])
			break
		}
	}
	switch {
	case !valid || r.RecordedAt.IsZero() || r.Source == nil || r.Source.Standard != plan.StandardDigest || !plan.StandardDigest.Valid():
		v.block("receipt_unverified", "review_plan")
	case plan.StandardDigest != standard:
		v.block("policy_changed", "review_plan")
	case check.Run == "":
	case check.Operation != "verify" || check.Origin != r.Run || check.Plan != plan.Digest || !check.RecordedAt.After(r.RecordedAt):
		v.block("receipt_unverified", "review_plan")
	default:
		v.assess(check, d)
	}
	return v
}

func (v *manualProgress) assess(check deploy.Report, d remediate.DevicePlan) {
	v.Verification, v.VerifiedAt = check.Run, check.RecordedAt
	receipt := check.Devices[d.Device.ID]
	if receipt == nil || !receipt.ConfigVerified {
		v.block("configuration_pending", "verify_change")
		return
	}
	v.Config = receipt.ConfigVerified
	v.Persisted = receipt.Persisted
	required := false
	for _, action := range d.Actions {
		if slices.ContainsFunc(action.Stages, func(s remediate.Stage) bool { return s.Verify != "config_only" }) {
			required = true
		}
	}
	switch {
	case !required && !receipt.BusinessRequired:
		v.Business = "not_applicable"
	case required && receipt.BusinessRequired && receipt.BusinessVerified:
		v.Business = "verified"
	default:
		v.block("business_pending", "verify_service")
		return
	}
	switch {
	case !v.Persisted:
		v.block("persistence_pending", "verify_persistence")
	case check.Status != "complete":
		v.block("verification_incomplete", "verify_change")
	case v.Runtime == "not_verified":
		v.block("runtime_pending", "verify_runtime")
	default:
		v.block("verified", "none")
	}
}

func (a *app) issueProgress(ctx context.Context, r *issueResult, d device.Device) {
	if !a.localStandards() || !r.Digest.Valid() {
		return
	}
	v := r.Verification
	f := progressFilter{env: r.Environment, report: r.Digest, finding: v.Finding, at: a.env.Now(), selected: map[string]device.Device{d.ID: d}}
	v.TrackingPartial = a.walkProgress(ctx, f, func(_ device.Device, p manualProgress) {
		v.Registrations = append(v.Registrations, p)
	})
	slices.SortFunc(v.Registrations, func(a, b manualProgress) int {
		return cmp.Or(b.RegisteredAt.Compare(a.RegisteredAt), cmp.Compare(a.Registration, b.Registration))
	})
}
