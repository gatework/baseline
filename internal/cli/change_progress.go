package cli

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"slices"
	"time"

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
	runtimeKey       string
	Business         string `json:"business"`
	Persisted        bool   `json:"persisted"`
}

type progressFilter struct {
	env, plan, registration, finding string
	report                           evidence.Digest
	selected                         map[string]device.Device
	at                               time.Time
	current                          func(device.Device) bool
	log                              *journal.Journal
}

type progressVisitor func(device.Device, manualProgress)

// Cap automatic queries. A truncated or inconsistent read is never shown as
// complete. A specific plan can always be queried via change --show.
const historyLimit = 256

func (a *app) walkProgress(ctx context.Context, f progressFilter, visit progressVisitor) (partial bool) {
	layout := a.runtimeEnv()
	root := layout.DatabaseTarget(f.env)
	if f.env == "" || root == "" {
		return false
	}
	entries, err := envindex.ChangeHistory(ctx, root, f.env, "baseline", f.plan, historyLimit+1)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	if len(entries) == 0 {
		return false
	}
	if len(entries) > historyLimit {
		partial = true
		entries = entries[:historyLimit]
	}
	cfg, err := a.settings(ctx)
	if err != nil {
		return true
	}
	policy, err := cfg.CompiledPolicy(ctx)
	if err != nil {
		return true
	}
	_, env, inv, err := a.snapshotInventory(ctx)
	if err != nil || inv == nil || env != f.env {
		return true
	}
	f.current = func(reviewed device.Device) bool {
		d, ok := inv.ByAddr(reviewed.Mgmt)
		return ok && matchesReviewedDevice(cfg.Classify(d), reviewed)
	}
	path := a.remediationStateFor(f.env)
	f.log, err = journal.OpenExisting(ctx, path)
	if err != nil {
		return true
	}
	defer f.log.Close()
	return f.walkPlans(ctx, path, policy.Digest(), entries, visit) || partial
}

func (f progressFilter) walkPlans(ctx context.Context, path string, standard evidence.Digest, entries []envindex.ChangeEntry, visit progressVisitor) (partial bool) {
	byPlan := make(map[string][]envindex.ChangeEntry)
	var ids []string
	for _, e := range entries {
		if _, ok := byPlan[e.PlanID]; !ok {
			ids = append(ids, e.PlanID)
		}
		byPlan[e.PlanID] = append(byPlan[e.PlanID], e)
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return true
		}
		rows := byPlan[id]
		if !slices.ContainsFunc(rows, func(e envindex.ChangeEntry) bool { return e.Status == deploy.Registered }) {
			continue
		}
		p, err := repairfile.ByDigest(ctx, path, id)
		if err != nil || p.Environment != f.env || !deploy.ManualOnly(p) {
			partial = true
			continue
		}
		if f.report != "" && (p.ReportDigest != f.report || !slices.Contains(p.SelectedFindings, f.finding)) {
			continue
		}
		if !f.inspect(ctx, path, p, standard, rows, visit) {
			partial = true
		}
	}
	return partial
}

func (f progressFilter) inspect(ctx context.Context, path string, p remediate.Plan, standard evidence.Digest, entries []envindex.ChangeEntry, visit progressVisitor) bool {
	registrations, latest, valid := f.readProgressReports(ctx, path, p, entries)
	origin, err := repairfile.IssuedOrigin(ctx, path, p.Digest, p.Environment)
	valid = valid && err == nil && !origin.CredentialsUnbound && origin.Standard == p.StandardDigest
	for _, r := range registrations {
		if r.Source == nil || r.Source.Channel != origin.Channel || r.Source.Issuer != origin.Issuer || r.Source.Request != origin.Request {
			valid = false
		}
	}
	for _, r := range registrations {
		for _, d := range p.Devices {
			if len(d.Actions) == 0 {
				continue
			}
			current, selected := f.selected[d.Device.ID]
			if f.selected != nil && !selected {
				continue
			}
			progress := registrationProgress(p, r, latest[r.Run], d, standard, valid)
			if !f.current(d.Device) || selected && !matchesReviewedDevice(current, d.Device) {
				progress.block("inventory_changed", "review_plan")
			}
			if !selected {
				current = d.Device
			}
			visit(current, progress)
		}
	}
	return valid
}

func (f progressFilter) readProgressReports(ctx context.Context, path string, p remediate.Plan, entries []envindex.ChangeEntry) (registrations []deploy.Report, latest map[string]deploy.Report, valid bool) {
	count, err := f.log.AttemptCount(ctx, p.Digest)
	// A later interrupted verification may be absent from the secondary index.
	valid = err == nil && count == len(entries)
	latest = map[string]deploy.Report{}
	for _, e := range entries {
		r, err := deploy.Show(ctx, path, e.ID)
		if err != nil || r.Plan != p.Digest || r.Status != e.Status || r.RecordedAt.After(f.at) {
			valid = false
			continue
		}
		switch r.Operation {
		case deploy.ManualRegistration:
			if !r.VerificationSource() || r.RecordedAt.IsZero() {
				valid = false
				continue
			}
			if f.registration == "" || f.registration == r.Run {
				registrations = append(registrations, r)
			}
		case "verify":
			if r.RecordedAt.IsZero() {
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
		}
	}
	return registrations, latest, valid
}

func (v *manualProgress) block(reason, next string) {
	v.Reason, v.Next = reason, next
}

func registrationProgress(plan remediate.Plan, r, check deploy.Report, d remediate.DevicePlan, standard evidence.Digest, valid bool) manualProgress {
	v := manualProgress{Registration: r.Run, RegisteredAt: r.RecordedAt, Reason: "awaiting_verification", Next: "verify_change", Business: "not_verified", Runtime: "not_applicable"}
	// An NTP business probe is independent of a paired runtime observation.
	// The clock inspector currently produces an interactive result only.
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
