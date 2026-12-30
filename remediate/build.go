package remediate

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

// PolicyFingerprint binds the effective definitions, defaults, overrides and applied layers
// for a selection of checks. It excludes device observations, timestamps and check outcomes.
func PolicyFingerprint(d report.Device, checks []report.Check) (evidence.Digest, error) {
	h := evidence.NewHasher("baseline/remediation/policy/v1").Strings("layers", d.Layers)
	cs := slices.Clone(checks)
	slices.SortFunc(cs, func(a, b report.Check) int { return cmp.Compare(a.ID, b.ID) })
	for _, c := range cs {
		enabled, sev, params := c.Effective(d)
		b, err := json.Marshal(params)
		if err != nil {
			return "", err
		}
		h.String("rule", string(c.ID)).Bool("enabled", enabled).String("enabled_by", d.EnabledBy[c.ID]).Int("severity", int64(sev)).String("params", string(b))
		if c.Definition.Valid() {
			h.String("definition", string(c.Definition))
		}
		for _, dim := range c.Requires {
			h.String("requires", string(dim))
		}
	}
	return h.Sum(), nil
}

// Build matches a saved report against the newly checked selection and freshly extracted
// configurations. A nil saved report uses the fresh report as the evidence index.
func Build(saved *report.Report, fresh report.Report, postures map[string]*baseline.Posture, render Renderer, overrides ...Targets) (Plan, error) {
	return BuildContext(context.Background(), saved, fresh, postures, render, overrides...)
}

// BuildContext plans the fresh selection, allowing cancellation during archive normalization.
func BuildContext(ctx context.Context, saved *report.Report, fresh report.Report, postures map[string]*baseline.Posture, render Renderer, overrides ...Targets) (Plan, error) {
	if len(overrides) > 1 || len(fresh.Checks) == 0 {
		return Plan{}, fmt.Errorf("%w: invalid planning input", ErrInvalid)
	}
	var targets Targets
	if len(overrides) == 1 {
		targets = overrides[0]
	}
	return BuildStream(ctx, saved, targets, render, func(visit func(report.Device, *baseline.Posture, []report.Check) error) error {
		for _, d := range fresh.Devices {
			if err := visit(d, postures[d.Device.ID], fresh.Checks); err != nil {
				return err
			}
		}
		return nil
	})
}

// BuildStream consumes one checked device and its corresponding model per
// callback. The producer must use one common check declaration, propagate
// callback errors and join all workers before returning. Only device plans
// survive the callback. The renderer may be called concurrently.
func BuildStream(ctx context.Context, saved *report.Report, targets Targets, render Renderer, review func(visit func(report.Device, *baseline.Posture, []report.Check) error) error) (Plan, error) {
	var (
		once     sync.Once
		index    planIndex
		indexErr error
		mu       sync.Mutex
	)
	plan := Plan{Schema: PlanSchema}
	if review == nil {
		return Plan{}, fmt.Errorf("%w: missing assessment", ErrInvalid)
	}
	err := review(func(d report.Device, p *baseline.Posture, checks []report.Check) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		once.Do(func() { index, indexErr = newPlanIndex(saved, checks) })
		if indexErr != nil {
			return indexErr
		}
		if len(checks) == 0 || !reflect.DeepEqual(index.checks, checks) {
			return fmt.Errorf("%w: missing or inconsistent checks", ErrInvalid)
		}
		dp, err := index.device(ctx, d, p, targets[d.Device.ID], render)
		if err != nil {
			return err
		}
		mu.Lock()
		plan.Devices = append(plan.Devices, dp)
		if d.Source.BatchID != "" {
			plan.Collections = append(plan.Collections, d.Source.BatchID)
		}
		plan.Collections = append(plan.Collections, d.PeerCollections...)
		mu.Unlock()
		return nil
	})
	if err != nil {
		return Plan{}, err
	}
	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	if len(plan.Devices) == 0 {
		return Plan{}, fmt.Errorf("%w: empty assessment", ErrInvalid)
	}
	if err := validateTargets(targets, plan.Devices, index.decl); err != nil {
		return Plan{}, err
	}
	slices.Sort(plan.Collections)
	plan.Collections = slices.Compact(plan.Collections)
	slices.SortFunc(plan.Devices, func(a, b DevicePlan) int { return cmp.Compare(a.Device.ID, b.Device.ID) })
	waves, err := schedule(plan.Devices)
	if err != nil {
		return Plan{}, err
	}
	plan.Waves = waves
	plan.Digest, err = plan.checksum()
	if err != nil {
		return Plan{}, err
	}
	return plan, plan.Validate()
}

func validateTargets(targets Targets, devices []DevicePlan, checks map[assess.RuleID]report.Check) error {
	selected := make(map[string]bool, len(devices))
	for _, d := range devices {
		selected[d.Device.ID] = true
	}
	for id, rules := range targets {
		if !selected[id] {
			return fmt.Errorf("%w: target device is outside selected inventory", ErrInvalid)
		}
		for rule, t := range rules {
			if _, ok := checks[rule]; !ok {
				return fmt.Errorf("%w: target rule is outside selected checks", ErrInvalid)
			}
			if err := t.validate(); err != nil {
				return err
			}
		}
	}
	return nil
}

// planIndex binds the fresh scope to the independent, previously saved evidence.
type planIndex struct {
	checks      []report.Check
	decl        map[assess.RuleID]report.Check
	original    map[string]report.Device
	savedChecks []report.Check
}

func newPlanIndex(saved *report.Report, checks []report.Check) (planIndex, error) {
	x := planIndex{checks: checks, decl: make(map[assess.RuleID]report.Check, len(checks))}
	for _, c := range checks {
		if _, ok := x.decl[c.ID]; ok {
			return x, fmt.Errorf("%w: duplicate rule", ErrInvalid)
		}
		x.decl[c.ID] = c
	}
	if saved != nil {
		if saved.PolicyBasis == "trial" || saved.PolicyDigest != "" {
			return x, fmt.Errorf("%w: trial report cannot authorize remediation", ErrInvalid)
		}
		x.original = make(map[string]report.Device, len(saved.Devices))
		for _, d := range saved.Devices {
			if _, ok := x.original[d.Device.ID]; ok {
				return x, fmt.Errorf("%w: ambiguous report identity", ErrInvalid)
			}
			x.original[d.Device.ID] = d
		}
		for _, c := range saved.Checks {
			if _, ok := x.decl[c.ID]; ok {
				x.savedChecks = append(x.savedChecks, c)
			}
		}
	}
	return x, nil
}

func (x planIndex) device(ctx context.Context, d report.Device, p *baseline.Posture, targets map[assess.RuleID]Target, render Renderer) (DevicePlan, error) {
	dp := DevicePlan{Device: d.Device.Clone(), Vendor: d.Vendor, SourceDigest: d.Source.Digest, SourceEnvironment: d.Source.Environment,
		SourceTimeBasis: report.ParseTimeBasis(string(d.Source.TimeBasis)), SourceOrigin: d.Source.Origin, SourceIdentity: d.Source.Identity, CapturedAt: d.Source.CapturedAt, Snapshot: d.Source.Snapshot}
	for _, c := range x.checks {
		dp.Checks = append(dp.Checks, c.ID)
	}
	digest, err := PolicyFingerprint(d, x.checks)
	if err != nil {
		return dp, err
	}
	dp.PolicyDigest = digest
	reason, err := x.unavailable(d, p, digest)
	if err != nil {
		return dp, err
	}
	if reason != "" {
		dp.Actions = []Action{{Subject: d.Device.ID, Status: Blocked, Reason: reason}}
		return dp, nil
	}
	// Only a bound model can supply the version and configuration state
	// used during review and readback.
	dp.Version = p.Version
	dp.StateDigest, err = StateFingerprint(ctx, d.Device, p.Config)
	if err != nil {
		if ctx.Err() != nil {
			return dp, ctx.Err()
		}
		dp.Actions = []Action{{Subject: d.Device.ID, Status: Blocked, Reason: "unusable_configuration"}}
		return dp, nil
	}

	dp.Targets = map[assess.RuleID]Target{}
	for id, t := range targets {
		if _, ok := x.decl[id]; ok {
			dp.Targets[id] = t
		}
	}
	g := groupBuilder{device: d, posture: p, checks: x.decl, targets: dp.Targets, groups: map[groupKey]*group{}}
	if x.original != nil {
		g.saved = map[string]bool{}
		for _, r := range x.original[d.Device.ID].Results {
			if r.Open() {
				g.saved[findingKey(r.Finding)] = true
			}
		}
	}
	dp.Actions = g.actions(render)
	if !d.Source.VerifiedForClosure() || d.Source.Identity != cache.IdentityMatched {
		requireSourceReview(dp.Actions)
	}
	dp.UnusedTargets, err = g.unusedTargets(targets)
	return dp, err
}

// Keep scripts for review while excluding them from executable waves.
func requireSourceReview(actions []Action) {
	for i := range actions {
		a := &actions[i]
		if a.Status == Ready {
			a.Status, a.Reason, a.Qualification = Manual, "source_identity_unverified", ""
		}
	}
}

func (b *groupBuilder) unusedTargets(targets map[assess.RuleID]Target) (int, error) {
	unused := 0
	for rule, t := range targets {
		found := b.subjects(rule)
		if len(found) == 0 {
			unused += max(1, len(t.Subjects))
			continue
		}
		for key := range t.Subjects {
			if !found[key] {
				return 0, fmt.Errorf("%w: subject override does not identify a reviewed finding for %s", ErrInvalid, rule)
			}
		}
	}
	return unused, nil
}

func (x planIndex) unavailable(d report.Device, p *baseline.Posture, digest evidence.Digest) (string, error) {
	if d.Error != "" || !usableSource(d.Source) {
		return "backup_unavailable", nil
	}
	if p == nil || p.Config == nil || !sameDevice(p.Device, d.Device) || p.Config.RawDigest() != d.Source.Digest {
		return "source_model_mismatch", nil
	}
	if x.original == nil {
		return "", nil
	}
	old, found := x.original[d.Device.ID]
	switch {
	case !found:
		return "absent_from_report", nil
	case old.Source.Environment != d.Source.Environment || !usableSource(old.Source) || old.Source.Digest != d.Source.Digest || old.Error != "" || old.Vendor != d.Vendor || !sameDevice(old.Device, d.Device):
		return "report_source_mismatch", nil
	case len(x.savedChecks) != len(x.checks):
		return "report_check_scope_mismatch", nil
	}
	previous, err := PolicyFingerprint(old, x.savedChecks)
	if err != nil {
		return "", err
	}
	if previous != digest {
		return "report_policy_mismatch", nil
	}
	return "", nil
}

func sameDevice(a, b device.Device) bool {
	if !maps.Equal(a.Labels, b.Labels) {
		return false
	}
	a.Labels, b.Labels = nil, nil
	return reflect.DeepEqual(a, b)
}
