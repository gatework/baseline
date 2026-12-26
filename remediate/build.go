package remediate

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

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
	index, err := newPlanIndex(saved, fresh.Checks)
	if err != nil {
		return Plan{}, err
	}
	if err := validateTargets(targets, fresh.Devices, index.decl); err != nil {
		return Plan{}, err
	}
	plan := Plan{Schema: PlanSchema}
	for _, d := range fresh.Devices {
		dp, err := index.device(ctx, d, postures[d.Device.ID], targets[d.Device.ID], render)
		if err != nil {
			return Plan{}, err
		}
		plan.Devices = append(plan.Devices, dp)
	}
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

func validateTargets(targets Targets, devices []report.Device, checks map[assess.RuleID]report.Check) error {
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
	dp := DevicePlan{Device: d.Device.Clone(), Vendor: d.Vendor, SourceDigest: d.Source.Digest}
	if p != nil {
		dp.Version = p.Version
		if p.Config != nil && p.Config.RawDigest() == d.Source.Digest {
			digest, err := StateFingerprint(ctx, d.Device, p.Config)
			if err != nil {
				if ctx.Err() != nil {
					return dp, ctx.Err()
				}
				dp.Actions = []Action{{Subject: d.Device.ID, Status: Blocked, Reason: "unusable_configuration"}}
				return dp, nil
			}
			dp.StateDigest = digest
		}
	}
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
	dp.UnusedTargets, err = g.unusedTargets(targets)
	return dp, err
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
	if p == nil || p.Config == nil || p.Device.ID != d.Device.ID || p.Config.RawDigest() != d.Source.Digest {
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
