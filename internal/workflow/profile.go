package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/policy"
)

// A runner can serve many operations. Cache compiled profiles only for the
// current policy resolution pass, without retaining the policy JSON as a key.
type profileCache map[evidence.Digest]*assess.Engine[*baseline.Posture]

// ValidateDevices resolves the full policy before collection creates a batch or opens a session.
func (r *Runner) ValidateDevices(ctx context.Context, targets []device.Device) error {
	known, now := r.catalog.IDs(), r.o.Now()
	profiles := make(profileCache)
	for _, d := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		resolved, err := r.policy.Resolve(d, now, known)
		if err == nil {
			_, err = r.engine(profiles, resolved.Policy, nil)
		}
		if err != nil {
			return fmt.Errorf("%w: device %s: %w", policy.ErrInvalid, d.ID, err)
		}
	}
	return nil
}

func (r *Runner) engine(profiles profileCache, p assess.Policy, excluded map[assess.RuleID]bool) (*assess.Engine[*baseline.Posture], error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("workflow: policy key: %w", err)
	}
	key := evidence.DigestOf(raw)
	if v := profiles[key]; v != nil {
		return v, nil
	}
	catalog, err := r.profileCatalog(p)
	if err != nil {
		return nil, err
	}
	engine, err := assess.NewEngine(catalog, p, assess.Options{Logger: r.o.Logger})
	if err != nil {
		return nil, err
	}
	if r.o.ValidateParams != nil {
		for _, id := range slices.Sorted(maps.Keys(p.Rules)) {
			if err := r.o.ValidateParams(string(id), p.Rules[id].Params); err != nil {
				return nil, err
			}
		}
	}
	// Each cache belongs to a single scope. Validate the entire resolved
	// policy above, then compile the selected catalog once per profile.
	// This avoids both filling each device policy with disabled rules and
	// retaining a full slice of rule outcomes per device for small queries.
	if len(excluded) > 0 {
		var selected []assess.Rule[*baseline.Posture]
		for rule := range catalog.Rules() {
			if !excluded[rule.Meta().ID] {
				selected = append(selected, rule)
			}
		}
		scoped, err := assess.NewCatalog(selected...)
		if err != nil {
			return nil, err
		}
		engine, err = assess.NewEngine(scoped, p, assess.Options{Logger: r.o.Logger, Partial: true})
		if err != nil {
			return nil, err
		}
	}
	profiles[key] = engine
	return engine, nil
}

// profileCatalog binds conditional evidence before the engine checks
// coverage. Keep the shared catalog immutable across devices and runs.
func (r *Runner) profileCatalog(p assess.Policy) (*assess.Catalog[*baseline.Posture], error) {
	var rules []assess.Rule[*baseline.Posture]
	i := -1
	for rule := range r.catalog.Rules() {
		i++
		conditional, ok := rule.(interface {
			AdditionalEvidence(policy assess.RulePolicy) []evidence.Dimension
		})
		if !ok {
			continue
		}
		m := rule.Meta()
		extra := conditional.AdditionalEvidence(p.Rules[m.ID])
		if len(extra) == 0 {
			continue
		}
		if rules == nil {
			rules = slices.Collect(r.catalog.Rules())
		}
		m.Requires = slices.Concat(m.Requires, extra)
		rules[i] = assess.NewRule(m, rule.Evaluate)
	}
	if rules == nil {
		return r.catalog, nil
	}
	return assess.NewCatalog(rules...)
}
