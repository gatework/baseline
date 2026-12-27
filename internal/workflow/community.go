package workflow

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
)

// CheckProposedCommunity evaluates a proposed credential in memory using the current
// device policy, including when the original finding concerned only write access or ACLs.
// Disabling the audit retains the catalog's default protection for newly created credentials.
func (r *Runner) CheckProposedCommunity(ctx context.Context, d device.Device, value secret.Secret) error {
	const id assess.RuleID = "snmp.default_community"
	rule, ok := r.catalog.Lookup(id)
	if !ok || value.Empty() {
		return errors.New("workflow: missing community validation capability")
	}
	resolved, err := r.policy.ResolveFor(d, r.o.Now(), r.catalog.IDs(), []assess.RuleID{id})
	if err != nil {
		return errors.New("workflow: cannot resolve credential policy")
	}
	override := resolved.Policy.Rules[id]
	if override.Enabled != nil && !*override.Enabled {
		override = assess.RulePolicy{}
	}
	catalog, err := assess.NewCatalog(rule)
	if err != nil {
		return err
	}
	engine, err := assess.NewEngine(catalog, assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{id: override}}, assess.Options{})
	if err != nil {
		return errors.New("workflow: invalid credential policy")
	}
	model := &baseline.Posture{Device: d, SNMP: baseline.SNMP{Communities: []baseline.Community{{Name: value}}}}
	result, err := engine.Run(ctx, model, evidence.Coverage{}.With(baseline.FacetSNMP, evidence.StatusComplete))
	if err != nil {
		return err
	}
	if len(result.Rules) != 1 || result.Rules[0].State != assess.RuleRan || len(result.Findings) > 0 {
		return errors.New("workflow: proposed monitoring credential rejected by policy")
	}
	return nil
}
