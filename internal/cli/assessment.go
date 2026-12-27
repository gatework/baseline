package cli

import (
	"context"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/store/environment"
)

// recordAssessment binds every selected rule, including unassessed rules, to
// the member actually inspected by the check --collect invocation.
func (a *app) recordAssessment(ctx context.Context, r checkResult) error {
	if r.Collection == nil || r.Collection.ID == "" || r.PolicyBasis == policyTrial || r.PolicyDigest != "" {
		return nil
	}
	root := a.runtimeEnv().DatabaseTarget(r.Collection.Environment)
	objects, err := r.Outcomes(r.Collection.ID)
	if err != nil {
		return err
	}
	return environment.PublishEvaluation(ctx, root, r.Collection.Environment, r.Collection.ID, assessmentRows(r), objects)
}

func assessmentRows(r checkResult) []environment.Finding {
	var rows []environment.Finding
	for _, d := range r.Devices {
		key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
		observation := ""
		if d.Source.Digest.Valid() {
			observation = environment.ObservationID(r.Collection.ID, key, 0)
		}
		statuses := d.CheckStatuses(r.Checks)
		for _, c := range r.Checks {
			rows = append(rows, environment.Finding{
				DeviceKey: key, ObservationID: observation, Rule: string(c.ID),
				Severity: c.EffectiveSeverity(d).String(), Status: string(statuses[c.ID]),
			})
		}
	}
	return rows
}
