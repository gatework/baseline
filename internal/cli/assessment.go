package cli

import (
	"context"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/store/environment"

	"github.com/gatework/baseline/report"
)

// recordAssessment binds every selected rule, including unassessed rules, to
// the member actually inspected by the check --collect invocation.
func (a *app) recordAssessment(ctx context.Context, r checkResult) error {
	if r.Collection == nil || r.Collection.ID == "" {
		return nil
	}
	var rows []environment.Finding
	for _, d := range r.Devices {
		key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
		observation := ""
		if d.Source.Digest.Valid() {
			observation = environment.ObservationID(r.Collection.ID, key, 0)
		}
		statuses := d.CheckStatuses(r.Checks)
		for _, c := range r.Checks {
			status := string(statuses[c.ID])
			if d.Error != "" {
				status = string(report.StatusError)
			}
			rows = append(rows, environment.Finding{DeviceKey: key, ObservationID: observation, Rule: string(c.ID), Severity: c.Severity.String(), Status: status})
		}
	}
	return environment.PublishAssessment(ctx, a.runtimeEnv().DataRoot(), r.Collection.Environment, r.Collection.ID, rows)
}
