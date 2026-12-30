package report

import (
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

// PatrolRef binds a drill-down to one assessed object in an immutable collection.
// It is a comparison guard, never authority to read a report or close a finding.
func PatrolRef(env, batch string, o assess.Observation) string {
	if batch == "" || o.DeviceKey == "" || o.Subject == "" || o.Policy == "" ||
		o.ObservedAt.IsZero() || o.ObservationID != evidence.ObservationID(batch, o.DeviceKey, 0) {
		return ""
	}
	return string(evidence.NewHasher("baseline/patrol/v1").
		String("environment", env).String("collection", batch).
		String("device", o.DeviceKey).String("subject", o.Subject).
		String("rule", o.Rule).String("policy", o.Policy).
		String("status", o.Status).String("observation", o.ObservationID).
		String("at", o.ObservedAt.UTC().Format(time.RFC3339Nano)).Sum())
}
