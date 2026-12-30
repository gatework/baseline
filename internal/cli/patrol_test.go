package cli

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/patrol"
)

func TestPatrolRequiresPositiveSamePolicy(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	a := assess.Observation{DeviceKey: "leaf", Rule: "rule", Subject: "port", Policy: "one", Severity: "high", ObservationID: "first", ObservedAt: now.Add(-time.Hour), Status: "fail"}
	for _, tc := range []struct {
		name, status, policy, want string
		at                         time.Time
	}{
		{"observed", "pass", "one", "resolved", now}, {"changed", "pass", "two", "incomparable", now}, {"repeated", "pass", "one", "incomparable", a.ObservedAt}, {"expired", "pass", "one", "incomparable", now.Add(-60 * time.Hour)}, {"missing_id", "pass", "one", "incomparable", now}, {"future", "pass", "one", "incomparable", now.Add(time.Hour)}, {"missing", "", "one", "incomparable", now}, {"persistent", "fail", "one", "persistent", now},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := a
			b.Status, b.Policy, b.ObservedAt, b.ObservationID = tc.status, tc.policy, tc.at, "second"
			before := a
			if tc.name == "expired" {
				before.ObservedAt = now.Add(-72 * time.Hour)
			}
			if tc.name == "missing_id" {
				before.ObservationID = ""
			}
			var rows []assess.Observation
			if tc.status != "" {
				rows = []assess.Observation{b}
			}
			r := patrol.Report{Comparable: true}
			summarizePatrol(&r, []assess.Observation{before}, rows, now, 48*time.Hour)
			if len(r.Items) != 1 || r.Items[0].Change != tc.want || tc.want == "incomparable" && len(r.Gaps) == 0 {
				t.Fatal(r)
			}
		})
	}
}
