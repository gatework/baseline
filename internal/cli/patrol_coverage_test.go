package cli

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/patrol"
)

func TestPatrolPolicyReasons(t *testing.T) {
	t.Parallel()
	now := time.Unix(3600, 0)
	for _, status := range []string{"disabled", "waived", "unsupported", "not_applicable", "incomplete", "error"} {
		a := assess.Observation{DeviceKey: "leaf", Rule: "ntp.servers", Subject: "device", Policy: "v1", Status: "fail", ObservationID: "first", ObservedAt: now.Add(-time.Minute)}
		b := a
		b.Status, b.ObservationID, b.ObservedAt = status, "second", now
		r := patrol.Report{Comparable: true}
		summarizePatrol(&r, []assess.Observation{a}, []assess.Observation{b}, patrol.Query{Now: now}, time.Hour)
		if len(r.Items) != 1 || r.Items[0].Change == "resolved" || r.Items[0].Summary == "基线证据不足，需复核" || r.Coverage[status] != 1 {
			t.Errorf("status %s lost: items=%+v counters=%v", status, r.Items, r.Coverage)
		}
	}
}

func TestReviewSeparatesConfigurationFromVerification(t *testing.T) {
	t.Parallel()
	now := time.Unix(7200, 0)
	for _, rule := range []string{"ntp.servers", "logging.hosts", "snmp.community_acl", "service.ssh_acl", "aaa.login_remote"} {
		before := assess.Observation{DeviceKey: "leaf", Subject: "device", Policy: "one", Rule: rule, Status: "fail", ObservedAt: now.Add(-time.Minute), ObservationID: "old"}
		after := before
		after.ObservedAt, after.ObservationID, after.Status = now, "new", "pass"
		r := patrol.Report{Comparable: true}
		summarizePatrol(&r, []assess.Observation{before}, []assess.Observation{after}, patrol.Query{Now: now, Review: true}, time.Hour)
		if len(r.Items) != 1 || r.Items[0].Change != "resolved" || r.Items[0].Layer != "configuration" || r.Items[0].Verification != nil || len(r.Items[0].Verify) < 2 || r.Coverage["verified"] != 1 {
			t.Fatalf("%s failed to preserve verification boundary: %+v", rule, r)
		}
	}
}
