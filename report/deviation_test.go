package report_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline/report"
)

func TestFutureObservationsCannotResolveHistory(t *testing.T) {
	t.Parallel()
	for _, origin := range []cache.Source{cache.SourceStored, cache.SourceCollected} {
		source := report.Source{TimeBasis: report.TimeObservation, Status: backup.StatusAvailable, Identity: cache.IdentityMatched, Origin: origin, Snapshot: evidence.DigestString("snap"), Digest: evidence.DigestString("config"), CapturedAt: time.Now().Add(time.Hour)}
		if source.VerifiedForClosure() {
			t.Errorf("%s accepted future observation", origin)
		}
		source.CapturedAt = time.Now().Add(-time.Hour)
		if !source.VerifiedForClosure() {
			t.Errorf("%s rejected independent observation", origin)
		}
	}
}

func TestDeviationKeysAreDeviceRelative(t *testing.T) {
	t.Parallel()
	root := assess.NewSubject("device", "sw")
	f := assess.Finding{Rule: "aaa.command_authorization", Subject: root.Child("aaa", "ops"), Fields: []evidence.Field{{Key: "function", Value: "command"}}}
	if got := report.FindingObjectKey(f); got != "aaa:ops/function:command" {
		t.Errorf("function key: %q", got)
	}
	f = assess.Finding{Rule: "iface.edge", Subject: root.Child("ports", "edge"), Fields: []evidence.Field{{Key: "interface", Value: "GE1/0/1"}, {Key: "interface", Value: "GE1/0/2"}}}
	parts := (report.Result{Finding: f}).Deviations()
	if len(parts) != 2 || parts[0].ObjectKey != report.ObjectKey("interface", "GE1/0/1") || parts[1].ObjectKey != report.ObjectKey("interface", "GE1/0/2") {
		t.Errorf("aggregate keys: %+v", parts)
	}
	f = assess.Finding{Rule: "ntp.servers", Subject: root.Child("ntp", "servers"), Fields: []evidence.Field{{Key: "problem", Value: "missing"}, {Key: "endpoint", Value: "ntp.internal"}, {Key: "endpoint", Value: "192.0.2.1"}}}
	parts = (report.Result{Finding: f}).Deviations()
	if len(parts) != 2 || parts[0].Endpoint != "ntp.internal" || parts[1].Endpoint != "192.0.2.1" || parts[0].Deviation != "problem=missing" || parts[0].ObjectKey != "ntp:servers" {
		t.Errorf("endpoint keys: %+v", parts)
	}
}

func TestUnexpectedMembersAndMaskedLocatorsAreObservations(t *testing.T) {
	t.Parallel()
	root := assess.NewSubject("device", "sw")
	baseline := report.Deviation{ObjectKey: "logging:servers", Deviation: "problem=unexpected"}
	for _, actual := range []string{"192.0.2.1", "192.0.2.2"} {
		f := assess.Finding{Rule: "logging.hosts", Subject: root.Child("logging", "servers"), Fields: []evidence.Field{{Key: "problem", Value: "unexpected"}, {Key: "endpoint", Value: actual}}}
		if got := (report.Result{Finding: f}).Deviations(); len(got) != 1 || got[0] != baseline {
			t.Fatalf("observed value in identity: %+v", got)
		}
	}
	var before report.Deviation
	for i, key := range []string{secret.Mask + "-12", secret.Mask + "-86"} {
		f := assess.Finding{Rule: "text.ios.example", Subject: root.Child("block", key), Fields: []evidence.Field{{Key: "kind", Value: "missing"}}}
		got := (report.Result{Finding: f}).Deviations()[0]
		if i > 0 && got != before {
			t.Fatal("masked source locator entered identity")
		}
		before = got
		f.Fields[0].Value = "unexpected"
		if (report.Result{Finding: f}).Deviations()[0] == got {
			t.Fatal("opposite text deviations merged")
		}
	}
}
