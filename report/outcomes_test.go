package report_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

func TestPortOutcomesRequirePositiveEvidence(t *testing.T) {
	t.Parallel()
	const id = "nac.ports"
	observed := func(at time.Time, state string, source cache.Source, policy string) []assess.Observation {
		d := report.Device{
			Device:     device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")},
			Source:     report.Source{TimeBasis: report.TimeObservation, Status: backup.StatusAvailable, Identity: cache.IdentityMatched, CapturedAt: at, Digest: evidence.DigestString("config"), Origin: source},
			Rules:      []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}},
			PortAccess: &baseline.PortAssessment{Status: baseline.PortsEvaluated},
		}
		if state != "" {
			d.PortAccess.Ports = []baseline.PortDecision{{Name: "GE1/0/1", State: state}}
		}
		r := report.Report{Checks: []report.Check{{ID: id, Severity: assess.SeverityHigh, Definition: evidence.DigestString(policy)}}, Devices: []report.Device{d}}
		rows, err := r.Outcomes("batch")
		if err != nil || len(rows) != 1 || rows[0].ObservationID == "" {
			t.Fatalf("missing outcome: %v, %v", rows, err)
		}
		return rows
	}
	now := time.Now().Add(-time.Hour)
	before := observed(now, baseline.PortFail, cache.SourceCollected, "policy")
	future := observed(time.Now().Add(time.Hour), baseline.PortPass, cache.SourceCollected, "policy")
	if got := assess.Compare(before, future); len(got) != 1 || got[0].State != "incomparable" {
		t.Fatalf("future evidence resolved a finding: %+v", got)
	}
	for _, tc := range []struct {
		port, policy, want string
		source             cache.Source
	}{
		{baseline.PortPass, "policy", "resolved", cache.SourceCollected},
		{baseline.PortPass, "new", "incomparable", cache.SourceCollected},
		{baseline.PortPass, "policy", "incomparable", cache.SourceReused},
		{baseline.PortUncertain, "policy", "incomparable", cache.SourceCollected},
		{baseline.PortExcluded, "policy", "incomparable", cache.SourceCollected},
		{"", "policy", "incomparable", cache.SourceCollected},
	} {
		after := observed(now.Add(time.Minute), tc.port, tc.source, tc.policy)
		diff := assess.Compare(before, after)
		if len(diff) == 0 {
			t.Fatal("missing transition")
		}
		for _, d := range diff {
			if d.State != tc.want {
				t.Errorf("case %v gave %+v", tc, d)
			}
		}
	}
}

func TestIncompleteSourcesCannotEstablishCompliance(t *testing.T) {
	t.Parallel()
	const id = "ntp.servers"
	attempt := func(status evidence.Status, cmd cache.CommandReceipt) report.Source {
		d := cache.DimensionReceipt{Dimension: "configuration", Status: status, Commands: []cache.CommandReceipt{cmd}}
		r := cache.Receipt{Dimensions: []cache.DimensionReceipt{d}}
		return report.Source{Attempt: &cache.Status{Receipt: &r}}
	}
	for _, tc := range []struct {
		name   string
		source report.Source
	}{
		{"stale", report.Source{Stale: true}},
		{"partial configuration", attempt(evidence.StatusPartial, cache.CommandReceipt{})},
		{"command mismatch", attempt(evidence.StatusComplete, cache.CommandReceipt{Identity: cache.IdentityMismatch})},
		{"command failure", attempt(evidence.StatusComplete, cache.CommandReceipt{Failure: "timeout"})},
		{"fallback", report.Source{Origin: cache.SourceFallback}},
		{"command fallback", attempt(evidence.StatusComplete, cache.CommandReceipt{Source: cache.SourceFallback})},
		{"sibling identity drift", report.Source{Attempt: &cache.Status{Receipt: &cache.Receipt{Dimensions: []cache.DimensionReceipt{
			{Dimension: "configuration", Status: evidence.StatusComplete},
			{Dimension: "runtime", Commands: []cache.CommandReceipt{{Failure: "drifted"}}},
		}}}}},
		{"receipt fallback", report.Source{Attempt: &cache.Status{Receipt: &cache.Receipt{Source: cache.SourceFallback}}}},
		{"failed refresh", report.Source{Attempt: &cache.Status{Failure: "timeout"}}},
		{"missing", report.Source{Status: backup.StatusMissing}},
		{"storage failure", report.Source{Attempt: &cache.Status{Receipt: &cache.Receipt{StorageFailure: "storage"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := report.Device{Source: tc.source, Rules: []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}}}
			checks := []report.Check{{ID: id}}
			r := report.NewWithChecks(time.Now(), checks, []report.Device{d})
			if r.Compliant() != 0 || r.Incomplete() != 1 || r.Devices[0].Verification.Compliance != report.Unknown || d.Status(id) != report.StatusIncomplete {
				t.Errorf("untrusted source reported as compliant: %+v", r.Devices[0].Verification)
			}
			d.Results = []report.Result{{Finding: assess.Finding{Rule: id}}}
			r = report.NewWithChecks(time.Now(), checks, []report.Device{d})
			if r.Incomplete() != 1 || r.Devices[0].Verification.Compliance != report.Noncompliant || d.Status(id) != report.StatusFail {
				t.Errorf("known violation must remain visible with incomplete evidence: %+v", r.Devices[0].Verification)
			}
		})
	}
}

func TestPartialPortEvidenceCannotPass(t *testing.T) {
	t.Parallel()
	for _, change := range []func(*report.Device){
		func(d *report.Device) { d.Source.Stale = true },
		func(d *report.Device) { d.PortAccess.Reason = "partial_config" },
		func(d *report.Device) { d.WiredDeployment = &baseline.WiredDeployment{Partial: true} },
	} {
		d := report.Device{PortAccess: &baseline.PortAssessment{Status: baseline.PortsEvaluated, Ports: []baseline.PortDecision{{Name: "p", State: baseline.PortPass}}}}
		change(&d)
		if objects, ok := d.ObjectsFor("nac.ports"); !ok || objects[0].Status != report.StatusIncomplete || !d.RuleIncomplete("nac.ports") {
			t.Fatalf("unverified pass: %+v", objects)
		}
	}
}
