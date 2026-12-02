package report_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

func TestDevice_Status(t *testing.T) {
	t.Parallel()
	d := report.Device{
		Rules: []assess.RuleOutcome{
			{Rule: "a", State: assess.RuleRan}, {Rule: "b", State: assess.RuleRan}, {Rule: "c", State: assess.RuleRan},
			{Rule: "d", State: assess.RuleSkipped}, {Rule: "e", State: assess.RuleDisabled}, {Rule: "f", State: assess.RuleFailed},
		},
		Results: []report.Result{
			{Finding: assess.Finding{Rule: "a", Severity: assess.SeverityHigh}},
			{Finding: assess.Finding{Rule: "b", Severity: assess.SeverityCritical}, Waiver: &report.Waiver{ID: "w"}},
		},
	}
	want := map[assess.RuleID]report.Status{"a": report.StatusFail, "b": report.StatusWaived, "c": report.StatusPass,
		"d": report.StatusIncomplete, "e": report.StatusDisabled, "f": report.StatusError}
	for id, s := range want {
		if got := d.Status(id); got != s {
			t.Errorf("%s: got %s, want %s", id, got, s)
		}
	}
	r := report.NewWithChecks(time.Unix(0, 0), []report.Check{{ID: "a"}}, []report.Device{d, {Device: device.Device{ID: "x"}, Error: "read_failed"}})
	if d := r.Devices[0]; d.Verification.Complete || d.Verification.Compliance != report.Noncompliant {
		t.Fatalf("open finding with failed rule: %+v", d.Verification)
	}
	if r.Highest() != assess.SeverityHigh || r.Compliant() != 0 || len(r.Failed()) != 1 {
		t.Errorf("highest %s compliant %d failed %d", r.Highest(), r.Compliant(), len(r.Failed()))
	}
}

func TestWiredRuleApplicabilityAndPartialResults(t *testing.T) {
	t.Parallel()
	ports := &baseline.PortAssessment{Status: baseline.PortsEvaluated, Ports: []baseline.PortDecision{
		{Name: "Gi1/0/1", State: baseline.PortFail}, {Name: "Gi1/0/2", State: baseline.PortUncertain},
	}}
	for _, tc := range []struct {
		name         string
		assessment   *baseline.PortAssessment
		state        assess.RuleState
		finding      *report.Result
		status       report.Status
		verification report.Verification
	}{
		{"open with unknown", ports, assess.RuleRan, &report.Result{Finding: assess.Finding{Rule: "nac.ports"}},
			report.StatusFail, report.Verification{Compliance: report.Noncompliant}},
		{"waiver with unknown", ports, assess.RuleRan, &report.Result{Finding: assess.Finding{Rule: "nac.ports"}, Waiver: &report.Waiver{ID: "training"}},
			report.StatusIncomplete, report.Verification{Compliance: report.Unknown}},
		{"global off", &baseline.PortAssessment{Status: baseline.PortsNotApplicable, Reason: "global_disabled"}, assess.RuleRan, nil,
			report.StatusNotApplicable, report.Verification{Complete: true, Compliance: report.NotApplicable}},
		{"policy disabled", ports, assess.RuleDisabled, nil, report.StatusDisabled, report.Verification{Complete: true, Compliance: report.NotApplicable}},
		{"failed execution", ports, assess.RuleFailed, nil, report.StatusError, report.Verification{Compliance: report.Unknown}},
	} {
		d := report.Device{PortAccess: tc.assessment, Rules: []assess.RuleOutcome{{Rule: "nac.ports", State: tc.state}}}
		if tc.finding != nil {
			d.Results = []report.Result{*tc.finding}
		}
		r := report.NewWithChecks(time.Unix(0, 0), []report.Check{{ID: "nac.ports"}}, []report.Device{d})
		if got := r.Devices[0]; got.Status("nac.ports") != tc.status || got.Verification != tc.verification || r.ByCheck()[0].Counts[tc.status] != 1 {
			t.Errorf("%s: status %s, verification %+v", tc.name, got.Status("nac.ports"), got.Verification)
		}
	}
	for role, want := range map[baseline.WiredRole]report.Status{
		baseline.WiredOther: report.StatusNotApplicable, baseline.WiredUnknown: report.StatusIncomplete, baseline.WiredSwitch: report.StatusPass,
	} {
		d := report.Device{Wired: role, Rules: []assess.RuleOutcome{{Rule: "nac.dot1x", State: assess.RuleRan}}}
		if got := d.Status("nac.dot1x"); got != want {
			t.Errorf("role %s: %s, want %s", role, got, want)
		}
	}
}

func TestUnknownACLBindingRetainsKnownViolation(t *testing.T) {
	coverage, err := evidence.NewCoverage(map[evidence.Dimension]evidence.Status{baseline.FacetSNMPACLSources: evidence.StatusPartial})
	if err != nil {
		t.Fatal(err)
	}
	const snmp = "snmp.community_acl"
	const ssh = "service.ssh_acl"
	d := report.Device{Coverage: coverage, Rules: []assess.RuleOutcome{{Rule: snmp, State: assess.RuleRan}, {Rule: ssh, State: assess.RuleRan}}}
	if d.Status(snmp) != report.StatusIncomplete || d.Status(ssh) != report.StatusPass {
		t.Fatal("uncertain ACL evidence must affect only its bound service")
	}
	d.Results = []report.Result{{Finding: assess.Finding{Rule: snmp}}}
	r := report.NewWithChecks(time.Time{}, []report.Check{{ID: snmp}}, []report.Device{d})
	got := r.Devices[0]
	if got.Status(snmp) != report.StatusFail || got.Verification.Compliance != report.Noncompliant || got.Verification.Complete {
		t.Fatal("known violation and incomplete coverage must both survive reporting")
	}
}
