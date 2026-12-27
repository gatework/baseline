package report_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

func TestSafePolicyIsolatesMutableOverrides(t *testing.T) {
	t.Parallel()
	const id = "ntp.servers"
	p := assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{
		id: {
			Enabled: new(false),
			Params: map[string]any{
				"hosts":  []string{"192.0.2.1"},
				"nested": []any{map[string]any{"values": []any{"one"}}},
				"secret": []any{"private"},
			},
		},
	}}
	mask := func(_, name string) bool { return name == "secret" }
	first, other := report.SafePolicy(p, mask), report.SafePolicy(p, mask)
	rp := first[id]
	*rp.Enabled = true
	rp.Params["hosts"].([]string)[0] = "192.0.2.2"
	nested := rp.Params["nested"].([]any)[0].(map[string]any)
	nested["values"].([]any)[0] = "two"
	nested["new"] = true
	rp.Params["nested"].([]any)[0] = nil
	delete(first, id)
	for _, original := range []assess.RulePolicy{p.Rules[id], other[id]} {
		v := original.Params["nested"].([]any)[0].(map[string]any)
		if *original.Enabled || original.Params["hosts"].([]string)[0] != "192.0.2.1" || len(v) != 1 || v["values"].([]any)[0] != "one" {
			t.Fatal("changing one result contaminated another result or the policy")
		}
	}
	if rp.Params["secret"] != secret.Mask || other[id].Params["secret"] != secret.Mask || p.Rules[id].Params["secret"].([]any)[0] != "private" {
		t.Fatal("redaction must occur only in report copies")
	}

	c := report.Check{ID: id, Params: map[string]report.Parameter{"defaults": {Default: []string{"one"}}}}
	d := report.Device{Policy: other}
	_, _, params := c.Effective(d)
	params["defaults"].([]string)[0] = "changed"
	params["hosts"].([]string)[0] = "192.0.2.2"
	_, _, next := c.Effective(d)
	if next["defaults"].([]string)[0] != "one" || next["hosts"].([]string)[0] != "192.0.2.1" {
		t.Fatal("effective values shared storage with report")
	}
}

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

func TestVerificationUsesEffectiveStatuses(t *testing.T) {
	t.Parallel()
	const id = "service.telnet"
	d := report.Device{
		Rules:   []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}},
		Results: []report.Result{{Finding: assess.Finding{Rule: id}, Waiver: &report.Waiver{ID: "ops"}}},
	}
	checks := []report.Check{{ID: id}}
	rep := report.NewWithChecks(time.Time{}, checks, []report.Device{d})
	s := rep.Summary()
	if rep.SchemaVersion != report.SchemaVersion || rep.Devices[0].Verification != (report.Verification{Compliance: report.Waived, Complete: true}) ||
		s.WaivedDevices != 1 || s.Compliant != 0 || rep.Compliant() != 0 || s.PassRate != nil {
		t.Fatalf("waived-only device: %+v, %+v", rep.Devices[0].Verification, s)
	}
	d.Rules = append(d.Rules, assess.RuleOutcome{Rule: "other", State: assess.RuleRan})
	checks = append(checks, report.Check{ID: "other"})
	rep = report.NewWithChecks(time.Time{}, checks, []report.Device{d})
	s = rep.Summary()
	if rep.Devices[0].Verification.Compliance != report.Compliant || s.Compliant != 1 ||
		s.Checks.Waived != 1 || s.PassRate == nil || *s.PassRate != 1 {
		t.Fatalf("pass and waiver: %+v, %+v", rep.Devices[0].Verification, s)
	}
}

func TestDeviceFailureKeepsDisabledAndUnsupported(t *testing.T) {
	t.Parallel()
	cov, err := evidence.NewCoverage(map[evidence.Dimension]evidence.Status{baseline.FacetNAC: evidence.StatusUnsupported})
	if err != nil {
		t.Fatal(err)
	}
	d := report.Device{
		Coverage: cov,
		Error:    "read_failed",
		Rules: []assess.RuleOutcome{
			{Rule: "a", State: assess.RuleDisabled},
			{Rule: "b", State: assess.RuleSkipped, Reason: assess.ReasonInsufficientEvidence, Missing: []evidence.Dimension{baseline.FacetNAC}},
			{Rule: "c", State: assess.RuleSkipped, Reason: assess.ReasonInsufficientEvidence},
		},
	}
	checks := []report.Check{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	rep := report.NewWithChecks(time.Time{}, checks, []report.Device{d})
	s := rep.Summary()
	if s.Unavailable != 1 || s.Checks.Disabled != 1 || s.Checks.Unsupported != 1 || s.Checks.Errors != 1 ||
		rep.Devices[0].Verification.Complete || d.Status("c") != report.StatusError {
		t.Fatalf("source failure: %+v", s)
	}
}

func TestPartialViolationsStayScored(t *testing.T) {
	t.Parallel()
	cov, err := evidence.NewCoverage(map[evidence.Dimension]evidence.Status{
		baseline.FacetSSHACLSources: evidence.StatusPartial,
		baseline.FacetLine:          evidence.StatusPartial,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []assess.RuleID{"service.ssh_acl", "line.vty_ssh_only", "nac.ports", "nac.dot1x"} {
		d := report.Device{
			Coverage:        cov,
			WiredDeployment: &baseline.WiredDeployment{Status: baseline.PortsUnknown},
			PortAccess:      &baseline.PortAssessment{Status: baseline.PortsUnknown},
			Rules:           []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}},
			Results:         []report.Result{{Finding: assess.Finding{Rule: id}}, {Finding: assess.Finding{Rule: id}}},
		}
		rep := report.NewWithChecks(time.Time{}, []report.Check{{ID: id}}, []report.Device{d})
		s := rep.Summary()
		if d.Status(id) != report.StatusFail || !d.RuleIncomplete(id) || rep.Incomplete() != 1 ||
			s.Noncompliant != 1 || s.Checks.PartialFailures != 1 || s.Checks.Failed != 1 || s.Checks.Unsupported != 0 ||
			rep.ByCheck()[0].PartialFailures != 1 || s.OpenFindings != 2 || s.PassRate == nil || *s.PassRate != 0 {
			t.Fatalf("%s: %+v", id, s)
		}
	}
}
