package report_test

import (
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

func TestHealthAssessableScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		h      report.Health
		status string
		rate   float64
		scored bool
	}{
		{report.Health{Passed: 2, Failed: 1, Disabled: 90, Errors: 3}, report.HealthNoncompliant, 2. / 3, true},
		{report.Health{Passed: 1, Unsupported: 3}, report.HealthCompliant, 1, true},
		{report.Health{Passed: 1, Unsupported: 1, MissingEvidence: 1}, report.HealthIncomplete, 1, true},
		{report.Health{Passed: 1, Errors: 1}, report.HealthIncomplete, 1, true},
		{report.Health{Waived: 2}, report.HealthWaived, 0, false},
		{report.Health{Disabled: 8, Unsupported: 2}, report.HealthUnassessed, 0, false},
		{report.Health{Errors: 7}, report.HealthUnavailable, 0, false},
	} {
		rate, ok := tc.h.Rate()
		if rate != tc.rate || ok != tc.scored || tc.h.Status() != tc.status {
			t.Errorf("%+v => %v %v %s", tc.h, rate, ok, tc.h.Status())
		}
	}
}

func TestHealthMissingEvidenceAndOtherDialects(t *testing.T) {
	t.Parallel()
	cov, err := evidence.NewCoverage(map[evidence.Dimension]evidence.Status{"nac": evidence.StatusPartial, "iface": evidence.StatusUnsupported})
	if err != nil {
		t.Fatal(err)
	}
	d := report.Device{Vendor: "comware", Coverage: cov}
	var checks []report.Check
	for _, dim := range []evidence.Dimension{"dialect.nxos", "nac", "iface"} {
		id := assess.RuleID("check." + dim)
		d.Rules = append(d.Rules, assess.RuleOutcome{Rule: id, State: assess.RuleSkipped, Reason: assess.ReasonInsufficientEvidence, Missing: []evidence.Dimension{dim}})
		checks = append(checks, report.Check{ID: id})
	}
	h := d.Health(checks)
	if h.Unsupported != 2 || h.MissingEvidence != 1 || h.Status() != report.HealthIncomplete {
		t.Fatalf("health %+v", h)
	}
	if h := d.Health(checks[:1]); h.MissingEvidence != 0 || h.Status() != report.HealthUnassessed {
		t.Fatal(h)
	}
}

func TestSummaryAndEffectivePriority(t *testing.T) {
	t.Parallel()
	a := report.Device{Rules: []assess.RuleOutcome{{Rule: "a", State: assess.RuleRan}, {Rule: "b", State: assess.RuleRan}, {Rule: "c", State: assess.RuleRan}}}
	a.Results = []report.Result{
		{Finding: assess.Finding{Rule: "a", Severity: assess.SeverityCritical}},
		{Finding: assess.Finding{Rule: "a", Severity: assess.SeverityLow}},
		{Finding: assess.Finding{Rule: "b", Severity: assess.SeverityHigh}, Waiver: &report.Waiver{ID: "W"}},
	}
	r := report.Report{Checks: []report.Check{{ID: "a", Severity: assess.SeverityLow}, {ID: "b"}, {ID: "c"}}, Devices: []report.Device{a, a, {Error: "read_failed"}}}
	s := r.Summary()
	if s.PassRate == nil || *s.PassRate != 0.5 || s.Noncompliant != 2 || s.Unavailable != 1 || s.Checks.Errors != 3 || s.OpenFindings != 4 || s.WaivedFindings != 2 {
		t.Fatalf("%+v", s)
	}
	p := r.Priorities()
	if len(p) != 1 || p[0].Severity != assess.SeverityCritical || p[0].Devices != 2 || p[0].Findings != 4 {
		t.Fatal(p)
	}
}

func TestWiredSummaryCountsObservedDeployment(t *testing.T) {
	t.Parallel()
	const rule = "nac.dot1x"
	r := report.Report{
		Checks: []report.Check{{ID: rule}},
		Devices: []report.Device{
			{WiredDeployment: &baseline.WiredDeployment{Configuration: baseline.WiredOff}},
			{WiredDeployment: &baseline.WiredDeployment{Configuration: baseline.WiredGlobalOnly}},
			{WiredDeployment: &baseline.WiredDeployment{Configuration: baseline.WiredInterfacesOnly, LocalReadyPorts: 3}},
			{WiredDeployment: &baseline.WiredDeployment{Configuration: baseline.WiredConfigured}},
			{WiredDeployment: &baseline.WiredDeployment{Configuration: baseline.WiredConfigured, LocalReadyPorts: 2},
				Rules: []assess.RuleOutcome{{Rule: rule, State: assess.RuleDisabled}}},
			{Wired: baseline.WiredSwitch}, // Older reports lack a deployment observation.
			{Wired: baseline.WiredOther},
			{Error: "read_failed"},
		},
	}
	want := report.WiredSummary{Off: 1, GlobalOnly: 1, InterfacesOnly: 1, Configured: 2, Unknown: 1,
		NotApplicable: 1, Unavailable: 1, ReadyDevices: 1, ReadyPorts: 2}
	if got := r.Summary().Wired; got == nil || *got != want {
		t.Fatalf("wired summary = %+v, want %+v", got, want)
	}
	r.Checks = []report.Check{{ID: "ntp.servers"}}
	if got := r.Summary().Wired; got != nil {
		t.Fatalf("unrequested wired summary = %+v", got)
	}
}
