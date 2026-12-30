package check_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

func TestExactEndpointDifferencesPerFinding(t *testing.T) {
	t.Parallel()
	p := posture()
	p.Logging.Source = "PrivateSource"
	p.Logging.Hosts = []baseline.Server{
		{Host: "192.0.2.2", Port: 515, VRF: "PrivateVRF"},
		{Host: "192.0.2.2", Port: 515, VRF: "PrivateVRF"}, // same effective association
		{Host: "192.0.2.3", Port: 515},
		{Host: "192.0.2.3", Port: 516},
		{Host: "192.0.2.4", Source: "PrivateSource"},
	}
	const rules = `rules:
  logging.hosts:
    params:
      endpoints: ["192.0.2.4 source=PrivateSource", "192.0.2.1", "192.0.2.2", "192.0.2.3"]`
	const rule = "logging.hosts"
	d := report.Device{Device: p.Device, Rules: []assess.RuleOutcome{{Rule: rule, State: assess.RuleRan}}}
	for _, f := range run(t, p, full(t), rules).Findings {
		if f.Rule == rule && slices.Contains(f.Fields, evidence.Field{Key: "problem", Value: "missing"}) {
			if issues.Measurement(f).Endpoint != nil {
				t.Fatal("reported one comparison for an aggregate finding")
			}
			d.Results = append(d.Results, report.Result{Finding: f})
		}
	}
	if len(d.Results) != 1 {
		t.Fatalf("missing endpoint finding: %+v", d.Results)
	}
	d.Results = append(d.Results, d.Results[0])
	want := map[string]issues.EndpointDifference{
		"192.0.2.1 port=514": {Position: 2},
		"192.0.2.2 port=514": {Position: 3, SameHostCount: 1, Differences: []string{"port", "vrf", "source"}},
		"192.0.2.3 port=514": {Position: 4, SameHostCount: 2},
	}
	_, err := issues.Project(t.Context(), "lab", &d, []report.Check{{ID: rule}}, time.Now(),
		func(_ issues.Risk, part report.Deviation, detail func() issues.Diagnosis) {
			got := detail()
			raw, err := json.Marshal(got)
			if err != nil || strings.Contains(string(raw), "192.0.2.") || strings.Contains(string(raw), "Private") {
				t.Fatal("unsafe or unencodable diagnosis", err)
			}
			w, ok := want[part.Endpoint]
			e := got.Fact.Endpoint
			if !ok || e == nil || e.Position != w.Position || e.SameHostCount != w.SameHostCount || !slices.Equal(e.Differences, w.Differences) {
				t.Errorf("endpoint %q got %+v want %+v", part.Endpoint, e, w)
			}
			delete(want, part.Endpoint)
		})
	if err != nil || len(want) != 0 {
		t.Fatalf("projection failed or incomplete: %+v %v", want, err)
	}
}

func TestInheritedNTPSourceDifference(t *testing.T) {
	t.Parallel()
	p := posture()
	const rule = `rules:
  ntp.servers: {params: {endpoints: ["10.0.2.1 source=Vlan20"]}}`
	for _, f := range run(t, p, full(t), rule).Findings {
		if f.Rule == "ntp.servers" {
			e := issues.Measurement(f).Endpoint
			if e == nil || e.Position != 1 || e.SameHostCount != 1 || !slices.Equal(e.Differences, []string{"source"}) {
				t.Fatalf("source comparison %+v", e)
			}
			return
		}
	}
	t.Fatal("missing NTP finding")
}

func TestAuthenticationMeasurements(t *testing.T) {
	t.Parallel()
	p := posture()
	p.NAC.Method = "CHAP"
	p.NAC.Bindings = []baseline.NACDomain{
		{Method: "dot1x", Binding: "Private1", Domain: "PrivateA"},
		{Method: "dot1x", Binding: "Private1", Domain: "PrivateA"},
		{Method: "dot1x", Binding: "Private2", Domain: "PrivateA"},
		{Method: "dot1x", Binding: "Private3"},
	}
	const rules = `rules: {nac.domain: {params: {domain: PrivateB}}}`
	want := map[string]issues.Fact{
		"chap":       {Property: "authentication_method", Expected: "eap", Observed: "chap"},
		"missing":    {Property: "authentication_domain", Expected: "policy_match", Observed: "missing", BindingCount: 1},
		"mismatched": {Property: "authentication_domain", Expected: "policy_match", Observed: "mismatched", BindingCount: 2},
	}
	for _, f := range run(t, p, full(t), rules).Findings {
		if f.Rule != "nac.method" && f.Rule != "nac.domain" {
			continue
		}
		got := issues.Measurement(f)
		if got == nil || *got != want[got.Observed] {
			t.Fatalf("unexpected authentication projection %+v", got)
		}
		delete(want, got.Observed)
	}
	if len(want) > 0 {
		t.Fatalf("missing %+v", want)
	}
}
