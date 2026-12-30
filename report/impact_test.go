package report_test

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/secret"
)

func TestRequirementIsSafeAndHistorical(t *testing.T) {
	t.Parallel()
	const id = "ntp.servers"
	c := report.Check{ID: id, Severity: assess.SeverityHigh, Definition: "private-definition",
		Params: map[string]report.Parameter{
			"private-parameter": {}, "servers": {}, "min": {Default: 2}, "order": {},
		},
	}
	d := report.Device{Layers: []string{"private-region"}, EnabledBy: map[assess.RuleID]string{id: "private-region"},
		Policy:       map[assess.RuleID]assess.RulePolicy{id: {Params: map[string]any{"servers": []string{"private-host"}, "order": "private-value"}}},
		ParamLayers:  map[assess.RuleID]map[string]string{id: {"servers": "private-region", "order": "private-region"}},
		ParamSources: map[assess.RuleID]map[string]string{id: {"servers": "lookup_default", "order": "private-source"}},
	}
	req := c.Requirement(d)
	raw, err := json.Marshal(req)
	if err != nil || strings.Contains(string(raw), "private") || !req.Declaration.Valid() || req.EnabledBy != 1 || len(req.Parameters) != 3 ||
		req.Parameters[0].Source != "default" || req.Parameters[0].Value != "2" ||
		req.Parameters[1].Source != "unknown" || req.Parameters[2].Source != "lookup_default" {
		t.Fatalf("requirement %s %v", raw, err)
	}
	d.ParamLayers = nil
	if c.Requirement(d).Parameters[2].Source != "unknown" {
		t.Fatal("invented provenance")
	}
}

func TestComparePolicyScopeWaiverAndEvidence(t *testing.T) {
	t.Parallel()
	const id = "iface.edge"
	checks := []report.Check{{ID: id, Severity: assess.SeverityLow}}
	before := report.Device{Rules: []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}},
		Objects: map[assess.RuleID][]report.Object{id: {
			{Subject: "p1", Status: report.StatusFail}, {Subject: "p2", Status: report.StatusFail},
			{Subject: "p3", Status: report.StatusFail}, {Subject: "p4", Status: report.StatusPass},
			{Subject: "p5", Status: report.StatusFail},
		}},
	}
	after := before
	after.Objects = map[assess.RuleID][]report.Object{id: {
		{Subject: "p1", Status: report.StatusPass}, {Subject: "p2", Status: report.StatusNotApplicable},
		{Subject: "p3", Status: report.StatusWaived}, {Subject: "p4", Status: report.StatusFail},
		{Subject: "p5", Status: report.StatusFail},
	}}
	deltas := report.ComparePolicy(before, checks, after, checks)
	want := []string{"cleared_by_policy", "scope_changed", "waiver_changed", "introduced", "persistent"}
	if len(deltas) != len(want) {
		t.Fatalf("deltas %+v", deltas)
	}
	for i, d := range deltas {
		if !slices.Equal(d.Changes, []string{want[i]}) {
			t.Errorf("%s changes %v", d.Subject, d.Changes)
		}
	}
	after.Source.Stale = true
	for _, d := range report.ComparePolicy(before, checks, after, checks) {
		if !slices.Equal(d.Changes, []string{"incomparable"}) || !d.Partial {
			t.Errorf("stale comparison %+v", d)
		}
	}
}

func TestComparePolicyOpaqueRequirementsAreNotCleared(t *testing.T) {
	t.Parallel()
	const id = "ntp.servers"
	checks := []report.Check{{ID: id, Params: map[string]report.Parameter{"servers": {Default: secret.Mask}}}}
	before := report.Device{Rules: []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}},
		Objects: map[assess.RuleID][]report.Object{id: {{Subject: "p", Status: report.StatusFail}}}}
	after := before
	after.Objects = map[assess.RuleID][]report.Object{id: {{Subject: "p", Status: report.StatusPass}}}
	got := report.ComparePolicy(before, checks, after, checks)
	if len(got) != 1 || !got[0].Partial || !slices.Equal(got[0].Changes, []string{"incomparable"}) {
		t.Fatalf("masked requirement compared as known: %+v", got)
	}
}

func TestImpactMaskedBuiltinDefault(t *testing.T) {
	t.Parallel()
	const id = "snmp.default_community"
	meta := assess.Meta{ID: id, Title: "Synthetic default", Severity: assess.SeverityCritical, Category: assess.CategorySecurity,
		Params: []assess.Param{assess.List("forbidden", "synthetic-default")}}
	declared := report.Declaration(meta, func(rule, name string) bool { return rule == id && name == "forbidden" })
	if declared.Params["forbidden"].Default != secret.Mask {
		t.Fatal("sensitive default must stay masked")
	}
	checks := []report.Check{declared}
	d := report.Device{Rules: []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}}}
	for _, state := range []assess.RuleState{assess.RuleRan, assess.RuleDisabled} {
		d.Rules[0].State = state
		if got := report.CompareCurrentPolicy(d, checks, d, checks); len(got) != 0 {
			t.Errorf("%s identical built-in defaults: %+v", state, got)
		}
	}
	d.Rules[0].State = assess.RuleRan
	if got := report.ComparePolicy(d, checks, d, checks); len(got) != 1 || !got[0].Partial {
		t.Fatal("historical defaults were inferred from current declarations")
	}
	changed := d
	changed.Policy = map[assess.RuleID]assess.RulePolicy{id: {Params: map[string]any{"forbidden": secret.Mask}}}
	different := declared
	different.Definition = evidence.DigestString("different rule")
	for _, tc := range []struct {
		a, b  report.Device
		other report.Check
	}{
		{d, changed, declared}, {changed, d, declared}, {changed, changed, declared}, {d, d, different}, {d, d, report.Check{ID: id, Params: declared.Params}},
	} {
		got := report.CompareCurrentPolicy(tc.a, checks, tc.b, []report.Check{tc.other})
		if len(got) != 1 || !got[0].Partial || !slices.Contains(got[0].Changes, "incomparable") {
			t.Errorf("unproven sensitive values were treated as equal: %+v", got)
		}
	}
}

func TestComparePolicyDeviationMembership(t *testing.T) {
	t.Parallel()
	const id = "ntp.servers"
	checks := []report.Check{{ID: id, Severity: assess.SeverityMedium}}
	device := func(missing ...string) report.Device {
		finding := assess.Finding{Rule: id, Subject: assess.NewSubject("device", "private-device").Child("ntp", "servers"), Fields: []evidence.Field{{Key: "problem", Value: "missing"}}}
		for _, name := range missing {
			finding.Fields = append(finding.Fields, evidence.Field{Key: "endpoint", Value: "private-" + name})
		}
		return report.Device{
			Results: []report.Result{{Finding: finding}},
			Rules:   []assess.RuleOutcome{{Rule: id, State: assess.RuleRan, Findings: 1}},
			Objects: map[assess.RuleID][]report.Object{id: {{Subject: "ntp:servers", Status: report.StatusFail}}},
		}
	}
	many := make([]string, 1000)
	for i := range many {
		many[i] = strconv.Itoa(i)
	}
	for _, tc := range []struct {
		after   []string
		changes []string
		counts  report.DeviationDelta
	}{
		{[]string{"C", "D"}, []string{"deviations_changed"}, report.DeviationDelta{Added: 2, Removed: 2}},
		{[]string{"B", "C", "C"}, []string{"deviations_changed", "persistent"}, report.DeviationDelta{Added: 1, Removed: 1, Retained: 1}},
		{[]string{"B", "A"}, []string{"persistent"}, report.DeviationDelta{Retained: 2}},
		{many, []string{"deviations_changed"}, report.DeviationDelta{Added: 1000, Removed: 2}},
	} {
		got := report.ComparePolicy(device("A", "B"), checks, device(tc.after...), checks)
		if len(got) != 1 || !slices.Equal(got[0].Changes, tc.changes) || got[0].Deviations == nil || *got[0].Deviations != tc.counts || got[0].Affected != (tc.counts.Added+tc.counts.Removed > 0) {
			t.Fatalf("wrong membership change: %+v", got)
		}
		raw, err := json.Marshal(got)
		if err != nil || len(raw) > 512 || strings.Contains(string(raw), "private-") {
			t.Fatalf("unbounded or private data: %d bytes, error %v", len(raw), err)
		}
	}
}

func TestImpactRaisesMaximumIdleTime(t *testing.T) {
	t.Parallel()
	const id = "line.idle"
	checks := []report.Check{{ID: id, Severity: assess.SeverityHigh, Params: map[string]report.Parameter{"max_minutes": {Default: 5}}}}
	d := report.Device{Rules: []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}}}
	relaxed := d
	relaxed.Policy = map[assess.RuleID]assess.RulePolicy{id: {Params: map[string]any{"max_minutes": 15}}}
	delta := report.CompareCurrentPolicy(d, checks, relaxed, checks)
	if len(delta) != 1 || !slices.Contains(delta[0].Relaxations, "maximum_raised") {
		t.Fatalf("missing timeout relaxation: %+v", delta)
	}
	for _, r := range report.CompareCurrentPolicy(relaxed, checks, d, checks) {
		if len(r.Relaxations) > 0 {
			t.Errorf("tightening reported as relaxation: %+v", r)
		}
	}
}

func TestServerRelaxationEvenWhenPassing(t *testing.T) {
	t.Parallel()
	const id = "ntp.servers"
	checks := []report.Check{{ID: id, Params: map[string]report.Parameter{"servers": {}, "endpoints": {}}}}
	makeDevice := func(key string, values ...string) report.Device {
		return report.Device{Rules: []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}}, Policy: map[assess.RuleID]assess.RulePolicy{id: {Params: map[string]any{key: values}}}}
	}
	old := makeDevice("servers", "192.0.2.1", "192.0.2.2")
	next := makeDevice("servers", "192.0.2.1")
	endpoints := makeDevice("endpoints", "192.0.2.1 vrf=a port=123", "192.0.2.2")
	tests := []struct {
		before, after report.Device
		want          string
	}{
		{old, next, "required_server_removed"},
		{next, old, ""},
		{endpoints, old, "endpoint_constraints_removed"},
		{old, endpoints, ""},
		{endpoints, makeDevice("endpoints", "192.0.2.1 vrf=a", "192.0.2.2 port=123"), ""},
	}
	for _, tc := range tests {
		got := report.CompareCurrentPolicy(tc.before, checks, tc.after, checks)
		if len(got) != 1 || tc.want == "" && len(got[0].Relaxations) != 0 || tc.want != "" && !slices.Contains(got[0].Relaxations, tc.want) {
			t.Errorf("%q: %+v", tc.want, got)
		}
	}
}
