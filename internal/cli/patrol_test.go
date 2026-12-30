package cli

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	store "github.com/gatework/netops/v2/store/environment"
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
			summarizePatrol(&r, []assess.Observation{before}, rows, patrol.Query{Now: now}, 48*time.Hour)
			if len(r.Items) != 1 || r.Items[0].Change != tc.want || tc.want == "incomparable" && len(r.Gaps) == 0 {
				t.Fatal(r)
			}
		})
	}
}

func TestPatrolKeepsCoverageAndHidesPrivateSubjects(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	q := patrol.Query{Environment: "lab", Assistant: true, Now: now}
	row := assess.Observation{DeviceKey: "device", Rule: "ntp.servers", Subject: "private-port", Policy: "one", ObservedAt: now, ObservationID: evidence.ObservationID("batch", "device", 0)}
	var rows []assess.Observation
	for _, status := range []string{"pass", "fail", "waived", "disabled", "not_applicable", "unsupported"} {
		row.Status, row.Subject = status, "private-port-"+status
		rows = append(rows, row)
	}
	r := patrol.Report{After: "batch"}
	summarizePatrol(&r, nil, rows, q, time.Hour)
	if r.Checked != 6 || len(r.CheckCounts) != 6 || len(r.Items) != 1 || r.CheckCounts["disabled"] != 1 || r.CheckCounts["unsupported"] != 1 || len(r.Gaps) != 0 {
		t.Fatal(r)
	}
	for _, i := range r.Items {
		if i.ObjectKey == "" || i.Subject != i.ObjectKey {
			t.Error("exposed subject")
		}
		switch i.CheckStatus {
		case "fail":
			if i.PatrolRef == "" || i.Next != "baseline.findings" {
				t.Errorf("bad drill %v", i)
			}
		default:
			t.Error(i)
		}
	}
	r = patrol.Report{After: "batch"}
	summarizePatrol(&r, nil, []assess.Observation{rows[1], rows[1]}, q, time.Hour)
	if len(r.Items) != 1 || r.Items[0].Status != "unknown" || r.Items[0].Next != "" || r.Items[0].Reason != "duplicate_outcome" {
		t.Error(r)
	}
}

func TestPatrolKeepsPriorFailureWhenPolicyExcludesIt(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	q := patrol.Query{Environment: "lab", Now: now}
	before := assess.Observation{DeviceKey: "edge", Rule: "ntp.servers", Subject: "device", Policy: "one", Status: "fail", ObservedAt: now.Add(-time.Minute), ObservationID: "first"}
	for _, state := range []string{"waived", "disabled", "unsupported", "not_applicable"} {
		after := before
		after.Status, after.ObservedAt, after.ObservationID, after.Policy = state, now, "second", "two"
		r := patrol.Report{Comparable: true}
		summarizePatrol(&r, []assess.Observation{before}, []assess.Observation{after}, q, time.Hour)
		if len(r.Items) != 1 || r.Items[0].Status != "unknown" || r.Items[0].Change != "incomparable" || r.Items[0].Reason != state || r.Items[0].Next != "" || !slices.Equal(r.Items[0].Evidence, []string{"first", "second"}) {
			t.Errorf("%s: %+v", state, r)
		}
	}
}

func TestPatrolMaskedParamKeepsCurrentFailure(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	q := patrol.Query{Environment: "lab", Now: now}
	row := assess.Observation{DeviceKey: "edge", Rule: "snmp.default_community", Subject: "position", Status: "fail", Severity: "critical", ObservedAt: now, ObservationID: "second"}
	before := row
	before.ObservedAt, before.ObservationID = now.Add(-time.Minute), "first"
	for _, tc := range []struct {
		rule, status, reason string
		age                  time.Duration
	}{
		{row.Rule, "fail", "masked_policy", 0},
		{row.Rule, "unknown", "stale_evidence", 2 * time.Hour},
		{row.Rule, "unknown", "future_evidence", -time.Minute},
		{"ntp.servers", "unknown", "missing_policy", 0},
	} {
		b := row
		b.Rule, b.ObservedAt = tc.rule, now.Add(-tc.age)
		a := before
		a.Rule = tc.rule
		r := patrol.Report{Comparable: true}
		summarizePatrol(&r, []assess.Observation{a}, []assess.Observation{b}, q, time.Hour)
		if len(r.Items) != 1 || r.Items[0].Status != tc.status || r.Items[0].Change != "incomparable" || r.Items[0].Reason != tc.reason || r.Items[0].Next != "" || r.CheckCounts["fail"] != 1 {
			t.Errorf("%s: %+v", tc.reason, r)
		}
	}
}

func TestPatrolPinnedReplayKeepsMaskedFailure(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	host := f.inv.All()[1]
	now := time.Now().UTC()
	const body = "sysname core\n#\n snmp-agent community read public\n#\nreturn\n"
	first := originalCollection(t, f, host, body, now.Add(-2*time.Minute))
	second := originalCollection(t, f, host, body, now.Add(-time.Minute))
	layout := bootstrap.Env{Home: f.Home, App: "baseline", Environ: f.Environ}
	path, err := store.Path(layout.DatabaseTarget("lab"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	q := patrol.Query{Environment: "lab", Module: "baseline", Now: now, Path: path, Layout: layout, Before: first, After: second}
	r, err := ReadPatrol(t.Context(), q)
	if err != nil || r.After != second || r.Before != first || r.Source != "current_policy_replay" || !r.Comparable {
		t.Fatalf("pinned replay: %+v %v", r, err)
	}
	if !slices.ContainsFunc(r.Items, func(i patrol.Item) bool {
		return i.Rule == "snmp.default_community" && i.Status == "fail" && i.Reason == "masked_policy" && i.Change == "incomparable"
	}) {
		t.Fatalf("missing current failure: %+v", r)
	}
	q.After = "absent"
	r, err = ReadPatrol(t.Context(), q)
	if err != nil || r.After != "" || len(r.Items) > 0 || r.Comparable || len(r.Gaps) == 0 {
		t.Fatalf("substituted batch: %+v %v", r, err)
	}
}
