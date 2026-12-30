package issues_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

func portReport() (report.Device, []report.Check) {
	const rule = "iface.edge"
	f := assess.Finding{
		Rule: rule, Detail: "private detail", Actual: "private actual", Subject: assess.NewSubject("device", "private name"),
		Fields:   []evidence.Field{{Key: "interface", Value: "GE1/0/1"}, {Key: "interface", Value: "GE1/0/2"}},
		Evidence: []evidence.SourceRef{{Line: 12}, {Line: 32}},
	}
	d := report.Device{
		Device: device.Device{ID: "SW-01", Name: "SW-01", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c", Labels: map[string]string{"view": "managed"}},
		Source: report.Source{Digest: evidence.DigestString("configuration"), Snapshot: evidence.DigestString("archive"), CapturedAt: time.Unix(1, 0)},
		Policy: map[assess.RuleID]assess.RulePolicy{rule: {Severity: assess.SeverityHigh}},
		Rules:  []assess.RuleOutcome{{Rule: rule, State: assess.RuleRan}},
		Objects: map[assess.RuleID][]report.Object{
			rule: {
				{Subject: report.ObjectKey("interface", "GE1/0/1"), Status: report.StatusFail, Line: 12},
				{Subject: report.ObjectKey("interface", "GE1/0/2"), Status: report.StatusFail, Line: 32},
				{Subject: report.ObjectKey("interface", "GE1/0/3"), Status: report.StatusIncomplete, Line: 63},
			},
		},
		Results: []report.Result{{Finding: f, Waiver: &report.Waiver{ID: "lab"}}, {Finding: f}},
	}
	return d, []report.Check{{ID: rule, Severity: assess.SeverityLow}}
}

func TestLocalAndRestrictedProjections(t *testing.T) {
	t.Parallel()
	d, checks := portReport()
	now := time.Unix(2, 0)
	key := cache.DeviceKey(d.Device, "managed")
	var risks []issues.Risk
	gaps, err := issues.Project(t.Context(), "lab", &d, checks, now, func(row issues.Risk, part report.Deviation, detail func() issues.Diagnosis) {
		obj := issues.ObjectID("lab", key, part.ObjectKey)
		id := issues.FindingID(obj, checks[0].ID, part)
		if row.Device != key || row.Object != obj || row.Finding != id || !row.Open || row.Rank != assess.SeverityHigh {
			t.Fatalf("wrong risk: %+v", row)
		}
		risks = append(risks, row)
		v := detail()
		if v.Risk != row || v.Fact == nil || v.ObjectKind != "interface" || v.Policy == "" || v.EvidenceComplete || !slices.Equal(v.Lines, []int{row.Line}) {
			t.Fatalf("unexpected detail: %+v", v)
		}
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{"private", "GE1/0", "SW-01", "192.0.2.", "Rank"} {
			if strings.Contains(string(data), marker) {
				t.Fatalf("unexpected value %q in %s", marker, data)
			}
		}
	})
	if err != nil || len(risks) != 2 || risks[0].Finding == risks[1].Finding || risks[0].Line != 12 || risks[1].Line != 32 {
		t.Fatalf("split and deduplicated findings %+v, %v", risks, err)
	}
	if len(gaps) != 1 || gaps[0].Code != "object_unverified" || gaps[0].Evidence != risks[0].Evidence || gaps[0].Recovery != "manual_review" || gaps[0].Object != issues.ObjectID("lab", key, d.Objects[checks[0].ID][2].Subject) {
		t.Fatalf("unexpected evidence gap: %+v", gaps)
	}

	var seen int
	q := issues.Query{
		Names: map[assess.RuleID]string{checks[0].ID: "public.name"}, IncludeStates: true,
		Visit: func(row issues.Risk, _ report.Deviation, _ func() issues.Diagnosis) {
			if row.Rule != "public.name" || row.Finding != risks[seen].Finding || row.Object != risks[seen].Object {
				t.Fatalf("alias changed stable identity: %+v", row)
			}
			seen++
		},
	}
	p, err := q.Project(t.Context(), "lab", &d, checks, now)
	if err != nil || seen != 2 || p.Open != 2 || p.Waived != 0 || len(p.Gaps) != 1 || p.Gaps[0].Rule != "public.name" || len(p.States) != 1 || p.States[0].Complete {
		t.Fatalf("unexpected totals: %+v, %v", p, err)
	}
}

func TestProjectCancellation(t *testing.T) {
	t.Parallel()
	d, checks := portReport()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	seen := 0
	_, err := issues.Project(ctx, "lab", &d, checks, time.Unix(2, 0), func(_ issues.Risk, _ report.Deviation, _ func() issues.Diagnosis) {
		seen++
		cancel()
	})
	if !errors.Is(err, context.Canceled) || seen != 1 {
		t.Fatalf("cancelled stream visited %d rows, %v", seen, err)
	}
}

func TestListAndDiagnosticRowsMatch(t *testing.T) {
	t.Parallel()
	d, checks := portReport()
	d.Results[0].Finding.Fields = []evidence.Field{{Key: "interface", Value: "GE1/0/4"}}
	d.Results[0].Finding.Evidence = nil
	// The last object has neither an explicit scope line nor a source reference.
	slices.Reverse(d.Results)
	var list, visit []issues.Risk
	var parts []report.Deviation
	q := issues.Query{IncludeStates: true, List: func(r issues.Risk, p report.Deviation) {
		list = append(list, r)
		parts = append(parts, p)
	}}
	at := time.Unix(2, 0)
	a, err := q.Project(t.Context(), "lab", &d, checks, at)
	if err != nil {
		t.Fatal(err)
	}
	q.List = nil
	q.Visit = func(row issues.Risk, part report.Deviation, detail func() issues.Diagnosis) {
		if parts[len(visit)] != part || detail().Risk != row {
			t.Fatal("changed diagnostic identity")
		}
		visit = append(visit, row)
	}
	b, err := q.Project(t.Context(), "lab", &d, checks, at)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[2].Line != 0 || list[2].Open || !slices.Equal(list, visit) || a.Open != b.Open || a.Waived != b.Waived || a.Waived != 1 || a.Open != 2 || !slices.Equal(a.States, b.States) {
		t.Fatalf("unexpected differences list=%+v visit=%+v", list, visit)
	}
}

// Compare identical row consumers. Neither path computes a diagnosis.
func BenchmarkIssueProjection(b *testing.B) {
	d, checks := portReport()
	const ports = 48
	d.Results = d.Results[1:]
	f := &d.Results[0].Finding
	f.Fields = nil
	objects := make([]report.Object, 0, ports)
	for i := range ports {
		port := "GE1/0/" + strconv.Itoa(i+1)
		f.Fields = append(f.Fields, evidence.Field{Key: "interface", Value: port})
		objects = append(objects, report.Object{Subject: report.ObjectKey("interface", port), Status: report.StatusFail, Line: i + 10})
	}
	d.Objects[checks[0].ID] = objects
	at := time.Unix(2, 0)
	for _, mode := range []string{"visit", "list"} {
		b.Run(mode, func(b *testing.B) {
			seen := 0
			count := func(issues.Risk, report.Deviation) { seen++ }
			var q issues.Query
			if mode == "list" {
				q.List = count
			} else {
				q.Visit = func(r issues.Risk, p report.Deviation, _ func() issues.Diagnosis) { count(r, p) }
			}
			b.ReportAllocs()
			for b.Loop() {
				seen = 0
				if _, err := q.Project(b.Context(), "lab", &d, checks, at); err != nil || seen != ports {
					b.Fatalf("seen=%d %v", seen, err)
				}
			}
		})
	}
}
