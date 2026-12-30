package operator

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/netops/v2/assess"
	op "github.com/gatework/netops/v2/operator"
)

func TestAssessmentContinuationContract(t *testing.T) {
	t.Parallel()
	reg, err := op.NewRegistry(AtomicOperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, id string
		args     fields
	}{
		{"report without finding", "sources", fields{"device_key": key, "report_ref": key}},
		{"finding without report", "sources", fields{"device_key": key, "finding_id": key}},
		{"unbound page", "rules", fields{"offset": 2}},
		{"unbound group", "findings", fields{"group_ref": key, "snapshot_id": key, "device_key": key}},
		{"mixed scope", "findings", fields{"report_ref": key, "group_ref": key, "group_by": "rule"}},
		{"mixed sources", "findings", fields{"report_ref": key, "snapshot_id": key}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if reg.ValidateArguments("baseline."+tc.id, tc.args) == nil {
				t.Fatal("schema accepted incomplete query")
			}
		})
	}
}

func TestRecheckPreservesIdentityWhenNewEvidenceIsWeak(t *testing.T) {
	t.Parallel()
	var r assessmentRun
	r.ReportRef, r.Device, r.Finding = "report", "device", "id"
	actions := followups("baseline.finding.recheck", &r, totals{Gaps: 1}, []verification{{State: "insufficient_evidence", Reason: "observation_time_unverified"}}, nil)
	if len(actions) == 0 || actions[0]["operation"] != "baseline.sources" {
		t.Fatalf("missing recovery: %v", actions)
	}
	in := actions[0]["arguments"].(fields)
	if in["device_key"] != "device" || in["report_ref"] != "report" || in["finding_id"] != "id" {
		t.Fatal(in)
	}
}

func TestProjectionFiltersKeepTotals(t *testing.T) {
	t.Parallel()
	rows := []riskRow{{Rank: assess.SeverityLow, Open: true}, {Rank: assess.SeverityHigh, Open: false}, {Rank: assess.SeverityHigh, Open: true}}
	r := assessmentRun{}
	r.Severity, r.State = "high", "open"
	got := r.filterRisks(slices.Clone(rows))
	if len(got) != 1 || got[0] != rows[2] {
		t.Fatal(got)
	}
	r.Device = "device"
	r.View = "compact"
	for i := range rows {
		rows[i].Device = r.Device
		rows[i].Evidence = "fixed"
	}
	doc, err := renderPage(t.Context(), "baseline.findings", &r, totals{Open: 2, Waived: 1}, rows, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(doc["result"])
	if err != nil || strings.Count(string(data), "device_key") != 1 || strings.Count(string(data), "evidence_ref") != 1 {
		t.Fatal(string(data), err)
	}
}

func TestReportGroupDrilldown(t *testing.T) {
	reg, _ := reportFixture(t)
	call := func(action string, args fields) fields {
		t.Helper()
		out, err := reg.Call(t.Context(), "baseline."+action, args, nil)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		return out
	}
	reports := call("report.list", nil)["result"].(reportPage)
	before, after := string(reports.Rows[1].Ref), string(reports.Rows[0].Ref)
	var key string
	for _, dimension := range []string{"site", "platform", "device", "rule"} {
		t.Run(dimension, func(t *testing.T) {
			menu := call("findings", fields{"report_ref": before, "group_by": dimension})
			row := menu["result"].(page[issues.Group]).Rows[0]
			if len(row.Ref) != 64 || row.Open != 1 {
				t.Fatalf("missing group: %+v", row)
			}
			detail := fields{"report_ref": before, "group_ref": row.Ref}
			data := call("findings", detail)["result"].(page[riskRow])
			if data.Total != row.Open || data.Rows[0].Finding != row.Finding {
				t.Fatal(data)
			}
			key = data.Rows[0].Device
			if got := call("gaps", detail)["result"].(page[gapRow]); got.Total != row.Gaps {
				t.Fatal(got)
			}
			detail["state"] = "waived"
			if got := call("findings", detail)["result"].(page[riskRow]); got.Total != 0 || got.Summary.Open != 1 {
				t.Fatal(got)
			}
			detail["report_ref"] = after
			if _, err := reg.Call(t.Context(), "baseline.findings", detail, nil); !errors.Is(err, op.ErrArguments) {
				t.Fatal("group reused across reports", err)
			}
		})
	}
	choices := call("sources", fields{"device_key": key})["result"].(page[sourceRow]).Rows
	var selected sourceRow
	for _, c := range choices {
		if c.SnapshotID != "" && c.Eligible && (selected.SnapshotID == "" || selected.ObservedAt.After(c.ObservedAt)) {
			selected = c
		}
	}
	if selected.SnapshotID == "" {
		t.Fatal("no eligible source")
	}
	args := fields{"snapshot_id": selected.SnapshotID, "rule": "clock.timezone", "device_key": key, "view": "compact"}
	out := call("assess", args)
	short, ok := out["result"].(page[shortAssessment])
	if !ok || len(short.Rows) != 1 || len(short.Assessment) != 64 || short.Evidence == "" {
		t.Fatal(out)
	}
	follow := func(from fields, id string) fields {
		t.Helper()
		for _, action := range from["next_actions"].([]fields) {
			if action["operation"] == "baseline."+id {
				return action["arguments"].(fields)
			}
		}
		t.Fatalf("no followup %s: %v", id, from)
		return nil
	}
	in := follow(out, "findings")
	if in["rule"] != args["rule"] || in["assessment_ref"] != short.Assessment {
		t.Fatal(in)
	}
	in["view"] = "compact"
	list := call("findings", in)
	action := follow(list, "diagnose")
	if action["assessment_ref"] != short.Assessment || action["rule"] != args["rule"] {
		t.Fatal(action)
	}
	d := call("diagnose", action)["result"].(page[diagnosis]).Rows[0]
	if d.Guidance.Purpose == "" || d.Runtime.Kind != "manual" {
		t.Fatal(d)
	}
	stale := maps.Clone(action)
	stale["assessment_ref"] = strings.Repeat("f", 64)
	restart := call("diagnose", stale)
	if restart["status"] != "partial" || restart["result"] != nil || follow(restart, "assess")["rule"] != args["rule"] {
		t.Fatal(restart)
	}
}

func TestAssessmentBindingDetectsWaiverAndPolicy(t *testing.T) {
	t.Parallel()
	r := assessmentRun{current: report.Report{Devices: []report.Device{{Results: []report.Result{{}}}}}}
	bind := func() string {
		t.Helper()
		value, err := r.assessmentBinding(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	first := bind()
	r.Limit = 1
	if first != bind() {
		t.Fatal("pagination changed identity")
	}
	r.policyDigest = evidence.DigestString("changed")
	second := bind()
	if first == second {
		t.Fatal("policy drift")
	}
	r.current.Devices[0].Results[0].Waiver = &report.Waiver{}
	if second == bind() {
		t.Fatal("waiver drift")
	}
}

func TestAssessmentSourceAndObjectDrift(t *testing.T) {
	t.Parallel()
	r := assessmentRun{current: report.Report{Devices: []report.Device{{}}}}
	before, err := r.assessmentBinding(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []report.Device{
		{Source: report.Source{Stale: true}},
		{Source: report.Source{Digest: evidence.DigestString("modified")}},
		{Source: report.Source{Identity: "verified"}},
		{Error: "unavailable"},
		{PortAccess: &baseline.PortAssessment{Ports: []baseline.PortDecision{{Name: "x"}}}},
	} {
		r.current.Devices[0] = device
		got, err := r.assessmentBinding(t.Context())
		if err != nil || got == before {
			t.Errorf("assessment still matches after change %+v (%v)", device, err)
		}
	}
}

func TestBoundRiskContinuation(t *testing.T) {
	t.Parallel()
	r := assessmentRun{}
	r.Limit, r.AssessmentRef = 1, strings.Repeat("a", 64)
	rows := []riskRow{{}, {}}
	doc, err := renderPage(t.Context(), "baseline.findings", &r, totals{}, rows, nil)
	if err != nil {
		t.Fatal(err)
	}
	in := doc["next_actions"].([]fields)[0]["arguments"].(fields)
	if in["assessment_ref"] != r.AssessmentRef {
		t.Error("lost assessment reference")
	}
	r.Revision, r.Offset = in["revision"].(string), 1
	_, err = renderPage(t.Context(), "baseline.findings", &r, totals{}, rows[:0], nil)
	if op.ErrorIssue(err).Code != "revision_changed" {
		t.Fatalf("stale page returned %v", err)
	}
}

func TestDifferentGroupsForRisksAndGaps(t *testing.T) {
	t.Parallel()
	rows := []issues.Group{{Open: 1, Ref: "risk"}, {Gaps: 1, Ref: "gap"}}
	out := groupActions(rows, "", fields{"report_ref": "fixed"}, fields{"state": "open"})
	if len(out) != 2 || out[0]["arguments"].(fields)["group_ref"] != "risk" || out[1]["arguments"].(fields)["group_ref"] != "gap" || out[1]["arguments"].(fields)["state"] != nil {
		t.Fatal(out)
	}
}

func TestPartialAssessmentRetainsCurrentLookup(t *testing.T) {
	t.Parallel()
	r := assessmentRun{}
	r.Device, r.Snapshot, r.AssessmentRef = "device", "snapshot", "assessment"
	r.Environment = "injected"
	out := followups("baseline.assess", &r, totals{Gaps: 1}, []assessmentRow{}, nil)
	if len(out) != 2 || out[0]["operation"] != "baseline.gaps" || out[0]["arguments"].(fields)["assessment_ref"] != r.AssessmentRef ||
		out[1]["operation"] != "baseline.current" || !maps.Equal(out[1]["arguments"].(fields), fields{"device_key": r.Device}) {
		t.Fatal(out)
	}
	gaps := followups("baseline.gaps", &r, totals{Gaps: 1}, []gapRow{{Device: r.Device, Recoverable: true}}, nil)
	if len(gaps) != 2 || gaps[0]["operation"] != "baseline.sources" || gaps[1]["operation"] != "baseline.current" {
		t.Fatal(gaps)
	}
}
