package cli

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
)

func TestIssueNavigation(t *testing.T) {
	t.Parallel()
	prefix := strings.Repeat("a", 12)
	rows := make([]issueRow, 2)
	rows[0].Finding = prefix + "fc01"
	rows[1].Finding = prefix + "fd02"
	if got := shortFinding(rows[0].Finding, rows); got != prefix+"fc" {
		t.Fatalf("ambiguous prefix %s", got)
	}
	nav := []string{"--environment=lab", "--settings=lab folder/test.yml", "--from", "shift", "--select", "device"}
	if got := issueSettings(nav, "lab"); !slices.Equal(got, nav[:2]) {
		t.Fatalf("changed settings %q", got)
	}
	if got := issueSettings(nav[1:], "lab"); !slices.Equal(got, []string{nav[1], "--environment", "lab"}) {
		t.Fatalf("lost bound environment %q", got)
	}
}

func TestIssueUnsupportedAndReference(t *testing.T) {
	t.Parallel()
	var d report.Device
	d.Device.Name = "SW1"
	d.Device.Mgmt = netip.MustParseAddr("192.0.2.1")
	d.Source.Origin = cache.SourceReused
	d.Source.TimeBasis = report.TimeObservation
	d.Source.CapturedAt = time.Unix(1712000000, 0)
	v := issues.Projection{
		States: []issues.RuleState{{Status: report.StatusUnsupported}},
		Gaps:   []issues.Gap{{Device: "device", Rule: "service.ssh", Code: "unsupported_rule"}},
	}
	q := newIssueQuery("gaps", issueOptions{includeReference: true, limit: 2}, time.Unix(1712000100, 0), nil)
	r := &q.result
	reason := r.Summary.count(&d, v, q.at)
	q.appendGaps(&d, nil, v.Gaps, reason)
	r.setScope(false, true)
	if !r.ScopePartial || r.Summary.Unsupported != 1 || r.Summary.GapDevices != 1 || r.Summary.Gaps != 1 || r.Summary.ReferenceOnly != 1 || len(r.Gaps) != 2 || r.Gaps[0].Kind != "gap" || r.Gaps[1].Kind != "reference_only" || r.Gaps[1].Code != "reused" || r.Gaps[1].Basis != report.TimeObservation || !r.Gaps[1].RecordedAt.Equal(d.Source.CapturedAt) {
		t.Fatalf("missing platform and provenance distinctions: %+v", r)
	}
	var text strings.Builder
	renderGapList(&text, r, []string{"--environment=lab"})
	if !strings.Contains(text.String(), "capabilities") || !strings.Contains(text.String(), "仅供参考") || strings.Contains(text.String(), "补采") || strings.Contains(text.String(), "--live") {
		t.Fatalf("wrong action for unsupported rule: %s", text.String())
	}
}

func TestIssueNoAssessmentIsNotCompliance(t *testing.T) {
	t.Parallel()
	var d report.Device
	d.Source.Origin = cache.SourceReused
	var r issueResult
	v := issues.Projection{Waived: 2, States: []issues.RuleState{{Status: report.StatusWaived}, {Status: report.StatusDisabled}, {Status: report.StatusNotApplicable}}}
	r.Summary.count(&d, v, time.Unix(1712000100, 0))
	r.setScope(false, false)
	var text strings.Builder
	renderScope(&text, &r)
	if r.ResultStatus() != "ok" || r.Summary.Assessed != 0 || r.Summary.WaivedChecks != 1 || r.Summary.Waived != 2 || r.Summary.Disabled != 1 || r.Summary.NotApplicable != 1 || !strings.Contains(text.String(), "不能据此认定合规") {
		t.Fatalf("unassessed selection: %+v %s", r.Summary, text.String())
	}
}
