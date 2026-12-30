package operator

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

// Compare every possible offset, including pages spanning both a device
// boundary and a change in severity or waiver status.
func TestFleetRiskWindows(t *testing.T) {
	t.Parallel()
	byDevice := map[string][]riskRow{}
	var spans []issues.RiskSpan
	var all []riskRow
	for _, key := range []string{"c", "a", "z", "b"} {
		var rows []riskRow
		for index := range 19 {
			rank := assess.SeverityLow + assess.Severity(index%3)
			rows = append(rows, riskRow{Device: key, Rank: rank, Open: index%5 != 0, Rule: fmt.Sprint(index % 4), Object: fmt.Sprint(index)})
		}
		slices.SortFunc(rows, issues.CompareRisk)
		byDevice[key] = rows
		all = append(all, rows...)
		spans = issues.RiskSpans(spans, rows)
	}
	slices.SortFunc(all, issues.CompareRisk)
	for _, limit := range []int{1, 3, 20, 100} {
		page := fleetPage{links: map[string]evidenceLink{}}
		for _, rows := range byDevice {
			page.takeFirstRisks(report.Device{}, rows, limit)
		}
		if !slices.Equal(page.view.risks, all[:min(limit, len(all))]) {
			t.Fatal("wrong leading page", limit)
		}
		for off := 0; off <= len(all); off++ {
			var got []riskRow
			for key, ranges := range issues.SelectSpans(spans, off, limit) {
				for _, span := range ranges {
					got = append(got, byDevice[key][span.Begin:span.End]...)
				}
			}
			slices.SortFunc(got, issues.CompareRisk)
			if !slices.Equal(got, all[off:min(off+limit, len(all))]) {
				t.Fatal("wrong page", off, limit)
			}
		}
	}
}

func TestAtomicPrivateSelectorsAndEvidenceAllowlist(t *testing.T) {
	t.Parallel()
	const marker = "private-marker"
	a, err := exportedRule(marker)
	if err != nil || !validSelector(a) || strings.Contains(a, marker) {
		t.Fatal("private rule selector", err)
	}
	b, err := exportedRule(marker + "-other")
	if err != nil || !validSelector(b) || a == b {
		t.Fatal("private selector collision", err)
	}
	for _, name := range []string{marker, "custom", "custom.zzz", a + "0"} {
		if validSelector(name) {
			t.Fatal("accepted invalid selector", name)
		}
	}
	d := report.Device{Source: report.Source{Origin: marker, Identity: marker, File: marker, BatchID: marker, Digest: evidence.DigestString("config")}}
	link := configurationLink("configuration", &d, time.Now())
	gaps := []gapRow{{Rule: a, Code: "unsupported_rule"}, {Code: "stale_evidence"}}
	if err := describeGaps(gaps, &d, []report.Check{{ID: marker, Requires: []evidence.Dimension{marker, "clock"}}}); err != nil {
		t.Fatal(err)
	}
	if gaps[0].Recoverable || !gaps[1].Recoverable || !slices.Equal(gaps[0].Dimensions, []evidence.Dimension{"clock"}) {
		t.Fatal(gaps)
	}
	enc, err := json.Marshal([]any{link, gaps})
	if err != nil || strings.Contains(string(enc), marker) {
		t.Fatal("unsafe free text", err)
	}
}
