package cli_test

import (
	"encoding/json"
	"testing"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/survey"
)

func TestSurveyFileTimeIsReferenceOnly(t *testing.T) {
	t.Parallel()
	code, out, diag := runStreams(t, "survey", fixtureBackup, fixtures, "--select", "LAB1-10-SW01", "--draft", "-", "--json")
	var doc struct {
		Freshness []report.Source
		Result    struct {
			Survey       survey.Survey
			Draft        string
			DraftSkipped string `json:"draft_skipped"`
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != cli.ExitIncomplete || len(doc.Freshness) != 1 || doc.Freshness[0].TimeBasis != report.TimeFile {
		t.Fatalf("survey exit %d, freshness %+v, error %v, stderr %q", code, doc.Freshness, err, diag)
	}
	d, ok := doc.Result.Survey.Lookup("ntp.servers", "global")
	if !ok || d.Reached || d.Unknown != 1 || len(d.ReferenceValues) != 1 || len(d.Values) != 0 || doc.Result.Draft != "" || doc.Result.DraftSkipped != "no_recommendations" {
		t.Fatalf("unverified survey: %+v, draft %q", d, doc.Result.Draft)
	}
}
