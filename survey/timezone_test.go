package survey_test

import (
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/survey"
)

func TestDraftTimezoneSeconds(t *testing.T) {
	t.Parallel()
	rows := []survey.Sample{sample("one", "", "", nil, ""), sample("two", "", "", nil, "")}
	for _, row := range rows {
		row.Posture.Time.Timezone = baseline.Timezone{Offset: -30 * time.Second, Set: true}
	}
	s := build(t, rows, 1)
	d, _ := s.Lookup("clock.timezone", "global")
	if !d.Reached || d.Consensus != "-00:00:30" {
		t.Errorf("lost seconds in distribution: %+v", d)
	}
	body, err := s.Draft()
	if err != nil || !strings.Contains(string(body), "-00:00:30") {
		t.Fatalf("lost seconds in policy draft: %s %v", body, err)
	}
	if _, err := policy.Decode(body); err != nil {
		t.Fatal(err)
	}
}
