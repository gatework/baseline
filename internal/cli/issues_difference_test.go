package cli

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestIssueEndpointDifferenceReachesPreview(t *testing.T) {
	t.Parallel()
	const policy = `environment: lab
policy:
  layers:
    - name: time
      checks:
        ntp.servers: {params: {endpoints: ["198.51.100.10 source=LoopBack1234", "198.51.100.11"], order: any}}
`
	f, _, rows := previewFixture(t, "ntp.servers", timeRepairConfig, policy)
	if len(rows) != 1 {
		t.Fatalf("expected one association difference, got %d", len(rows))
	}
	id := rows[0].Finding
	code, raw := f.command(t, "issues", "show", id, "--from", "shift")
	var doc struct{ Result issueResult }
	if code != ExitFindings || json.Unmarshal(raw, &doc) != nil || doc.Result.Detail == nil || bytes.Contains(raw, []byte("LoopBack1234")) {
		t.Fatalf("could not safely project endpoint difference, exit %d", code)
	}
	// A different explicit source on an already configured host cannot be
	// treated as an independently addable peer. Even a blocked preview
	// must carry the same safe diagnosis as the original issue.
	code, raw = f.command(t, "issues", "repair-preview", id, "--from", "shift")
	var preview struct{ Result RepairAssessment }
	if code != ExitIncomplete || json.Unmarshal(raw, &preview) != nil || preview.Result.State != "blocked" ||
		preview.Result.Script || preview.Result.Qualified || bytes.Contains(raw, []byte("LoopBack1234")) ||
		bytes.Contains(raw, []byte("198.51.100.")) {
		t.Fatalf("unexpected preview status %d or unsafe projection", code)
	}
	fact := doc.Result.Detail.Fact
	if fact == nil || fact.Endpoint == nil || fact.Endpoint.Position != 1 || fact.Endpoint.SameHostCount != 1 ||
		!slices.Equal(fact.Endpoint.Differences, []string{"source"}) || !reflect.DeepEqual(fact, preview.Result.Fact) {
		t.Fatalf("inconsistent diagnosis or review: %+v", fact)
	}
	var out strings.Builder
	writeFactDetails(&out, fact)
	if !strings.Contains(out.String(), "策略端点第 1 项") || !strings.Contains(out.String(), "差异项 源接口") {
		t.Fatalf("human detail %q", out.String())
	}
}
