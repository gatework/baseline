package remediate

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

func reviewBinding(name string) FindingBinding {
	return FindingBinding{Finding: string(evidence.DigestString(name)), Object: string(evidence.DigestString("object-" + name)), Rule: "ntp.servers"}
}

func reviewAction(bindings ...FindingBinding) Action {
	return Action{Rules: []assess.RuleID{"ntp.servers"}, Status: Manual, Findings: bindings, Stages: []Stage{{Name: "align", Verify: "ntp_sync", Commands: []change.Command{{Text: "review only"}}}}}
}

func reviewPlan(t *testing.T, actions ...Action) Plan {
	t.Helper()
	p := Plan{Schema: PlanSchema, Devices: []DevicePlan{{
		Device: device.Device{ID: "sample"}, SourceEnvironment: "sample", Snapshot: evidence.DigestString("snapshot"),
		SourceTimeBasis: report.TimeObservation, SourceOrigin: cache.SourceStored, CapturedAt: time.Now().Add(-time.Minute),
		PolicyDigest: evidence.DigestString("policy"), SourceDigest: evidence.DigestString("config"), Actions: actions,
	}}}
	var err error
	p.Digest, err = p.checksum()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBindReviewTransitive(t *testing.T) {
	t.Parallel()
	a, b, c, d := reviewBinding("a"), reviewBinding("b"), reviewBinding("c"), reviewBinding("d")
	p := reviewPlan(t, reviewAction(a, b), reviewAction(b, c), reviewAction(d))
	digest := evidence.DigestString("report")
	if len(RelatedActions(p.Devices[0].Actions, a.Finding)) != 2 {
		t.Fatal("transitive scope omitted")
	}
	for _, ids := range [][]string{nil, {a.Finding}, {a.Finding, b.Finding}, {a.Finding, b.Finding, c.Finding, c.Finding}, {d.Finding, reviewBinding("missing").Finding}} {
		failed, err := BindReview([]Plan{p}, digest, ids)
		if !errors.Is(err, ErrInvalid) || failed.Digest != "" {
			t.Fatal("incomplete action set was signed")
		}
	}
	ids := []string{c.Finding, b.Finding, a.Finding}
	q, err := BindReview([]Plan{p}, digest, ids)
	if err != nil || len(q.Devices[0].Actions) != 2 || len(p.Devices[0].Actions) != 3 || !slices.IsSorted(q.SelectedFindings) {
		t.Fatalf("selection: %+v %v", q, err)
	}
	if err = p.Validate(); err != nil {
		t.Fatalf("input was mutated: %v", err)
	}
	c.Waived = true
	p = reviewPlan(t, reviewAction(a, b), reviewAction(b, c))
	if _, err = BindReview([]Plan{p}, digest, ids); !errors.Is(err, ErrInvalid) {
		t.Fatal("waived sibling accepted")
	}
}

func TestBindReviewLegacyDigests(t *testing.T) {
	t.Parallel()
	for schema := 1; schema <= 4; schema++ {
		p := Plan{Schema: schema}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var old struct {
			Schema  int          `json:"schema"`
			Digest  string       `json:"digest"`
			Devices []DevicePlan `json:"devices"`
			Waves   [][]string   `json:"waves"`
		}
		if err = json.Unmarshal(raw, &old); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(old)
		if err != nil {
			t.Fatal(err)
		}
		p.Digest = string(evidence.DigestOf(body))
		if err = p.Validate(); err != nil {
			t.Fatalf("schema %d is no longer readable: %v", schema, err)
		}
		if _, err = BindReview([]Plan{p}, evidence.DigestString("report"), nil); !errors.Is(err, ErrInvalid) {
			t.Fatal("legacy plan was reissued")
		}
	}
}
