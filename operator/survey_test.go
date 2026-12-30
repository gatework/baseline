package operator_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/baseline/operator"
	"github.com/gatework/baseline/survey"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
)

func TestSurveySamplingContract(t *testing.T) {
	h := newHarness(t)
	for _, name := range []string{"survey", "survey.live", "survey.draft"} {
		fields, _ := h.tools[name].InputSchema["properties"].(map[string]any)
		samples, _ := fields["min-samples"].(map[string]any)
		exact, _ := fields["exact-endpoints"].(map[string]any)
		if samples["type"] != "integer" || samples["minimum"] != 1 || samples["default"] != survey.DefaultMinSamples || exact["type"] != "boolean" {
			t.Errorf("missing %s sampling parameters: %v", name, fields)
		}
	}
	h.call(t, "survey", map[string]any{"min-samples": 0}, "invalid")
	reg, err := op.NewRegistry(operator.OperationsForEnvironment("lab", h.root))
	if err != nil {
		t.Fatal(err)
	}
	grants, err := op.ParseGrants("plan,save")
	if err != nil {
		t.Fatal(err)
	}
	id := h.call(t, "cache.import", map[string]any{"file": "backup"}, "ok", "partial")["snapshot"]
	args := map[string]any{"snapshot": id, "exact-endpoints": true}
	doc, err := reg.Call(t.Context(), "baseline.survey.draft", args, grants)
	if err != nil || doc["status"] != "partial" || doc["artifacts"] != nil {
		t.Fatalf("partial survey status=%v artifacts=%v err=%v", doc["status"], doc["artifacts"], err)
	}
	out, err := json.Marshal(doc["result"])
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Survey  survey.Survey `json:"survey"`
		Skipped string        `json:"draft_skipped"`
		File    string        `json:"draft_file"`
	}
	if err := json.Unmarshal(out, &result); err != nil || result.Skipped != "no_recommendations" || result.File != "" {
		t.Fatalf("partial draft %v %.300s", err, out)
	}
	if result.Survey.MinSamples != 3 || !result.Survey.ExactEndpoints {
		t.Fatalf("options %+v", result.Survey)
	}
	files, err := os.ReadDir(h.root)
	if err != nil || len(files) != 2 {
		t.Fatalf("empty artifact: %+v %v", files, err)
	}
}

func TestSurveyDraftArtifact(t *testing.T) {
	h := newHarness(t)
	d := device.Device{ID: "leaf", Name: "LAB2-LEF01", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.21")}
	st, err := store.Open(filepath.Join(h.root, "strong"))
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(t.Context(), st, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile("../testdata/backup/LAB2-LEF01-192.0.2.21.txt")
	if err != nil {
		t.Fatal(err)
	}
	row, err := backup.Save(t.Context(), st, d, body, time.Now(), cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Finish(t.Context(), st, []backup.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	id := h.call(t, "cache.import", map[string]any{"file": "strong"}, "ok", "partial")["snapshot"]
	args := map[string]any{"snapshot": id, "min-samples": 1, "exact-endpoints": true}
	result := h.call(t, "survey.draft", args, "ok", "partial")
	ref, _ := result["draft_file"].(string)
	if !filepath.IsLocal(ref) || result["draft_skipped"] != nil {
		t.Fatalf("draft file %q", ref)
	}
	data, err := os.ReadFile(filepath.Join(h.root, ref))
	if err != nil || !bytes.Contains(data, []byte("port=123 vrf=management")) {
		t.Fatalf("draft contents %q, %v", data, err)
	}
}
