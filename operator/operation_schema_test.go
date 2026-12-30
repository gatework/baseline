package operator_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/baseline/operator"
	op "github.com/gatework/netops/v2/operator"
)

// The registry validates the wire document, including identity and file digests
// on available members of a partially observed inventory.
func TestSnapshotAndAssessmentOutputSchemas(t *testing.T) {
	h := newHarness(t)
	inventory := filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "environments", "devices.yml")
	f, err := os.OpenFile(inventory, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("  - {id: absent, name: LAB2-LEF99, mgmt: 192.0.2.99, platform: cisco_nxos}\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	registry, err := op.NewRegistry(operator.OperationsForEnvironment("lab", h.root))
	if err != nil {
		t.Fatal(err)
	}
	grants, err := op.ParseGrants("collect")
	if err != nil {
		t.Fatal(err)
	}
	call := func(name string, args map[string]any) map[string]any {
		t.Helper()
		doc, err := registry.Call(t.Context(), "baseline."+name, args, grants)
		if err != nil {
			t.Fatalf("%s failed schema validation: %v", name, err)
		}
		payload, err := json.Marshal(doc["result"])
		if err != nil {
			t.Fatal(err)
		}
		var result map[string]any
		if err := json.Unmarshal(payload, &result); err != nil {
			t.Fatalf("%s returned an invalid document: %v", name, err)
		}
		return result
	}

	imported := call("cache.import", map[string]any{"file": "backup"})
	id, _ := imported["snapshot"].(string)
	view := call("snapshot.show", map[string]any{"target": id})
	if view["snapshot_id"] != id || id == "" {
		t.Fatal("snapshot identity missing")
	}
	counts, _ := view["counts"].(map[string]any)
	if counts["available"] != float64(1) || counts["missing"] != float64(1) {
		t.Errorf("snapshot coverage: %v", counts)
	}
	impact := call("policy.impact", map[string]any{"snapshot": id, "policy": "policy.yml", "check": []any{"ntp.servers"}})
	if impact["policy_basis"] != "trial" || impact["snapshot_id"] != id || impact["standard_sha256"] == nil ||
		impact["policy_sha256"] == nil || impact["revision"] == nil {
		t.Fatalf("incomplete trial provenance: %v", impact)
	}
	checked := call("check", map[string]any{"snapshot": id, "check": []any{"ntp.servers"}})
	records, _ := checked["devices"].([]any)
	if len(records) != 2 {
		t.Fatalf("reported devices: %d", len(records))
	}
}

func TestStdioEnvironmentBindsFormalReport(t *testing.T) {
	h := newHarness(t)
	snapshot := h.call(t, "cache.import", map[string]any{"file": "backup"}, "ok", "partial")["snapshot"]
	registry, err := op.NewRegistry(operator.Operations())
	if err != nil {
		t.Fatal(err)
	}
	for _, explicit := range []bool{true, false} {
		args := map[string]any{"snapshot": snapshot, "check": []string{"ntp.servers"}}
		if explicit {
			args["environment"] = "lab"
		} else {
			t.Setenv("GATEWORK_ENVIRONMENT", "lab")
		}
		doc, err := registry.Call(t.Context(), "baseline.check", args, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(doc["result"])
		if err != nil {
			t.Fatal(err)
		}
		var report struct {
			Environment string
			Basis       string `json:"policy_basis"`
		}
		if err = json.Unmarshal(raw, &report); err != nil || report.Environment != "lab" || report.Basis != "formal" {
			t.Fatalf("explicit=%t %s %v", explicit, raw, err)
		}
	}
}
