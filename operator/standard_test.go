package operator_test

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/baseline/survey"
)

func TestStandardExplicitSamplingDefaults(t *testing.T) {
	h := newHarness(t)
	root := filepath.Join(t.TempDir(), "gatework")
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	t.Setenv("GATEWORK_CONFIG_HOME", "")
	t.Setenv("GATEWORK_DATA_HOME", "")
	dir := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		filepath.Join(root, "gatework.yml"):   "layout_version: 4\n",
		filepath.Join(dir, "environment.yml"): "inventory: inventory.yml\n",
		filepath.Join(dir, "baseline.yml"):    "{}\n",
		filepath.Join(dir, "inventory.yml"):   "devices:\n  - {id: leaf, name: LAB2-LEF01, mgmt: 192.0.2.21, platform: cisco_nxos}\n",
	} {
		if err := os.WriteFile(name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	id := h.call(t, "cache.import", map[string]any{"file": "backup"}, "ok", "partial")["snapshot"]
	args := map[string]any{"snapshot": id, "select": []string{"id=leaf"}, "check": "ntp.servers", "params": map[string]any{"min": 1}}
	before := h.call(t, "standard.preview", args, "ok")
	if before["preview_sha256"] == nil || before["plans_reviewed"] != false {
		t.Fatal("missing preview or ambiguous plan status")
	}
	for _, samples := range []any{survey.DefaultMinSamples, float64(survey.DefaultMinSamples), json.Number("3")} {
		withDefaults := maps.Clone(args)
		withDefaults["min-samples"], withDefaults["quorum"], withDefaults["exact-endpoints"] = samples, 0.6, false
		got := h.call(t, "standard.preview", withDefaults, "ok")
		if got["preview_sha256"] != before["preview_sha256"] {
			t.Error("explicit schema defaults changed preview")
		}
	}
	for key, value := range map[string]any{"min-samples": 1, "quorum": 0.9, "exact-endpoints": true} {
		bad := maps.Clone(args)
		bad[key] = value
		h.call(t, "standard.preview", bad, "invalid")
	}
	args["name"], args["confirmed_preview_sha256"] = "literal", before["preview_sha256"]
	args["quorum"], args["min-samples"], args["exact-endpoints"] = json.Number("0.60"), 3, false
	saved := h.call(t, "standard.save", args, "ok")
	if saved["preview_sha256"] != before["preview_sha256"] || saved["name"] != "literal" || saved["plans_reviewed"] != false {
		t.Fatal("unexpected saved preview")
	}
}

func TestStandardLocalOnlyFlags(t *testing.T) {
	h := newHarness(t)
	for _, name := range []string{"standard.show", "standard.preview", "standard.save"} {
		properties := h.tools[name].InputSchema["properties"].(map[string]any)
		for _, key := range []string{"from", "review-plan", "saved"} {
			if _, exposed := properties[key]; exposed {
				t.Errorf("%s exposed %s", name, key)
			}
		}
	}
}
