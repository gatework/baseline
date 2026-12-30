package operator_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/collection"
	op "github.com/gatework/netops/v2/operator"
)

type harness struct {
	root  string
	tools map[string]op.Operation
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	home, root := t.TempDir(), t.TempDir()
	config := filepath.Join(home, "etc")
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", config)
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "foreign")
	t.Setenv("BASELINE_CONFIG", "")
	files := map[string]string{
		filepath.Join(config, "environments", "lab.yml"):     "inventory: devices.yml\n",
		filepath.Join(config, "environments", "devices.yml"): "devices:\n  - {id: leaf, name: LAB2-LEF01, mgmt: 192.0.2.21, platform: cisco_nxos}\n",
	}
	body, err := os.ReadFile("../testdata/backup/LAB2-LEF01-192.0.2.21.txt")
	if err != nil {
		t.Fatal(err)
	}
	files[filepath.Join(root, "backup", "LAB2-LEF01-192.0.2.21.txt")] = string(body)
	policy, err := os.ReadFile("../examples/policy.yml")
	if err != nil {
		t.Fatal(err)
	}
	files[filepath.Join(root, "policy.yml")] = string(policy)
	for path, data := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h := &harness{root: root, tools: map[string]op.Operation{}}
	for _, item := range operator.OperationsForEnvironment("lab", root) {
		h.tools[strings.TrimPrefix(item.ID, "baseline.")] = item
	}
	return h
}

func (h *harness) call(t *testing.T, name string, args map[string]any, want ...string) map[string]any {
	t.Helper()
	tool, ok := h.tools[name]
	if !ok {
		t.Fatal(name)
	}
	d, err := tool.Invoke(t.Context(), args)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	// Artifact receipts preserve JSON numbers as json.Number while direct
	// operations retain the native Go type. Verify the public wire shape.
	var reply struct {
		Schema    string         `json:"schema"`
		Operation string         `json:"operation"`
		Version   int            `json:"result_version"`
		RequestID string         `json:"request_id"`
		Status    string         `json:"status"`
		Result    map[string]any `json:"result"`
	}
	if err := json.Unmarshal(b, &reply); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(want, reply.Status) || reply.Schema != "gatework.operation.v2" || reply.Operation != "baseline."+name || reply.Version != 1 || reply.RequestID == "" {
		t.Fatalf("%s = %s", name, b)
	}
	return reply.Result
}

func TestArtifactsAndCatalog(t *testing.T) {
	h := newHarness(t)
	for id, tool := range h.tools {
		fields, _ := tool.InputSchema["properties"].(map[string]any)
		for _, k := range []string{"inventory", "env-file", "settings", "environment", "output", "collection-dir", "confirm", "live", "offline"} {
			if fields[k] != nil {
				t.Errorf("%s exposes %s", id, k)
			}
		}
		if fields["policy"] != nil && !strings.HasPrefix(id, "check.trial") && id != "policy.impact" {
			t.Errorf("%s exposes trial policy", id)
		}
		if strings.HasSuffix(id, ".live") && tool.Effect != "collect" {
			t.Errorf("%s online grant %s", id, tool.Effect)
		}
	}
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"change.verify", map[string]any{"reference": strings.Repeat("f", 64)}},
		{"check.trial", map[string]any{"policy": "../policy.yml"}},
		{"policy.impact", map[string]any{"snapshot": strings.Repeat("a", 64), "policy": "../policy.yml"}},
		{"change.export", map[string]any{}},
		{"change.show_file", map[string]any{"file": "/tmp/plan"}},
		{"survey", map[string]any{"quorum": 0}},
		{"settings.show", map[string]any{"environment": "foreign"}},
	} {
		h.call(t, tc.name, tc.args, "invalid")
	}
	if err := os.Symlink("backup", filepath.Join(h.root, "link")); err != nil {
		t.Fatal(err)
	}
	h.call(t, "cache.import.preview", map[string]any{"file": "link"}, "invalid")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.tools["check"].Invoke(ctx, nil); err == nil {
		t.Fatal("cancelled check succeeded")
	}
}

func TestReportExportAndReplay(t *testing.T) {
	h := newHarness(t)
	r := h.call(t, "cache.import", map[string]any{"file": "backup"}, "ok", "partial")
	id, _ := r["snapshot"].(string)
	if len(id) != 64 {
		t.Fatalf("no configuration snapshot: %+v", r)
	}
	for _, format := range []string{"json", "xlsx", "matrix"} {
		res := h.call(t, "report.export", map[string]any{"format": format, "snapshot": id, "check": []any{"ntp.servers"}}, "ok", "findings", "partial")
		file, _ := res["path"].(string)
		if !filepath.IsLocal(file) {
			t.Fatal(res)
		}
		body, err := os.ReadFile(filepath.Join(h.root, file))
		if err != nil {
			t.Fatal(err)
		}
		switch format {
		case "json":
			var native struct {
				Schema        string
				Operation     string
				RequestID     string `json:"request_id"`
				ResultVersion int    `json:"result_version"`
				Result        struct{ Devices []any }
			}
			if err := json.Unmarshal(body, &native); err != nil || native.Schema != "gatework.operation.v2" || native.Operation != "baseline.report" || native.RequestID == "" || native.ResultVersion != 1 || len(native.Result.Devices) != 1 {
				t.Fatalf("%s: %v", file, err)
			}
			h.call(t, "explain", map[string]any{"report": file, "target": "ntp.servers", "device": "LAB2-LEF01"}, "ok", "partial")
		case "xlsx":
			if _, err := zip.NewReader(bytes.NewReader(body), int64(len(body))); err != nil {
				t.Fatal(err)
			}
		case "matrix":
			if len(bytes.TrimSpace(body)) == 0 || json.Valid(body) {
				t.Fatal("missing matrix")
			}
		}
	}
	trial := h.call(t, "check.trial.export", map[string]any{"snapshot": id, "check": []any{"ntp.servers"}, "policy": "policy.yml"}, "ok", "partial", "findings")
	path, _ := trial["path"].(string)
	provenance, err := os.ReadFile(filepath.Join(h.root, filepath.Dir(path), "provenance.json"))
	if err != nil || !bytes.Contains(provenance, []byte("policy_sha256")) {
		t.Fatalf("trial provenance: %s, %v", provenance, err)
	}
}

func TestCollectionExclusionPrecedesNetworkAccess(t *testing.T) {
	h := newHarness(t)
	path := filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "environments", "devices.yml")
	if err := os.WriteFile(path, []byte("devices:\n  - {id: local, mgmt: 127.0.0.1, platform: h3c, site: lab}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"collect", "check.collect", "report.collect"} {
		item := h.tools[id]
		props, _ := item.InputSchema["properties"].(map[string]any)
		if props["exclude"] == nil {
			t.Fatal(id, "missing exclusion")
		}
		doc, err := item.Invoke(t.Context(), map[string]any{"select": []string{"site=lab"}, "exclude": []string{"id=local"}})
		// collect returns an empty collection receipt. The assessment
		// commands have no report to return when selection is empty.
		status, issue := "failed", "no_targets"
		if id == "collect" {
			status, issue = "partial", "partial"
		}
		if err != nil || doc["schema"] != "gatework.operation.v2" || doc["operation"] != "baseline."+id || doc["result_version"] != 1 || doc["status"] != status {
			t.Fatalf("%s: %v %v", id, doc, err)
		}
		issues, err := json.Marshal(doc["issues"])
		if err != nil || !bytes.Contains(issues, []byte(`"code":"`+issue+`"`)) {
			t.Fatalf("%s lost reason: %s", id, issues)
		}
		if id != "collect" && (!bytes.Contains(issues, []byte(`"field":"select"`)) || !bytes.Contains(issues, []byte(`"reason":"no_match"`))) {
			t.Fatalf("%s lost selection diagnostics: %s", id, issues)
		}
		raw, err := json.Marshal(doc["result"])
		if err != nil {
			t.Fatal(err)
		}
		if (id == "collect") == bytes.Equal(raw, []byte("null")) {
			t.Fatalf("%s: unexpected result %s", id, raw)
		}
		if bytes.Contains(raw, []byte("127.0.0.1")) {
			t.Fatalf("%s returned excluded device: %s", id, raw)
		}
	}
}

func TestSettingsArtifactPoliciesShareTheRequestScope(t *testing.T) {
	h := newHarness(t)
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	outside := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(outside, []byte("layers: []"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(h.root, "linked.yml")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, reference, status string }{
		{"relative", "policy.yml", "ok"},
		{"relative-dot", "./policy.yml", "ok"},
		{"absent", "absent.yml", "invalid"},
		{"link", "linked.yml", "invalid"},
		{"absolute", outside, "invalid"},
		{"traversal", "../policy.yml", "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(h.root, "settings.yml"), []byte("environment: lab\npolicy: "+tc.reference+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			for _, action := range []string{"settings.validate", "settings.import.preview"} {
				h.call(t, action, map[string]any{"file": "settings.yml"}, tc.status)
				files, err := os.ReadDir(temp)
				if err != nil || len(files) != 0 {
					t.Fatalf("private staging directory: %v %v", files, err)
				}
			}
		})
	}
}

func TestMetadataQueriesNeedNoEvidence(t *testing.T) {
	h := newHarness(t)
	config := filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "baseline.yml")
	if err := os.WriteFile(config, []byte("environment: lab\nsnapshot: "+strings.Repeat("a", 64)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		op   string
		args map[string]any
	}{
		{"checks", map[string]any{"topic": []string{"ntp"}}},
		{"checks", map[string]any{"topics": true, "topic": []string{"ntp"}}},
		{"capabilities", map[string]any{}},
	} {
		tool := h.tools[tc.op]
		doc, err := tool.Invoke(t.Context(), tc.args)
		if err != nil || doc["status"] != "ok" {
			t.Fatalf("%s: %v %v", tc.op, doc["status"], err)
		}
		data, err := json.Marshal(doc["result"])
		if err != nil {
			t.Fatal(err)
		}
		var rows []map[string]any
		if err = json.Unmarshal(data, &rows); err != nil || len(rows) == 0 {
			t.Fatal(err)
		}
		for _, row := range rows {
			if tc.op == "checks" && row["topic"] != "ntp" {
				t.Fatalf("wrong rule topic: %v", row)
			}
			if tc.op == "capabilities" && (row["deploy"] != false || row["readback"] == true && row["audit"] != true) {
				t.Fatalf("bad capability: %v", row)
			}
		}
	}
}

func TestMetadataDiagnostics(t *testing.T) {
	h := newHarness(t)
	for _, topics := range []bool{false, true} {
		_, err := h.tools["checks"].Invoke(t.Context(), map[string]any{"topic": []string{"private-value"}, "topics": topics})
		issue := op.ErrorIssue(err)
		if err == nil || issue.Code != "invalid_arguments" || issue.Field != "topic" || issue.Reason != "unknown" || strings.Contains(err.Error(), "private-value") {
			t.Fatalf("query diagnostic = %+v, err = %v", issue, err)
		}
	}
	config := filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "baseline.yml")
	if err := os.WriteFile(config, []byte("unexpected_field: private-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"checks", "capabilities"} {
		_, err := h.tools[name].Invoke(t.Context(), map[string]any{})
		if err == nil || op.ErrorIssue(err).Code != "invalid_config" || strings.Contains(err.Error(), config) {
			t.Fatalf("settings error for %s = %v", name, err)
		}
	}
}

func TestScopedCollectionPreviewIsOffline(t *testing.T) {
	h := newHarness(t)
	path := filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "environments", "devices.yml")
	if err := os.WriteFile(path, []byte("devices:\n  - {id: LAB1-10-SW01, name: LAB1-10-SW01, mgmt: 192.0.2.11, platform: h3c}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bound := range []bool{false, true} {
		args := map[string]any{"select": []any{"id=LAB1-10-SW01"}, "dimension": []any{"configuration"}}
		tool := h.tools["collect.preview"]
		if !bound {
			for _, item := range operator.Operations() {
				if item.ID == "baseline.collect.preview" {
					tool = item
				}
			}
			args["environment"] = "lab"
		}
		doc, err := tool.Invoke(t.Context(), args)
		preview, decodeErr := collection.DecodePreview(doc)
		if err != nil || decodeErr != nil || len(preview.Targets) != 1 || preview.Targets[0].ID != "LAB1-10-SW01" || !slices.Equal(preview.Dimensions, []string{"configuration"}) {
			t.Fatalf("bound=%v: %v %v %v", bound, doc, decodeErr, err)
		}
	}
}

func TestFileReviewRoute(t *testing.T) {
	t.Parallel()
	for _, catalog := range [][]op.Operation{operator.Operations(), operator.OperationsForEnvironment("lab", t.TempDir())} {
		i := slices.IndexFunc(catalog, func(o op.Operation) bool { return o.ID == "baseline.change.show_file" })
		if i < 0 {
			t.Fatal("file review missing from catalog")
		}
		if got := catalog[i].Route; !slices.Equal(got, []string{"baseline", "change", "--show", "FILE"}) {
			t.Errorf("file review route = %q", got)
		}
	}
}

func TestRestrictedStandardGovernance(t *testing.T) {
	h := newHarness(t)
	for _, name := range []string{"standard.publish", "standard.rollback", "change.register_manual"} {
		if _, ok := h.tools[name]; ok {
			t.Fatalf("unexpected operator capability %s", name)
		}
	}
	for _, name := range []string{"status", "waivers", "standard.show", "standard.suggest", "standard.preview", "standard.save"} {
		tool, ok := h.tools[name]
		if !ok {
			t.Fatal(name)
		}
		perm, scope := tool.ManagedAccess()
		want := "sensitive_read"
		if name == "standard.save" {
			want = "plan+save+sensitive_read"
		}
		if perm != want || scope != "environment" {
			t.Errorf("%s %s %s", name, perm, scope)
		}
		if !strings.HasPrefix(name, "standard.") {
			continue
		}
		props := tool.InputSchema["properties"].(map[string]any)
		for _, key := range []string{"ticket", "rollback", "owner", "waiver", "expires", "reason", "confirm", "policy"} {
			if props[key] != nil {
				t.Errorf("%s exposed %s", name, key)
			}
		}
		if name == "standard.save" {
			required := tool.InputSchema["required"].([]string)
			if props["exclude"] != nil || props["confirmed_preview_sha256"] == nil || !slices.Contains(required, "confirmed_preview_sha256") {
				t.Fatal("unsafe standard save")
			}
		}
	}
	args := map[string]any{"select": []string{"site=LAB1"}, "check": "ntp.servers", "params": map[string]any{"min": 1}, "snapshot": strings.Repeat("a", 64), "name": "trial"}
	h.call(t, "standard.save", args, "invalid")
	args["confirm"] = strings.Repeat("a", 64)
	h.call(t, "standard.save", args, "invalid")
}
