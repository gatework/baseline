package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/remediate"
)

// A scoped saved report must reproduce a private, reviewable artifact. A later
// apply must respect both the frozen scope and the operator's original digest.
func TestReviewedRemediation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	var out, errOut bytes.Buffer
	env := cli.Env{Home: root, Stdout: &out, Stderr: &errOut}
	invoke := func(args ...string) int {
		out.Reset()
		errOut.Reset()
		return cli.Run(t.Context(), args, env)
	}
	policy := filepath.Join(root, "policy.yml")
	if err := os.WriteFile(policy, []byte("layers:\n- name: ops\n  checks:\n    ntp.servers: {params: {servers: [198.51.100.50], order: any, exclusive: false}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-s", fixtures, "-p", policy, "--select", "192.0.2.11", "--check", "ntp.servers"}
	if code := invoke(append([]string{"check", "--json"}, args...)...); code != 0 {
		t.Fatalf("check code %d: %s", code, &errOut)
	}
	saved := filepath.Join(root, "report.json")
	if err := os.WriteFile(saved, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "plan")
	if code := invoke(append([]string{"remediate", "plan", "--report", saved, "-o", dir}, args...)...); code != 0 {
		t.Fatalf("plan code %d: %s", code, &errOut)
	}
	export := filepath.Join(root, "scripts")
	if code := invoke("remediate", "show", "--plan", dir, "--export", export, "--json"); code != 0 {
		t.Fatalf("show code %d: %s", code, &errOut)
	}
	var doc struct {
		Result remediate.Plan `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if err := doc.Result.Validate(); err != nil || len(doc.Result.Devices) != 1 || len(doc.Result.Waves) != 1 {
		t.Fatalf("plan did not schedule one scoped device: %v", err)
	}
	files, err := filepath.Glob(filepath.Join(export, "*", "*.cli"))
	if err != nil || len(files) != 1 {
		t.Fatalf("stage files %v: %v", files, err)
	}
	body, err := os.ReadFile(files[0])
	if err != nil || !strings.Contains(string(body), "198.51.100.50") {
		t.Fatalf("unexpected NTP script: %q %v", body, err)
	}
	if code := invoke("remediate", "apply", "--plan", dir, "--confirm", "wrong"); code == 0 || !strings.Contains(errOut.String(), "--confirm") {
		t.Fatal("digest mismatch should precede dial")
	}
	if code := invoke("remediate", "apply", "--plan", dir, "--confirm", doc.Result.Digest, "--exclude", "192.0.2.11"); code == 0 || !strings.Contains(errOut.String(), "--exclude") {
		t.Fatal("apply silently changed device scope")
	}
	path := filepath.Join(dir, "plan.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.ReplaceAll(b, []byte("198.51.100.50"), []byte("198.51.100.51")), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := invoke("remediate", "show", "--plan", dir); code == 0 {
		t.Fatal("altered plan accepted")
	}
}
