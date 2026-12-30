package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/baseline/internal/cli"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/inventory"
)

func TestNamedCheck(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	env := cli.Env{Home: t.TempDir(), Stdout: &out, Stderr: &diag}
	layout := nboot.Env{App: "baseline", Home: env.Home}
	dir := filepath.Join(layout.EnvironmentDir("fixture"), "artifacts")
	exec := func(args ...string) int {
		t.Helper()
		out.Reset()
		diag.Reset()
		cmd := []string{"check", fixtureBackup, fixtures, "--offline", "--select", "LAB1-*", "--check", "service.telnet"}
		return runFixtureCLI(t, append(cmd, args...), env)
	}
	if code := exec("--json"); code != cli.ExitOK {
		t.Fatalf("check: %d %s %s", code, &out, &diag)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only check created artifacts: %v", err)
	}
	if code := exec("--save", "shift-1", "--fail-on", "low", "--json"); code != cli.ExitFindings {
		t.Fatalf("saved check: %d %s %s", code, &out, &diag)
	}
	var receipt struct {
		operationHeader
		Result struct {
			Name, Environment string
			Manifest          evidence.Digest `json:"manifest_sha256"`
			Parts, Devices    int
		}
	}
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil || !receipt.matches("check") ||
		receipt.Result.Name != "shift-1" || receipt.Result.Environment != "fixture" ||
		receipt.Result.Parts < 1 || receipt.Result.Devices == 0 || strings.Contains(out.String(), env.Home) {
		t.Fatalf("expected compact named receipt: %v %s", err, &out)
	}
	path := filepath.Join(dir, "shift-1", "manifest.json")
	manifest, err := os.ReadFile(path)
	if err != nil || receipt.Result.Manifest != evidence.DigestOf(manifest) {
		t.Fatalf("manifest mismatch: %v", err)
	}
	profile, err := layout.ReadEnvironment(t.Context(), "fixture", "")
	if err != nil {
		t.Fatal(err)
	}
	members, err := inventory.ReadFile(t.Context(), profile.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := cli.ReadAssessment(t.Context(), dir, "shift-1", "fixture", "", members)
	if err != nil || len(saved.Report.Devices) != receipt.Result.Devices || len(saved.Report.Checks) != 1 {
		t.Fatalf("replay of named assessment failed: %v", err)
	}
	if code := exec("--save", "shift-1", "--json"); code != cli.ExitUsage || !hasIssue(out.String(), "report_exists") {
		t.Fatalf("duplicate name: %d %s %s", code, &out, &diag)
	}
	again, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(manifest, again) {
		t.Fatalf("original receipt no longer valid: %v", err)
	}
	if code := exec("--save", "shift_2"); code != cli.ExitOK || !strings.Contains(out.String(), "已保存报告 shift_2") ||
		!strings.Contains(out.String(), "issues list") || !strings.Contains(out.String(), "--from shift_2") {
		t.Fatalf("missing hand-off: %d %s %s", code, &out, &diag)
	}
}

func TestNamedCheckRejectsInvalidInput(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"--save="}, {"--save", "../leak"}, {"--save", "a/b"}, {"--save", ".hidden"},
		{"--save", "a b"}, {"--save", "a;b"}, {"--save", strings.Repeat("a", 65)},
		{"--save", "x", "--live"}, {"--save", "x", "--collect", "--all"},
		{"--save", "x", "--policy", "trial.yml"}, {"--save", "x", "--export", "foo.xlsx"},
		{"--save", "x", "--format", "matrix"},
	} {
		var out, diag bytes.Buffer
		code := cli.Run(t.Context(), append([]string{"check"}, args...), cli.Env{Home: t.TempDir(), Stdout: &out, Stderr: &diag})
		if code != cli.ExitUsage || !strings.Contains(diag.String(), "--save") {
			t.Errorf("%v: %d %s %s", args, code, &out, &diag)
		}
	}
	for _, name := range []string{"check", "report"} {
		cmd, _, err := cli.OperatorCommands().Find([]string{name})
		if err != nil || cmd.Flags().Lookup("save") != nil {
			t.Fatalf("linked %s unexpectedly exposed --save: %v", name, err)
		}
	}
}

func TestNamedCheckRejectsLinkedArtifactDirectory(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	env := cli.Env{Home: t.TempDir(), Stdout: &out, Stderr: &diag}
	layout := nboot.Env{App: "baseline", Home: env.Home}
	dir := layout.EnvironmentDir("fixture")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	if err := os.Symlink(other, filepath.Join(dir, "artifacts")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if code := runFixtureCLI(t, []string{"check", fixtureBackup, fixtures, "--save", "shift", "--json"}, env); code == 0 {
		t.Fatal("saved through an artifact symlink")
	}
	if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected write outside artifact directory: %v %v", entries, err)
	}
}
