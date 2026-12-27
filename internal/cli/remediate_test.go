package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/remediate"
)

func TestChangeModeValidationPrecedesSettingsAndState(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	settings := filepath.Join(root, "missing-settings.yml")
	id, attempt := strings.Repeat("a", 64), strings.Repeat("b", 32)
	for _, tc := range []struct {
		args []string
		flag string
	}{
		{nil, "--plan"},
		{[]string{"plan"}, "位置参数"},
		{[]string{"show", id}, "位置参数"},
		{[]string{"apply", id, "--confirm", id}, "位置参数"},
		{[]string{"verify", attempt}, "位置参数"},
		{[]string{"--plan=false"}, "--plan"},
		{[]string{"--plan", "--resume="}, "--resume"},
		{[]string{"--plan", "--resume", attempt}, "--resume"},
		{[]string{"--plan", "--resume", id, "--select", "id=site"}, "--select"},
		{[]string{"--show", id, "--resume", id}, "--resume"},
		{[]string{"--show="}, "--show"},
		{[]string{"--show", "--plan"}, "--show"},
		{[]string{"--show", "-o"}, "--show"},
		{[]string{"--apply="}, "--apply"},
		{[]string{"--verify="}, "--verify"},
		{[]string{"--plan", "--show", id}, "plan"},
		{[]string{"--show", id, "--apply", id, "--confirm", id}, "show"},
		{[]string{"--verify", attempt, "--confirm", id}, "--confirm"},
		{[]string{"--apply", id}, "--confirm"},
		{[]string{"--apply", id, "--confirm", id}, "--ticket"},
		{[]string{"--apply", id, "--confirm", id, "--ticket", "TICKET_ID"}, "--ticket"},
		{[]string{"--apply", id, "--confirm", strings.Repeat("c", 64)}, "--confirm"},
		{[]string{"--apply", "./plan", "--confirm", id}, "--apply"},
		{[]string{"--verify", id}, "--verify"},
		{[]string{"--show", attempt, "--export", "scripts"}, "--export"},
		{[]string{"--show", id, "--targets", "targets.json"}, "--targets"},
		{[]string{"--plan", "--inventory", "devices.yml"}, "--inventory"},
		{[]string{"--apply", id, "--confirm", id, "--offline"}, "--offline"},
		{[]string{"--verify", attempt, "--select", "id=target"}, "--select"},
	} {
		var out, diag bytes.Buffer
		env := cli.Env{Home: root, Stdout: &out, Stderr: &diag}
		args := append([]string{"change", "--settings", settings}, tc.args...)
		if code := cli.Run(t.Context(), args, env); code != cli.ExitUsage || !strings.Contains(diag.String(), tc.flag) || strings.Contains(diag.String(), settings) || out.Len() != 0 {
			t.Errorf("%v: exit %d stdout %q diagnostics %q", tc.args, code, out.String(), diag.String())
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unexpected state: %v, %v", entries, err)
	}
	code, out, diag := runStreams(t, "change", "--help")
	for _, flag := range []string{"--plan", "--show", "--apply", "--verify", "--confirm"} {
		if code != 0 || !strings.Contains(out, flag) {
			t.Fatalf("help missing %s: %d %s %s", flag, code, out, diag)
		}
	}
}

// A scoped saved report must reproduce a private, reviewable artifact. A later
// apply must respect both the frozen scope and the operator's original digest.
func TestReviewedRemediation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	var out, errOut bytes.Buffer
	env := cli.Env{Home: root, Environ: map[string]string{"GATEWORK_ENVIRONMENT": "fixture"}, Stdout: &out, Stderr: &errOut}
	invoke := func(args ...string) int {
		out.Reset()
		errOut.Reset()
		return runFixtureCLI(t, args, env)
	}
	policy := filepath.Join(root, "policy.yml")
	if err := os.WriteFile(policy, []byte("layers:\n- name: ops\n  checks:\n    ntp.servers: {params: {servers: [198.51.100.50], order: any, exclusive: false}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	formal := filepath.Join(root, "formal.yml")
	if err := os.WriteFile(formal, []byte("policy: policy.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{fixtureBackup, fixtures, "--settings", formal, "--select", "192.0.2.11", "--check", "ntp.servers"}
	if code := invoke(append([]string{"check", "--json"}, args...)...); code != 0 {
		t.Fatalf("check code %d: %s", code, &errOut)
	}
	saved := filepath.Join(root, "report.json")
	if err := os.WriteFile(saved, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "plan")
	if code := invoke(append([]string{"change", "--plan", "--report", saved, "--output", dir}, args...)...); code != 0 {
		t.Fatalf("plan code %d: %s", code, &errOut)
	}
	export := filepath.Join(root, "scripts")
	if code := invoke("change", "--show", dir, "--export", export, "--json"); code != 0 {
		t.Fatalf("show code %d: %s", code, &errOut)
	}
	var doc struct {
		operationHeader
		Result remediate.Plan `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if err := doc.Result.Validate(); err != nil || !doc.matches("change.show") || len(doc.Result.Devices) != 1 || len(doc.Result.Waves) != 0 || len(doc.Result.Devices[0].Actions) != 1 || doc.Result.Devices[0].Actions[0].Status != remediate.Manual {
		t.Fatalf("plan did not preserve one manual device: %v", err)
	}
	files, err := filepath.Glob(filepath.Join(export, "*", "*.cli"))
	if err != nil || len(files) != 1 {
		t.Fatalf("stage files %v: %v", files, err)
	}
	body, err := os.ReadFile(files[0])
	if err != nil || !strings.Contains(string(body), "198.51.100.50") {
		t.Fatalf("unexpected NTP script: %q %v", body, err)
	}
	if code := invoke("change", "--apply", dir, "--confirm", "wrong"); code == 0 || !strings.Contains(errOut.String(), "--confirm") {
		t.Fatal("invalid plan ID should precede dial")
	}
	if code := invoke("change", "--apply", doc.Result.Digest, "--confirm", doc.Result.Digest, "--exclude", "192.0.2.11"); code == 0 || !strings.Contains(errOut.String(), "--exclude") {
		t.Fatal("apply silently changed device scope")
	}
	if code := invoke("change", "--show", doc.Result.Digest, "--json"); code != 0 || doc.Result.Snapshot == "" || doc.Result.Environment != "fixture" || doc.Result.SSHPort != 22 {
		t.Fatal("private snapshot-bound plan unavailable", code, errOut.String())
	}
	var resumed struct {
		Result struct {
			Digest, Readiness string
			Publication       struct {
				Stage                                  string
				Completed, Issued, Exported, Resumable bool
			}
		}
	}
	retry := func(dest string) int {
		code := invoke("change", "--plan", "--resume", doc.Result.Digest, "--output", dest, "--json")
		if err := json.Unmarshal(out.Bytes(), &resumed); err != nil || resumed.Result.Digest != doc.Result.Digest || resumed.Result.Readiness != "review_only" {
			t.Fatalf("resume changed plan: %d %s %s %v", code, out.String(), errOut.String(), err)
		}
		return code
	}
	if code := retry(saved); code == 0 || resumed.Result.Publication.Stage != "export" || !resumed.Result.Publication.Resumable || !resumed.Result.Publication.Issued || !strings.Contains(out.String(), "plan_publication_incomplete") {
		t.Fatalf("failed export unavailable: %d %s %s", code, out.String(), errOut.String())
	}
	if code := retry(dir); code != 0 || !resumed.Result.Publication.Completed || !resumed.Result.Publication.Exported || resumed.Result.Publication.Resumable {
		t.Fatalf("resume failed: %d %s %s", code, out.String(), errOut.String())
	}
	// A settings-selected fixed snapshot must go through the same source
	// resolution as the explicit flag, including when no report is supplied.
	settings := filepath.Join(root, "baseline.yml")
	if err := os.WriteFile(settings, []byte("environment: fixture\nsnapshot: "+doc.Result.Snapshot+"\npolicy: "+policy+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := invoke("change", "--plan", "--settings", settings, "--select", "192.0.2.11", "--check", "ntp.servers", "-o", filepath.Join(root, "from-settings"), "--json"); code != 0 {
		t.Fatal(out.String(), errOut.String())
	}
	var fromSettings struct {
		operationHeader
		Result struct {
			Digest, Readiness string
			Reasons           []string
		}
	}
	if err := json.Unmarshal(out.Bytes(), &fromSettings); err != nil || !fromSettings.matches("change.plan") || fromSettings.Result.Readiness != "review_only" || !slices.Contains(fromSettings.Result.Reasons, "no_executable_actions") || fromSettings.Result.Digest != doc.Result.Digest {
		t.Fatal("settings selected different plan", out.String(), err)
	}
	for _, args := range [][]string{{"change", "--show"}, {"change", "--show", "--plan", dir}, {"change", "--apply", "--plan", dir, "--confirm", doc.Result.Digest}, {"change", "--apply", dir, dir, "--confirm", doc.Result.Digest}, {"change", "--plan", "--out", dir}, {"change", "--verify", "--execution", "unknown"}, {"change", "--verify", doc.Result.Digest}, {"remediate", "plan"}} {
		if code := invoke(args...); code == 0 {
			t.Fatalf("unexpectedly accepted %q", args)
		}
	}
	// This inventory fails before an SSH session can open. Its execution
	// remains reviewable, and verify resolves the original bound snapshot.
	missing := filepath.Join(root, "missing-inventory.yml")
	if code := invoke("change", "--apply", doc.Result.Digest, "--confirm", doc.Result.Digest, "--inventory", missing); code != cli.ExitUsage || !strings.Contains(errOut.String(), "--ticket") {
		t.Fatal("expected a required ticket before deployment", code, errOut.String())
	}
	if code := invoke("change", "--apply", doc.Result.Digest, "--confirm", doc.Result.Digest, "--ticket", "CHG-42", "--inventory", missing, "--json"); code == 0 {
		t.Fatal(out.String())
	}
	var applied struct {
		operationHeader
		Result deploy.Report
	}
	if err := json.Unmarshal(out.Bytes(), &applied); err != nil || !applied.matches("change.apply") || applied.Result.Run == "" || applied.Result.Operation != "apply" || applied.Result.Status != "incomplete" {
		t.Fatal(out.String(), errOut.String(), err)
	}
	if code := invoke("change", "--show", applied.Result.Run, "--json"); code != 0 || !strings.Contains(out.String(), doc.Result.Digest) {
		t.Fatal(out.String(), errOut.String())
	}
	if code := invoke("change", "--verify", applied.Result.Run, "--inventory", missing, "--json"); code == 0 {
		t.Fatal(out.String())
	}
	var verified struct {
		operationHeader
		Result deploy.Report
	}
	if err := json.Unmarshal(out.Bytes(), &verified); err != nil || !verified.matches("change.verify") || verified.Result.Origin != applied.Result.Run || verified.Result.Run == applied.Result.Run {
		t.Fatal(out.String(), errOut.String(), err)
	}
	if code := invoke("change", "--show", verified.Result.Run, "--json"); code != 0 || !strings.Contains(out.String(), applied.Result.Run) {
		t.Fatal(out.String(), errOut.String())
	}
	// Changing a named environment to a different endpoint cannot reuse the old approval.
	profile := filepath.Join(root, ".gatework", "environments", "fixture.yml")
	if err := os.WriteFile(profile, []byte("inventory: devices.yml\nssh: {port: 2222}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := invoke("change", "--verify", applied.Result.Run); code == 0 || !strings.Contains(errOut.String(), "SSH 端口") {
		t.Fatal(out.String(), errOut.String())
	}
	if code := invoke("change", "--plan", "--settings", settings, "--select", "192.0.2.11", "--check", "ntp.servers", "--json"); code != 0 {
		t.Fatal(out.String(), errOut.String())
	}
	var rebound struct{ Result struct{ Digest string } }
	if err := json.Unmarshal(out.Bytes(), &rebound); err != nil || rebound.Result.Digest == doc.Result.Digest {
		t.Fatal(out.String(), err)
	}
	path := filepath.Join(dir, "plan.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.ReplaceAll(b, []byte("198.51.100.50"), []byte("198.51.100.51")), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := invoke("change", "--show", dir); code == 0 {
		t.Fatal("altered plan accepted")
	}
}

func TestManualTimezoneRecheck(t *testing.T) {
	root := t.TempDir()
	const config = "LAB1-10-SW01-192.0.2.11.txt"
	write := func(file string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(file string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(fixtures, file))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write("plan.json", read("plan.json"))
	good := read(config)
	write(config, bytes.ReplaceAll(good, []byte("08:00:00"), []byte("07:00:00")))
	args := []string{"--no-settings", fixtureBackup, root, "--check", "clock.timezone", "--select", "192.0.2.11", "--json"}
	at := time.Unix(1700000000, 0)
	if err := os.Chtimes(filepath.Join(root, config), at, at); err != nil {
		t.Fatal(err)
	}
	_, before, diag := runStreams(t, append([]string{"check"}, args...)...)
	write("old.json", []byte(before))
	verify := func(state string) {
		t.Helper()
		_, out, err := runStreams(t, append([]string{"recheck", "--report", filepath.Join(root, "old.json")}, args...)...)
		var result struct{ Result []remediate.RecheckReceipt }
		if json.Unmarshal([]byte(out), &result) != nil || len(result.Result) != 1 || result.Result[0].State != state {
			t.Fatalf("want %s, got %s %s %s", state, out, err, diag)
		}
	}
	verify("still_open")
	write(config, good)
	if err := os.Chtimes(filepath.Join(root, config), at, at); err != nil {
		t.Fatal(err)
	}
	verify("insufficient_evidence")
	later := at.Add(time.Hour)
	if err := os.Chtimes(filepath.Join(root, config), later, later); err != nil {
		t.Fatal(err)
	}
	verify("config_resolved")
	if err := os.Remove(filepath.Join(root, config)); err != nil {
		t.Fatal(err)
	}
	verify("insufficient_evidence")
}

func TestRecheckRetiredRuleAndSelection(t *testing.T) {
	root := t.TempDir()
	pol := filepath.Join(root, "old.yml")
	if err := os.WriteFile(pol, []byte("layers: []\ntext_rules: [{dialect: comware, rules: [{id: old_site_rule, title: old, require: ['^synthetic missing statement$']}]}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	base := []string{"--no-settings", fixtureBackup, fixtures, "--json"}
	settings := filepath.Join(root, "settings.yml")
	if err := os.WriteFile(settings, []byte("policy: old.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, old, diag := runStreams(t, fixtureBackup, fixtures, "--json", "check", "--select", "192.0.2.11", "--check", "text.comware.old_site_rule,account.forbidden,clock.timezone", "--settings", settings)
	saved := filepath.Join(root, "before.json")
	if old == "" {
		t.Fatal(diag)
	}
	if err := os.WriteFile(saved, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	args := slices.Concat(base, []string{"recheck", "--report", saved})
	code, out, diag := runStreams(t, args...)
	var env struct{ Result []remediate.RecheckReceipt }
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("%s %v", diag, err)
	}
	states := map[string]string{}
	for _, r := range env.Result {
		states[string(r.Rule)] = r.State
	}
	if code != cli.ExitIncomplete || states["text.comware.old_site_rule"] != "policy_changed" || states["account.forbidden"] != "still_open" {
		t.Fatalf("%d %+v %s", code, states, diag)
	}
	code, _, _ = runStreams(t, append(args, "--select", "hostname=unmatched")...)
	if code != cli.ExitIncomplete {
		t.Fatalf("unknown scope exit %d", code)
	}
	code, out, diag = runStreams(t, append(args, "--check", "clock.timezone")...)
	var clean struct {
		operationHeader
		Result []remediate.RecheckReceipt
	}
	if code != 0 || json.Unmarshal([]byte(out), &clean) != nil || !clean.matches("recheck") || clean.Result == nil || len(clean.Result) != 0 {
		t.Fatalf("clean scope: %d %s %s", code, out, diag)
	}
}
