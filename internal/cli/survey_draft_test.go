package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline/policy"
)

func TestSurveyNoRecommendation(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	set := f.importConfig(t, f.inv.All()[0], "version 10.4\nhostname leaf\nntp server 192.0.2.18\n")
	f.WriteFile = func(string, []byte) error { t.Fatal("empty draft reached publication"); return nil }
	path := filepath.Join(t.TempDir(), "policy.yml")
	code, raw := f.command(t, "survey", "--snapshot", set.ID, "--select", "id=a", "--draft", path)
	var msg struct{ Result surveyResult }
	if err := json.Unmarshal(raw, &msg); err != nil || code != ExitIncomplete {
		t.Fatalf("exit %d, error %v: %.500s", code, err, raw)
	}
	result := msg.Result
	if result.DraftSkipped != "no_recommendations" || result.Draft != "" || result.DraftFile != "" {
		t.Fatalf("unwarranted draft: %+v", result)
	}
	d, ok := result.Survey.Lookup("ntp.servers", "global")
	if !ok || d.Reason != "insufficient_samples" || d.Support != 1 || result.Survey.MinSamples != 3 {
		t.Fatalf("support: %+v", d)
	}
	for _, arg := range []string{"-1", "0"} {
		code, raw = f.command(t, "survey", "--snapshot", set.ID, "--min-samples", arg)
		if code != ExitUsage {
			t.Errorf("min-samples=%s exit %d %s", arg, code, raw)
		}
	}
}

func TestSurveyDraftPublication(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	d := f.inv.All()[0]
	const nx = "version 10.4\nhostname leaf\nclock timezone UTC 0 0\nntp server 192.0.2.18 use-vrf management\n"
	set := f.importConfig(t, d, nx)
	settings := filepath.Join(f.Environ["GATEWORK_CONFIG_HOME"], "baseline.yml")
	const config = `environment: lab
policy:
  layers:
  - name: floor
    scope: [id=a]
    checks:
      ntp.servers:
        params: {min: 4}
      snmp.default_community:
        params: {forbidden: [synthetic-test-community]}
`
	if err := os.WriteFile(settings, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, "survey.yml")
	args := []string{"survey", "--snapshot", set.ID, "--select", "id=a", "--exact-endpoints", "--min-samples", "1", "--draft"}
	code, wire := f.command(t, append(args, dst)...)
	body, err := os.ReadFile(dst)
	if err != nil || code != ExitOK || !bytes.Contains(wire, []byte("draft_file")) {
		t.Fatalf("exit %d %v %.600s", code, err, wire)
	}
	if bytes.Contains(body, []byte("synthetic-test-community")) || !bytes.Contains(body, []byte("port=123 vrf=management")) {
		t.Fatalf("invalid projection: %s", body)
	}
	pol, err := policy.Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	res, err := pol.Resolve(d, time.Time{}, []assess.RuleID{"ntp.servers"})
	if err != nil || res.Policy.Rules["ntp.servers"].Params["min"] != 4 {
		t.Fatalf("degraded minimum: %v %s", err, body)
	}
	link := filepath.Join(dir, "symlink.yml")
	if err := os.Symlink(settings, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{settings, link, dst} {
		code, raw := f.command(t, append(args, path)...)
		if code == ExitOK || strings.Contains(string(raw), "draft_file") {
			t.Errorf("overwrote %s: %d %.300s", path, code, raw)
		}
	}
	if got, err := os.ReadFile(settings); err != nil || string(got) != config {
		t.Fatal("formal policy modified")
	}
	if _, err := os.Readlink(link); err != nil {
		t.Fatal("replaced symlink")
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, body) {
		t.Fatal("draft changed")
	}
}

func TestSurveyDraftKeepsBuiltInRedundancy(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	set := f.importConfig(t, f.inv.All()[0], "version 10.4\nhostname leaf\nntp server 192.0.2.18\n")
	draft := filepath.Join(t.TempDir(), "policy.yml")
	code, raw := f.command(t, "survey", "--snapshot", set.ID, "--select", "id=a", "--min-samples", "1", "--draft", draft)
	if code != ExitOK {
		t.Fatalf("draft exit %d: %.500s", code, raw)
	}
	code, raw = f.command(
		t, "check", "--offline", "--snapshot", set.ID,
		"--select", "id=a", "--check", "ntp.servers", "--policy", draft,
	)
	if code != ExitOK || !bytes.Contains(raw, []byte("too_few")) || !bytes.Contains(raw, []byte(`"policy_basis":"trial"`)) {
		t.Fatalf("candidate lost the built-in redundancy check: %d %.1000s", code, raw)
	}
}
