package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
)

func TestSelectedReceiptAndUsage(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"check", "coverage", "survey"} {
		code, out, _ := runStreams(t, command, "--source", fixtures, "--select", "192.0.2.99", "--json")
		var doc struct {
			Result struct {
				Source struct{ Selected, Available, Missing int }
			}
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		c := doc.Result.Source
		if code != cli.ExitIncomplete || c.Selected != 1 || c.Available != 0 || c.Missing != 1 {
			t.Errorf("%s: code %d, source %+v", command, code, c)
		}
		code, out, errText := runStreams(t, command, "--source", fixtures, "--select", "region=absent", "--json")
		if code != cli.ExitIncomplete || out != "" || !strings.Contains(errText, "没有匹配") {
			t.Errorf("%s: empty selection: %d %q %q", command, code, out, errText)
		}
	}
	path := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(path, []byte("layers: [{name: sample, checks: {ntp.servers: {params: {order: typo}}}}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runStreams(t, "check", "--source", fixtures, "--policy", path, "--select", "192.0.2.99", "--json")
	if code != cli.ExitUsage || out != "" || !strings.Contains(errs, "ntp.servers") || !strings.Contains(errs, "order") {
		t.Fatalf("invalid policy: %d %q %q", code, out, errs)
	}
	code, out, errs = runStreams(t, "survey", "--source", fixtures, "--draft", "-", "--select", "region=lab")
	var draft struct{ Layers []any }
	if err := yaml.Unmarshal([]byte(out), &draft); code != cli.ExitIncomplete || err != nil || len(draft.Layers) == 0 {
		t.Fatalf("draft stdout: %d %v %s", code, err, errs)
	}
}

func TestExplainSavedReportMasksSecrets(t *testing.T) {
	t.Parallel()
	const secret = "synthetic-test-community"
	dir := t.TempDir()
	config := "#\n sysname LAB1-SW01\n#\n snmp-agent\n snmp-agent community read " + secret + "\n#\nreturn\n"
	if err := os.WriteFile(filepath.Join(dir, "LAB1-SW01-192.0.2.123.txt"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(dir, "policy.yml")
	policy := "layers: [{name: custom, checks: {snmp.default_community: {params: {forbidden: [" + secret + "]}}}}]\nwaivers: [{id: W-LAB, checks: [snmp.default_community], reason: training, owner: lab, expires: 2099-01-01}]\n"
	if err := os.WriteFile(pol, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errText := runStreams(t, "check", "--source", dir, "--policy", pol, "--json")
	if code != cli.ExitOK || strings.Contains(out+errText, secret) {
		t.Fatalf("check exit %d or unmasked value", code)
	}
	var doc struct{ Result report.Report }
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Result.Devices) != 1 || doc.Result.Devices[0].Status("snmp.default_community") != report.StatusWaived {
		t.Fatal("missing waived finding")
	}
	saved := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(saved, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errText = runStreams(t, "explain", "snmp.default_community", "--source", filepath.Join(dir, "absent"), "--policy", filepath.Join(dir, "absent.yml"), "--device", "LAB1-SW01", "--report", saved, "--json")
	if code != cli.ExitOK || strings.Contains(out+errText, secret) {
		t.Fatalf("saved explain exit %d or unmasked value", code)
	}
	for _, want := range []string{"baseline.explain.v1", "[REDACTED]", "W-LAB", "custom", "waived", string(doc.Result.Devices[0].Source.Digest)} {
		if !strings.Contains(out, want) {
			t.Errorf("explanation lacks %q", want)
		}
	}
}
