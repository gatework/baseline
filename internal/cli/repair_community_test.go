package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
)

const communityRules = "snmp.default_community,snmp.write_community,snmp.community_acl"

func communityFixture(t *testing.T, declaration string) (boundFixture, string, []issueRow, string) {
	t.Helper()
	body, err := os.ReadFile("../../testdata/remediate/campus.txt")
	if err != nil {
		t.Fatal(err)
	}
	config := strings.Replace(string(body), "LAB-EDGE", "core", 1)
	config = strings.Replace(config, "snmp-agent community write public", declaration, 1)
	f, snapshot, rows := previewFixture(t, communityRules, config, "")
	targets := filepath.Join(t.TempDir(), "targets.json")
	approved := `{"b":{"snmp.write_community":{"approved":true,"acl":"2000","management_source":"192.0.2.3","credential_ref":"monitor@2","previous_credential_ref":"monitor@1"}}}`
	if err := os.WriteFile(targets, []byte(approved), 0600); err != nil {
		t.Fatal(err)
	}
	return f, snapshot, rows, targets
}

func TestRepairCommunityScope(t *testing.T) {
	t.Parallel()
	f, snapshot, rows, targets := communityFixture(t, "snmp-agent community write public")
	if len(rows) != 3 {
		t.Fatalf("wanted three findings, got %d", len(rows))
	}
	code, raw := f.command(t, "issues", "repair-preview", rows[0].Finding, "--from", "shift", "--targets", targets)
	var preview struct{ Result RepairAssessment }
	if err := json.Unmarshal(raw, &preview); err != nil || code != ExitOK || preview.Result.State != "coupled" || len(preview.Result.Required) != 3 || !preview.Result.Script || preview.Result.Qualified {
		t.Fatalf("incomplete community review %d %.1400s", code, raw)
	}
	for _, args := range [][]string{
		{"--snapshot", snapshot, "--check", "snmp.write_community"},
		{"--snapshot", snapshot, "--check", "snmp.write_community,snmp.community_acl"},
		{"--snapshot", snapshot, "--check", communityRules},
		{"--from", "shift", "--finding-id", rows[0].Finding},
	} {
		output := filepath.Join(t.TempDir(), "plan")
		code, raw = f.command(t, append([]string{"change", "--plan", "--offline", "--output", output, "--targets", targets}, args...)...)
		if _, err := os.Stat(output); !os.IsNotExist(err) || code == 0 || bytes.Contains(raw, []byte(`"issued":true`)) {
			t.Errorf("issued partial plan %v code=%d %.500s", args, code, raw)
		}
	}

	output := filepath.Join(t.TempDir(), "plan")
	args := []string{"change", "--plan", "--from", "shift", "--targets", targets, "--output", output, "--scope-sha256", preview.Result.ScopeDigest}
	for _, id := range preview.Result.Required {
		args = append(args, "--finding-id", id)
	}
	code, raw = f.command(t, args...)
	p, err := repairfile.Load(t.Context(), output)
	if code != ExitOK || err != nil || !slices.Equal(p.SelectedFindings, preview.Result.Required) || len(p.Devices) != 1 || len(p.Devices[0].Actions) != 1 || len(p.Waves) > 0 {
		t.Fatalf("confirmed community plan: %d %v %.500s", code, err, raw)
	}
	a := p.Devices[0].Actions[0]
	if a.Status != remediate.Manual || len(a.Findings) != 3 || len(a.Stages) != 2 {
		t.Fatal("expected one manual migration bound to three findings")
	}
}

func TestRepairIndependentCommunity(t *testing.T) {
	t.Parallel()
	f, snapshot, rows, targets := communityFixture(t, "snmp-agent community write EXAMPLEONLY acl 2000")
	if len(rows) != 1 {
		t.Fatalf("wanted one finding, got %d", len(rows))
	}
	output := filepath.Join(t.TempDir(), "plan")
	code, raw := f.command(t, "change", "--plan", "--snapshot", snapshot, "--check", communityRules, "--targets", targets, "--output", output)
	p, err := repairfile.Load(t.Context(), output)
	if code != ExitOK || err != nil || len(p.Devices) != 1 || len(p.Devices[0].Actions) != 1 || len(p.Waves) > 0 {
		t.Fatalf("independent community plan: %d %v %.500s", code, err, raw)
	}
	a := p.Devices[0].Actions[0]
	if a.Status != remediate.Manual || len(a.Findings) != 1 || a.Findings[0].Finding != rows[0].Finding || len(a.Stages) != 2 {
		t.Fatal("expected independent manual migration for fully reviewed declaration")
	}
}
