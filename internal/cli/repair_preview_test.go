package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
)

func previewFixture(t *testing.T, rule, config, policy string) (boundFixture, string, []issueRow) {
	t.Helper()
	return previewDeviceFixture(t, 1, rule, config, policy)
}

func previewDeviceFixture(t *testing.T, member int, rule, config, policy string) (boundFixture, string, []issueRow) {
	t.Helper()
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	f.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	if policy != "" {
		if err := os.WriteFile(filepath.Join(f.Environ["GATEWORK_CONFIG_HOME"], "baseline.yml"), []byte(policy), 0600); err != nil {
			t.Fatal(err)
		}
	}
	first := f.importConfig(t, f.inv.All()[member], config)
	code, raw := f.command(t, "check", "--offline", "--snapshot", first.ID, "--check", rule, "--save", "shift")
	if code != ExitOK {
		t.Fatalf("save: %d %s", code, raw)
	}
	code, raw = f.command(t, "issues", "list", "--from", "shift")
	var rows struct{ Result issueResult }
	if code != ExitFindings || json.Unmarshal(raw, &rows) != nil || len(rows.Result.Rows) == 0 {
		t.Fatalf("list: %d %s", code, raw)
	}
	return f, first.ID, rows.Result.Rows
}

const timeRepairConfig = "#\n version 7.1.070, Release 6351P06\n#\n sysname core\n#\n ntp-service enable\n ntp-service unicast-server 198.51.100.10\n ntp-service unicast-server 198.51.100.11\n#\nreturn\n"
const timeRepairPolicy = `environment: lab
policy:
  layers:
    - name: time
      checks:
        ntp.servers: {params: {servers: [198.51.100.12, 198.51.100.13], order: any}}
`

func (f boundFixture) preview(t *testing.T, id string) RepairAssessment {
	t.Helper()
	code, raw := f.command(t, "issues", "repair-preview", id, "--from", "shift")
	var doc struct{ Result RepairAssessment }
	if code != ExitOK || json.Unmarshal(raw, &doc) != nil || doc.Result.Finding != id {
		t.Fatalf("preview: %d %s", code, raw)
	}
	for _, s := range []string{f.Home, "198.51.", "ntp-service", "sysname", "interface Gigabit", "EXAMPLEONLY"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatalf("preview disclosed %q", s)
		}
	}
	return doc.Result
}

func TestRepairPreviewTime(t *testing.T) {
	t.Parallel()
	f, _, finding := newIssueVerification(t)
	r := f.preview(t, finding)
	if r.State != "manual_design" || r.Script || r.Qualified || r.Fact == nil || r.Fact.Expected == r.Fact.Observed || r.Verification[1] != "site_local_time" {
		t.Fatalf("manual timezone: %+v", r)
	}
}

func TestRepairPreviewLinkedEndpoints(t *testing.T) {
	t.Parallel()
	f, snapshotID, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	if len(rows) != 2 {
		t.Fatalf("got %d rows", len(rows))
	}
	r := f.preview(t, rows[0].Finding)
	if len(r.ReviewChecks) == 0 || !r.Requirement.Enabled || len(r.Requirement.Parameters) == 0 || r.State != "coupled" || len(r.Related) != 1 || r.Related[0].Finding != rows[1].Finding || !r.Script || r.Qualified || len(r.Required) != 2 || !evidence.Digest(r.ScopeDigest).Valid() {
		t.Fatalf("linked endpoints: %+v", r)
	}
	other := f.preview(t, rows[1].Finding)
	if r.ScopeDigest != other.ScopeDigest {
		t.Fatalf("asymmetric preview: %+v vs %+v", r, other)
	}
	args := []string{"change", "--plan", "--from", "shift", "--finding-id", rows[0].Finding}
	for _, reject := range [][]string{
		args,
		append(slices.Clone(args), "--finding-id", rows[0].Finding),
		append(slices.Clone(args), "--finding-id", rows[1].Finding, "--scope-sha256", strings.Repeat("0", 64)),
		{"change", "--plan", "--snapshot", snapshotID, "--check", "ntp.servers"},
	} {
		code, raw := f.command(t, reject...)
		if code == 0 || bytes.Contains(raw, []byte(`"issued":true`)) {
			t.Fatalf("issued incomplete scope: %v %d %s", reject, code, raw)
		}
	}
	output := filepath.Join(t.TempDir(), "plan")
	code, raw := f.command(t, append(args, "--finding-id", rows[1].Finding, "--scope-sha256", r.ScopeDigest, "--output", output)...)
	if code != ExitOK {
		t.Fatalf("plan: %d %s", code, raw)
	}
	p, err := repairfile.Load(t.Context(), output)
	if err != nil {
		t.Fatal(err)
	}
	if p.Schema != 5 || !slices.Equal(p.SelectedFindings, r.Required) || p.ReportDigest != r.ReportDigest || len(p.Devices) != 1 || len(p.Devices[0].Actions) != 1 || len(p.Waves) > 0 || p.Snapshot != snapshotID {
		t.Fatalf("plan: %+v", p)
	}
	act := p.Devices[0].Actions[0]
	if len(act.Findings) != 2 || act.Status != remediate.Manual {
		t.Fatalf("action: %+v", act)
	}
	if _, err := p.WithSource("foreign", p.Snapshot, p.SSHPort); err == nil {
		t.Fatal("changed environment accepted")
	}
	if _, err := p.WithSource(p.Environment, "", p.SSHPort); err == nil {
		t.Fatal("removed snapshot accepted")
	}
	p.Devices[0].Actions[0].Findings[0].Finding = strings.Repeat("0", 64)
	if p.Validate() == nil {
		t.Fatal("modified action passed digest check")
	}
}

func TestRepairPreviewIndependentPort(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../testdata/remediate/campus.txt")
	if err != nil {
		t.Fatal(err)
	}
	config := strings.Replace(string(body), "LAB-EDGE", "core", 1)
	config = strings.Replace(config, " shutdown", " shutdown\n#\ninterface GigabitEthernet1/0/3\n port access vlan 20", 1)
	f, _, rows := previewFixture(t, "nac.ports", config, "")
	if len(rows) != 2 {
		t.Fatalf("got %d rows: %+v", len(rows), rows)
	}
	for _, row := range rows {
		r := f.preview(t, row.Finding)
		if r.State != "independent" || r.Reason != "review_access_target" || len(r.Related) != 0 || !r.Script || r.Qualified || len(r.Required) != 1 {
			t.Fatalf("independent port: %+v", r)
		}
		output := filepath.Join(t.TempDir(), "plan")
		code, raw := f.command(t, "change", "--plan", "--from", "shift", "--finding-id", row.Finding, "--scope-sha256", r.ScopeDigest, "--output", output)
		if code != ExitOK {
			t.Fatalf("plan: %d %s", code, raw)
		}
		p, err := repairfile.Load(t.Context(), output)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Devices) != 1 || len(p.Devices[0].Actions) != 1 || len(p.Waves) > 0 {
			t.Fatalf("scope expansion: %+v", p)
		}
		act := p.Devices[0].Actions[0]
		if len(act.Findings) != 1 || act.Findings[0].Finding != row.Finding || act.PortShutdown != slices.Contains(r.Verification, "shutdown_preserved") {
			t.Fatalf("port binding: %+v", act)
		}
	}
}

func TestRepairPreviewNeedsInput(t *testing.T) {
	t.Parallel()
	config := strings.Replace(timeRepairConfig, " ntp-service unicast-server 198.51.100.11\n", "", 1)
	f, _, rows := previewFixture(t, "ntp.servers", config, "")
	r := f.preview(t, rows[0].Finding)
	if r.State != "needs_input" || r.Reason != "endpoint_targets_required" || r.Script || r.Qualified || r.ScopeDigest != "" {
		t.Fatalf("incomplete endpoint target: %+v", r)
	}
}

func TestRepairPreviewBlocksWeakArchive(t *testing.T) {
	t.Parallel()
	f, first, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	_, raw := f.command(t, "report", "--offline", "--snapshot", first, "--check", "ntp.servers")
	type archive struct {
		Schema        string        `json:"schema"`
		Operation     string        `json:"operation"`
		ResultVersion int           `json:"result_version"`
		Status        string        `json:"status"`
		Result        report.Report `json:"result"`
	}
	for _, tc := range []struct {
		name, reason string
		edit         func(*archive)
	}{
		{"partial", "incomplete_report", func(a *archive) { a.Status = "partial" }},
		{"file_time", "observation_unverified", func(a *archive) { a.Result.Devices[0].Source.TimeBasis = report.TimeFile }},
		{"reused", "observation_unverified", func(a *archive) { a.Result.Devices[0].Source.Origin = cache.SourceReused }},
		{"changed_policy", "report_policy_mismatch", func(a *archive) { a.Result.StandardDigest = evidence.DigestString("different policy") }},
		{"waived", "waived", func(a *archive) { a.Result.Devices[0].Results[0].Waiver = &report.Waiver{ID: "temporary"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var original archive
			if err := json.Unmarshal(raw, &original); err != nil || len(original.Result.Devices) != 1 {
				t.Fatalf("report: %v %.300s", err, raw)
			}
			tc.edit(&original)
			body, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "input.json")
			if err := os.WriteFile(file, body, 0600); err != nil {
				t.Fatal(err)
			}
			code, data := f.command(t, "issues", "repair-preview", rows[0].Finding, "--report", file)
			var doc struct{ Result RepairAssessment }
			if code != ExitIncomplete || json.Unmarshal(data, &doc) != nil || doc.Result.State != "blocked" || doc.Result.Reason != tc.reason || doc.Result.Qualified || doc.Result.Script || doc.Result.ScopeDigest != "" {
				t.Fatalf("preview: %d %.1600s", code, data)
			}
			output := filepath.Join(t.TempDir(), "plan")
			code, data = f.command(t, "change", "--plan", "--report", file, "--finding-id", rows[0].Finding, "--finding-id", rows[1].Finding, "--output", output)
			if _, err := os.Stat(output); !os.IsNotExist(err) || code == 0 {
				t.Fatalf("issued plan from blocked source: %d %.300s", code, data)
			}
		})
	}
}

func TestFirstServerActivationNeedsReview(t *testing.T) {
	t.Parallel()
	const rules = "ntp.enabled,ntp.servers"
	f, snap, rows := previewDeviceFixture(t, 0, rules, "version 10.4\nhostname leaf\nfeature ospf\n", timeRepairPolicy)
	var ids []string
	enabled := false
	for _, r := range rows {
		if r.Rule == "ntp.servers" {
			ids = append(ids, r.Finding)
		}
		enabled = enabled || r.Rule == "ntp.enabled"
	}
	if len(ids) == 0 || !enabled {
		t.Fatalf("expected disabled service and missing receivers: %d findings", len(rows))
	}
	preview := f.preview(t, ids[0])
	if preview.State != "manual_design" || preview.Reason != "ntp_activation_review" || preview.Script || preview.Qualified || preview.ScopeDigest != "" {
		t.Errorf("unexpected activation review: %s %s script=%t", preview.State, preview.Reason, preview.Script)
	}
	selected := []string{"--from", "shift"}
	for _, id := range ids {
		selected = append(selected, "--finding-id", id)
	}
	for _, args := range [][]string{selected, {"--snapshot", snap, "--check", "ntp.servers"}} {
		output := filepath.Join(t.TempDir(), "plan")
		code, raw := f.command(t, append([]string{"change", "--plan", "--output", output}, args...)...)
		if _, err := os.Stat(output); !os.IsNotExist(err) || code == 0 || bytes.Contains(raw, []byte(`"issued":true`)) {
			t.Errorf("issued plan for implicit NTP activation: %d %.295s", code, raw)
		}
	}
}

func TestRepairPreviewShortID(t *testing.T) {
	t.Parallel()
	f, _, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	id := rows[1].Finding
	full := f.preview(t, id)
	code, raw := f.command(t, "issues", "repair-preview", strings.ToUpper(id[:12]), "--from", "shift")
	var doc struct{ Result RepairAssessment }
	if code != ExitOK || json.Unmarshal(raw, &doc) != nil || doc.Result.Finding != id || doc.Result.ScopeDigest != full.ScopeDigest || !slices.Equal(doc.Result.Required, full.Required) {
		t.Fatalf("short ID changed the selected scope: %d %.1200s", code, raw)
	}
	for _, args := range [][]string{
		{"issues", "repair-preview", id[:11], "--from", "shift"},
		{"issues", "repair-preview", id[:12], "--from", "shift", "--select", "core"},
		{"change", "--plan", "--from", "shift", "--finding-id", id[:12]},
	} {
		if code, raw := f.command(t, args...); code != ExitUsage {
			t.Fatalf("accepted invalid ID/scope: %d %.400s", code, raw)
		}
	}
}

func TestRepairPreviewSeparatePartialFleet(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	f.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	leaf := "version 10.4\nhostname leaf\nclock timezone UTC 0 0\n"
	core := strings.Replace(verifyBad, "return", " snmp-agent unknown-syntax\n#\nreturn", 1)
	pair := saveShiftPair(t, f, "pair", time.Now().UTC().Add(-time.Minute), leaf, core)
	code, raw := f.command(t, "check", "--offline", "--snapshot", pair.ID, "--check", "clock.timezone,snmp.default_community", "--save", "fleet")
	if code != ExitIncomplete {
		t.Fatalf("expected partial fleet: %d %.450s", code, raw)
	}
	code, raw = f.command(t, "issues", "list", "--from", "fleet", "--check", "clock.timezone")
	var rows struct{ Result issueResult }
	if code != ExitIncomplete || json.Unmarshal(raw, &rows) != nil || len(rows.Result.Rows) != 2 {
		t.Fatalf("expected two devices: %d %.600s", code, raw)
	}
	code, raw = f.command(t, "issues", "repair-preview", "--from", "fleet", "--group", "rule=clock.timezone")
	var group struct{ Result RepairBatch }
	if code != ExitIncomplete || json.Unmarshal(raw, &group) != nil || group.Result.ScopeDigest != "" || group.Result.ManualDesign != 1 || group.Result.Blocked != 1 {
		t.Fatalf("partial group: %d %.1000s", code, raw)
	}
	if code, _ := f.command(t, "check", "--offline", "--ready-from", "fleet", "--check", "clock.timezone", "--save", "empty"); code == 0 {
		t.Fatal("no eligible devices")
	}
	for _, row := range rows.Result.Rows {
		code, raw = f.command(t, "issues", "repair-preview", row.Finding[:12], "--from", "fleet")
		var preview struct {
			Status string
			Result RepairAssessment
		}
		if code != ExitIncomplete || json.Unmarshal(raw, &preview) != nil || preview.Status != "partial" || !preview.Result.SourcePartial || preview.Result.ScopeDigest != "" || preview.Result.Qualified {
			t.Fatalf("partial provenance lost: %d %.1300s", code, raw)
		}
		if (row.Name == "core") != (preview.Result.State == "blocked") {
			t.Fatalf("%s preview: %d %.1800s", row.Name, code, raw)
		}
		code, raw = f.command(t, "change", "--plan", "--from", "fleet", "--finding-id", row.Finding)
		if code == 0 || bytes.Contains(raw, []byte(`"issued":true`)) {
			t.Fatalf("issued partial report: %d %.850s", code, raw)
		}
	}
}

func TestRepairBatchMatchesLinkedAction(t *testing.T) {
	t.Parallel()
	f, _, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	one := f.preview(t, rows[0].Finding)
	for _, selection := range [][]string{{rows[0].Finding, rows[1].Finding}, {"--group", "rule=ntp.servers"}} {
		code, raw := f.command(t, append([]string{"issues", "repair-preview", "--from", "shift"}, selection...)...)
		var doc struct{ Result RepairBatch }
		if err := json.Unmarshal(raw, &doc); err != nil || code != 0 || doc.Result.Ready != 1 || doc.Result.ScopeDigest != one.ScopeDigest || !slices.Equal(doc.Result.Required, one.Required) {
			t.Fatalf("batch %d %v %.800s", code, err, raw)
		}
	}
	code, raw := f.command(t, "change", "--plan", "--from", "shift", "--finding-id", rows[0].Finding, "--finding-id", rows[1].Finding)
	if code == 0 || bytes.Contains(raw, []byte(`"issued":true`)) {
		t.Fatal("unsigned batch issued")
	}
}

func TestReadySubsetFromOriginalSnapshot(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	f.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	if err := os.WriteFile(filepath.Join(f.Environ["GATEWORK_CONFIG_HOME"], "baseline.yml"), []byte(timeRepairPolicy), 0600); err != nil {
		t.Fatal(err)
	}
	leaf := "version 10.4\nhostname leaf\nntp server 198.51.100.10\nsnmp-server unknown-syntax\n"
	pair := saveShiftPair(t, f, "pair", time.Now().UTC().Add(-time.Minute), leaf, timeRepairConfig)
	code, raw := f.command(t, "check", "--offline", "--snapshot", pair.ID, "--check", "ntp.servers,snmp.default_community", "--save", "fleet")
	if code != ExitIncomplete {
		t.Fatalf("expected incomplete fleet: %d %.460s", code, raw)
	}
	code, raw = f.command(t, "issues", "repair-preview", "--from", "fleet", "--group", "rule=ntp.servers")
	var group struct{ Result RepairBatch }
	if code != ExitIncomplete || json.Unmarshal(raw, &group) != nil || group.Result.Ready != 1 || group.Result.Blocked != 1 || group.Result.ScopeDigest != "" {
		t.Fatalf("partial NTP group %d %.900s", code, raw)
	}
	code, raw = f.command(t, "check", "--offline", "--ready-from", "fleet", "--check", "ntp.servers", "--save", "ready")
	if code != ExitOK {
		t.Fatalf("new assessment: %d %.800s", code, raw)
	}
	code, raw = f.command(t, "issues", "repair-preview", "--from", "ready", "--group", "rule=ntp.servers")
	var narrowed struct{ Result RepairBatch }
	if code != ExitOK || json.Unmarshal(raw, &narrowed) != nil || narrowed.Result.ScopeDigest == "" || narrowed.Result.Devices != 1 || narrowed.Result.Report == group.Result.Report {
		t.Fatalf("narrowed: %d %.900s", code, raw)
	}
	if code, _ := f.command(t, "issues", "repair-preview", "--from", "fleet", "--group", "rule=ntp.servers"); code != ExitIncomplete {
		t.Fatal("original report mutated")
	}
}
