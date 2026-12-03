package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/term"

	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/assess"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/snapshot"
)

type boundFixture struct {
	Env
	profile *nboot.Environment
	inv     *device.Inventory
}

func newBoundFixture(t *testing.T) boundFixture {
	t.Helper()
	home := t.TempDir()
	layout := nboot.Env{App: "baseline", Home: home, Environ: map[string]string{"GATEWORK_CONFIG_HOME": filepath.Join(home, "etc"), "GATEWORK_DATA_HOME": filepath.Join(home, "var")}}
	conf := filepath.Join(layout.ConfigDir(), "environments")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"lab.yml":     "inventory: devices.yml\nenv_file: missing-secrets\n",
		"devices.yml": "devices:\n  - {id: a, name: leaf, platform: cisco_nxos, mgmt: 192.0.2.1}\n  - {id: b, name: core, platform: h3c, mgmt: 192.0.2.2}\n",
	} {
		if err := os.WriteFile(filepath.Join(conf, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := layout.ReadEnvironment(t.Context(), "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.ReadFile(t.Context(), p.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	return boundFixture{Env{OperatorEnvironment: "lab", Home: home, Environ: layout.Environ}, p, inv}
}

func (f boundFixture) command(t *testing.T, args ...string) (int, []byte) {
	t.Helper()
	var out, diag bytes.Buffer
	f.Stdout, f.Stderr = &out, &diag
	code := Run(t.Context(), append([]string{"--json"}, args...), f.Env)
	if !json.Valid(out.Bytes()) && code == 0 {
		t.Fatalf("%v: %d %s %s", args, code, out.String(), diag.String())
	}
	return code, out.Bytes()
}

func (f boundFixture) importConfig(t *testing.T, d device.Device, config string) *snapshot.Set {
	t.Helper()
	dir := t.TempDir()
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(t.Context(), s, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	r, err := backup.Save(t.Context(), s, d, []byte(config), time.Now(), cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Finish(t.Context(), s, []backup.FileReceipt{r}); err != nil {
		t.Fatal(err)
	}
	one, _ := device.New([]device.Device{d})
	_, set, err := snapshot.ImportSet(t.Context(), f.profile.CacheDir, "lab", one, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestOperatorSnapshotSelectionAndConfigurationClock(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	ds := f.inv.All()
	const nx = "version 10.4\nhostname leaf\nfeature ospf\n"
	set := f.importConfig(t, ds[0], nx)
	_ = f.importConfig(t, ds[1], "sysname core\n#\nreturn\n")
	runtimeRoot := t.TempDir()
	timeOfConfig := time.Date(2025, 1, 1, 2, 0, 0, 0, time.UTC)
	c := capture.Capture{Host: ds[0].Mgmt, Prompt: "leaf#", Outputs: []capture.Output{
		{Command: "show clock", Raw: "01:02:00", RecordedAt: timeOfConfig.Add(time.Hour)},
		{Command: "show running-config", Raw: "show running-config\n!Command: show running-config\n" + nx + "leaf#", RecordedAt: timeOfConfig},
	}}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(runtimeRoot, c.Host.String()), c); err != nil {
		t.Fatal(err)
	}
	_, replay, _ := snapshot.ImportSet(t.Context(), f.profile.CacheDir, "lab", f.inv, runtimeRoot, false)
	if replay == nil {
		t.Fatal("missing fixed runtime evidence")
	}
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"--select", "id=a"}, []string{set.ID}}, {[]string{"--exclude", "id=b"}, []string{set.ID}},
		{[]string{"--kind", "runtime"}, []string{replay.ID}}, {[]string{"--select", "192.0.2.200"}, []string{}},
	} {
		code, body := f.command(t, append([]string{"snapshot", "list"}, tc.args...)...)
		var wire struct{ Result []string }
		if err := json.Unmarshal(body, &wire); err != nil || code != 0 || !slices.Equal(wire.Result, tc.want) {
			t.Fatalf("%v: %d %s %v", tc.args, code, body, err)
		}
	}
	code, body := f.command(t, "snapshot", "show", replay.ID, "--select", "id=a")
	var wire struct {
		Result struct {
			Members []struct {
				At     time.Time `json:"observed_at"`
				Basis  string    `json:"time_basis"`
				Config string    `json:"configuration_status"`
			}
		}
	}
	if err := json.Unmarshal(body, &wire); err != nil || code != 0 || len(wire.Result.Members) != 1 {
		t.Fatalf("%d %s %v", code, body, err)
	}
	m := wire.Result.Members[0]
	if !m.At.Equal(timeOfConfig) || m.Basis != "recorded_at" || m.Config != "available" {
		t.Fatalf("wrong command evidence: %+v", m)
	}
	if code, body = f.command(t, "snapshot", "show", replay.ID, "--select", "id=b"); code != ExitIncomplete || !bytes.Contains(body, []byte("not_in_source")) {
		t.Fatalf("%d %s", code, body)
	}
	writeSettings := func(contents string) {
		t.Helper()
		path := filepath.Join(f.Environ["GATEWORK_CONFIG_HOME"], "baseline.yml")
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeSettings("environment: lab\nsnapshot: " + set.ID + "\n")
	if code, body := f.command(t, "cache", "status", "--select", "id=a"); code != 0 || !bytes.Contains(body, []byte(set.ID)) {
		t.Fatalf("default fixed selection %d %s", code, body)
	}
	writeSettings("environment: lab\nsnapshot: " + replay.ID + "\n")
	if code, _ := f.command(t, "check", "--check", "ntp.servers"); code == 0 {
		t.Fatal("accepted implicit runtime snapshot")
	}
	writeSettings("environment: other\npolicy: /foreign/missing\nsnapshot: " + replay.ID + "\n")
	if code, body := f.command(t, "settings", "show"); code != 0 || bytes.Contains(body, []byte("baseline.yml")) {
		t.Fatalf("foreign defaults: %d %s", code, body)
	}
}

func TestOperatorHistoricalAndFormalReportBinding(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	dev := f.inv.All()[0]
	path := filepath.Join(t.TempDir(), "report.json")
	write := func(basis, env, source string, d device.Device) {
		t.Helper()
		r := report.Report{SchemaVersion: report.SchemaVersion, PolicyBasis: basis, Environment: env, Checks: []report.Check{{ID: "ntp.servers", Severity: assess.SeverityLow}}, Devices: []report.Device{{Device: d, Source: report.Source{Environment: source}}}}
		if basis == policyTrial {
			r.PolicyDigest = evidence.DigestString("test")
		}
		body, err := json.Marshal(map[string]any{"schema": "baseline.check.v1", "result": r})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	a := &app{env: f.Env}
	for _, tc := range []struct {
		basis, env, source  string
		historyOK, formalOK bool
	}{
		{"formal", "lab", "lab", true, true}, {"trial", "lab", "lab", true, false}, {"", "", "lab", true, true}, {"", "", "", true, false},
		{"formal", "lab", "other", false, false}, {"formal", "other", "lab", false, false},
	} {
		write(tc.basis, tc.env, tc.source, dev)
		for _, history := range []bool{false, true} {
			r, err := a.scopedReport(t.Context(), path, history)
			if (err == nil) != (history && tc.historyOK || !history && tc.formalOK) {
				t.Fatalf("%+v historical=%v: %v", tc, history, err)
			}
			if err == nil && tc.env == "" && tc.source == "" && r.PolicyBasis != "legacy_unknown" {
				t.Fatal(r.PolicyBasis)
			}
		}
		b, err := a.reportBinding(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		_, err = readRecheckReport(t.Context(), path, device.Selector{}, nil, &b)
		if !tc.formalOK {
			issue, ok := term.IssueOf(err)
			if !ok || issue.Field != "report" || issue.Code == "" {
				t.Fatalf("unclassified report: %+v %v", tc, err)
			}
		}
		if (err == nil) != tc.formalOK {
			t.Fatalf("recheck %+v: %v", tc, err)
		}
	}
	dev.Mgmt = netip.MustParseAddr("192.0.2.2")
	write("formal", "lab", "lab", dev)
	if _, err := a.scopedReport(t.Context(), path, false); err == nil {
		t.Fatal("accepted reassigned device")
	}
	if entries, _ := os.ReadDir(filepath.Join(f.Environ["GATEWORK_DATA_HOME"], "environments", "lab", "tools", "baseline", "remediation")); len(entries) > 0 {
		t.Fatal("report review wrote issuance state")
	}
}

func TestOperatorPlanAndTrialOutput(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	d := f.inv.All()[0]
	set := f.importConfig(t, d, "!Command: show running-config\nversion 10.4\nhostname leaf\nfeature ospf\n")
	policyPath := filepath.Join(t.TempDir(), "policy.yml")
	contents := []byte("layers: []\n")
	if err := os.WriteFile(policyPath, contents, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"check", "--select", "id=a", "--snapshot", set.ID, "--check", "ntp.servers", "--policy", policyPath}
	_, body := f.command(t, args...)
	var wire struct{ Result report.Report }
	if err := json.Unmarshal(body, &wire); err != nil || wire.Result.PolicyBasis != policyTrial || wire.Result.PolicyDigest != evidence.DigestOf(contents) || wire.Result.Environment != "lab" {
		t.Fatalf("%s %v", body, err)
	}
	for _, extra := range [][]string{{"--collect"}, {"--environment", "other"}} {
		if code, _ := f.command(t, append(slices.Clone(args), extra...)...); code == 0 {
			t.Fatalf("accepted %v", extra)
		}
	}
	if code, body := f.command(t, "change", "--plan", "--snapshot", set.ID, "--policy", policyPath); code == 0 || strings.Contains(string(body), "plan_id") {
		t.Fatal("issued trial plan")
	}
}

func TestExplicitSettingsImportChecksEnvironment(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	candidate := filepath.Join(t.TempDir(), "foreign.yml")
	if err := os.WriteFile(candidate, []byte("environment: other\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bound := range []string{"", "lab"} {
		f.OperatorEnvironment = bound
		for _, mode := range [][]string{{"--dry-run"}, {"--replace"}} {
			args := append([]string{"settings", "import", "--environment", "lab"}, mode...)
			code, _ := f.command(t, append(args, "--", candidate)...)
			if code == 0 {
				t.Fatalf("installed foreign settings: %+v", args)
			}
		}
	}
	if _, err := os.Lstat(filepath.Join(f.Environ["GATEWORK_CONFIG_HOME"], "baseline.yml")); !os.IsNotExist(err) {
		t.Fatalf("changed formal settings: %v", err)
	}
}

func TestOperatorPlanDirectoryRequiresCurrentEnvironment(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	set := f.importConfig(t, f.inv.All()[0], "version 10.4\nhostname leaf\nfeature ospf\n")
	dir := filepath.Join(t.TempDir(), "review")
	code, body := f.command(t, "change", "--plan", "--snapshot", set.ID, "--check", "ntp.servers", "--output", dir)
	if code != 0 {
		t.Fatalf("plan %d %s", code, body)
	}
	p, err := repairfile.Load(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{dir, p.Digest} {
		if code, body := f.command(t, "change", "--show", ref); code != 0 || !bytes.Contains(body, []byte(p.Digest)) {
			t.Fatalf("show %d %s", code, body)
		}
	}
	other, err := p.WithSource("other", p.Snapshot, p.SSHPort)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "foreign")
	if err := repairfile.Write(t.Context(), out, t.TempDir(), other); err != nil {
		t.Fatal(err)
	}
	if code, body := f.command(t, "change", "--show", out); code == 0 || bytes.Contains(body, []byte(other.Digest)) {
		t.Fatalf("returned foreign plan %d %s", code, body)
	}
}
