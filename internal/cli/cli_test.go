package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
)

type operationHeader struct {
	Schema        string `json:"schema"`
	Operation     string `json:"operation"`
	ResultVersion int    `json:"result_version"`
	RequestID     string `json:"request_id"`
}

func (h operationHeader) matches(name string) bool {
	return h.Schema == "gatework.operation.v2" && h.Operation == "baseline."+name && h.ResultVersion == 1 && h.RequestID != ""
}
func hasIssue(body, code string) bool {
	var d struct {
		operationHeader
		Issues []struct{ Code string }
	}
	if json.Unmarshal([]byte(body), &d) != nil || d.Schema != "gatework.operation.v2" || d.RequestID == "" {
		return false
	}
	for _, issue := range d.Issues {
		if issue.Code == code {
			return true
		}
	}
	return false
}

const fixtures = "../../testdata/backup"

func run(t *testing.T, args ...string) (int, string) {
	t.Helper()
	code, out, errs := runStreams(t, args...)
	return code, out + errs
}

func runStreams(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runFixtureCLI(t, args, cli.Env{
		Stdout: &out, Stderr: &errOut, Now: func() time.Time { return time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC) },
		WriteFile: func(path string, data []byte) error { return os.WriteFile(path, data, 0o600) },
	})
	return code, out.String(), errOut.String()
}

func TestRun_check(t *testing.T) {
	t.Parallel()
	code, out := run(t, "check", "--settings", "", fixtureBackup, fixtures, "--select", "LAB1-*", "--fail-on", "high")
	if code != cli.ExitFindings {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"service.telnet", "snmp.default_community", "LAB1-10-SW01"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

func TestRun_checkJSON(t *testing.T) {
	t.Parallel()
	code, out := run(t, "check", "--settings", "", fixtureBackup, fixtures, "-f", "json", "--select", "vendor=cisco_nxos")
	if code != cli.ExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var rep struct {
		Devices []struct {
			Device struct{ Name string } `json:"device"`
		} `json:"devices"`
	}
	if err := decodeResult([]byte(out), &rep); err != nil || len(rep.Devices) != 1 || rep.Devices[0].Device.Name != "LAB2-LEF01" {
		t.Fatalf("report %+v %v", rep, err)
	}
	if strings.Contains(out, "EXAMPLEONLY") {
		t.Error("report leaks a secret")
	}
}

func TestRun_waiverAndPolicy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pol := filepath.Join(dir, "policy.yml")
	body := `layers:
  - name: default
    disable: ["text.*", "snmp.*", "nac.*", "iface.*", "ntp.*", "line.*", "aaa.*", "account.*", "logging.*", "clock.*", "service.ssh_acl", "service.http"]
waivers:
  - {id: W-1, scope: ["LAB1-*"], checks: ["service.telnet"], reason: lab, owner: ops, expires: 2027-01-01}
`
	if err := os.WriteFile(pol, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := run(t, "check", "--settings", "", fixtureBackup, fixtures, "--select", "LAB1-*", "-p", pol, "--fail-on", "low")
	if code != cli.ExitOK || !strings.Contains(out, "已豁免 1 项") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestRun_surveyAndCoverage(t *testing.T) {
	t.Parallel()
	draft := filepath.Join(t.TempDir(), "draft.yml")
	if code, out := run(t, "survey", "--settings", "", fixtureBackup, fixtures, "--draft", draft); code != cli.ExitIncomplete {
		t.Fatalf("survey exit %d\n%s", code, out)
	}
	if code, out := run(t, "check", "--settings", "", fixtureBackup, fixtures, "-p", draft); code != cli.ExitIncomplete {
		t.Fatalf("draft policy rejected: %d\n%s", code, out)
	}
	code, out := run(t, "coverage", "--settings", "", fixtureBackup, fixtures)
	if code != cli.ExitIncomplete || !strings.Contains(out, "panos") {
		t.Fatalf("coverage exit %d\n%s", code, out)
	}
}

func TestRun_explain(t *testing.T) {
	t.Parallel()
	code, out := run(t, "explain", "ntp.servers", "--settings", "", fixtureBackup, fixtures, "--select", "LAB1-10-SW01")
	if code != cli.ExitOK || !strings.Contains(out, "order") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if code, _ := run(t, "explain", "no.such", "--settings", ""); code != cli.ExitError {
		t.Errorf("unknown check exit %d", code)
	}
}

func TestRun_helpIsChinese(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"--help"}, {"check", "--help"}, {"survey", "-h"}, {"help", "explain"}} {
		code, out := run(t, args...)
		if code != cli.ExitOK {
			t.Fatalf("%v: exit %d", args, code)
		}
		for _, english := range []string{"Usage:", "Flags:", "Available Commands", "(default", " string ", " int ", "help for", "Generate the autocompletion"} {
			if strings.Contains(out, english) {
				t.Errorf("%v: help contains %q:\n%s", args, english, out)
			}
		}
	}
	if code, out := run(t, "check", "--bogus"); code != cli.ExitError || !strings.Contains(out, "未知参数 --bogus") {
		t.Errorf("usage error: %d %s", code, out)
	}
}

func TestCacheOperationsWithDefaultSnapshot(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	profiles := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		t.Fatal(err)
	}
	for path, text := range map[string]string{
		filepath.Join(profiles, "lab.yml"):               "inventory: devices.yml\n",
		filepath.Join(profiles, "devices.yml"):           "devices: []\n",
		filepath.Join(home, ".gatework", "baseline.yml"): "environment: lab\nsnapshot: " + strings.Repeat("a", 64) + "\n",
	} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, diag bytes.Buffer
	env := cli.Env{Home: home, Stdout: &out, Stderr: &diag}
	for _, args := range [][]string{{"snapshot", "list", "--json"}, {"cache", "status", "--json"}} {
		out.Reset()
		diag.Reset()
		if code := cli.Run(t.Context(), args, env); code != cli.ExitOK || !json.Valid(out.Bytes()) {
			t.Fatalf("%v with missing default snapshot: exit %d, stderr %q", args, code, diag.String())
		}
	}
}

func TestEnvironmentSelectionAndMissingEvidence(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"lab.yml":     "inventory: devices.yml\nenv_file: absent.env\n",
		"devices.yml": "devices:\n  - {id: north1, mgmt: 192.0.2.1, platform: cisco_nxos, site: north}\n  - {id: south1, mgmt: 192.0.2.2, platform: cisco_nxos, site: south}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"check", "--json"}, {"coverage"}, {"survey", "--draft", filepath.Join(home, "draft.yml")}, {"cache", "status", "--collection", "--json"}} {
		var out, diag bytes.Buffer
		code := runFixtureCLI(t, append(args, "--environment", "lab", "--offline", "--select", "site=north"), cli.Env{Home: home, Stdout: &out, Stderr: &diag, WriteFile: func(string, []byte) error { t.Fatal("incomplete evidence wrote a draft"); return nil }})
		if code != cli.ExitIncomplete {
			t.Fatalf("%s: exit %d: %s", args[0], code, diag.String())
		}
		if args[0] == "check" {
			var doc struct {
				Result struct {
					Source  struct{ Selected, Missing int }
					Devices []struct {
						Device struct{ ID string }
						Source struct{ Status, Reason string }
					}
				}
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Result.Devices) != 1 || doc.Result.Devices[0].Device.ID != "north1" || doc.Result.Devices[0].Source.Reason == "" || doc.Result.Source.Selected != 1 || doc.Result.Source.Missing != 1 {
				t.Fatalf("incorrect selected evidence: %+v", doc)
			}
		}
	}
	// An independent writer populates the environment archive, while its
	// configured credential file remains absent throughout the CLI reads.
	env := nboot.Env{App: "baseline", Home: home}
	profile, err := env.ReadEnvironment(t.Context(), "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	st, err := archive.Open(filepath.Join(profile.CacheDir, "configurations"))
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "north1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "cisco_nxos"}
	obs, err := st.ObserveSession(t.Context(), d, "", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
		return archive.ReadResult{Identity: cache.IdentityMatched, CollectionID: "test", Text: "feature dot1x\ninterface Ethernet1/1\n switchport\n"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	execute := func(args ...string) []byte {
		t.Helper()
		var out, diag bytes.Buffer
		flags := []string{"--environment", "lab", "--select", "site=north", "--json"}
		code := runFixtureCLI(t, append(flags, args...), cli.Env{Home: home, Stdout: &out, Stderr: &diag, Now: func() time.Time { return obs.RecordedAt.Add(time.Minute) }})
		if code != cli.ExitOK {
			t.Fatalf("%v: exit %d, stderr %s stdout %s", args, code, &diag, &out)
		}
		return out.Bytes()
	}
	var previewCollect struct {
		Result struct {
			Targets    []device.Device
			Dimensions []string
			ID         string `json:"collection_id"`
		}
	}
	if err := json.Unmarshal(execute("collect", "--dry-run", "--dimension", "configuration"), &previewCollect); err != nil || len(previewCollect.Result.Targets) != 1 || previewCollect.Result.Targets[0].ID != "north1" || len(previewCollect.Result.Dimensions) != 1 || previewCollect.Result.ID != "" {
		t.Fatalf("previewCollect: %+v %v", previewCollect, err)
	}
	var checked struct {
		Result struct {
			report.Report
			Evidence backup.Observations
		}
	}
	if err := json.Unmarshal(execute("report", "--check", "nac.dot1x,nac.ports"), &checked); err != nil {
		t.Fatal(err)
	}
	result := checked.Result
	if len(result.Devices) != 1 || result.Devices[0].Status("nac.dot1x") != report.StatusFail || result.Devices[0].Status("nac.ports") != report.StatusNotApplicable ||
		!result.Devices[0].Source.Cached || !result.Evidence.Newest.Equal(obs.RecordedAt) || result.Evidence.Counts.Available != 1 {
		t.Fatalf("archived deployment and port evidence: %+v", result)
	}
	var assessment struct {
		Result struct {
			Collection struct {
				ID string `json:"collection_id"`
			} `json:"collection"`
		}
	}
	if err := json.Unmarshal(execute("check", "--collect", "--max-age", "5m", "--check", "nac.dot1x,nac.ports"), &assessment); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(env.DataRoot(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	err = environment.Read(t.Context(), path, func(db *sql.DB) error {
		var status string
		err := db.QueryRowContext(t.Context(), `SELECT f.status FROM v1_findings f JOIN v1_observations o USING(collection_id,device_key,observation_id) WHERE f.collection_id=? AND f.rule=?`, assessment.Result.Collection.ID, "nac.dot1x").Scan(&status)
		if err == nil && status != "fail" {
			t.Fatalf("stored NAC assessment: %s", status)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	var formal struct {
		Result struct {
			report.Report
			Collection struct {
				ID                      string `json:"collection_id"`
				Publication, Assessment string
			}
		}
	}
	if err := json.Unmarshal(execute("report", "--collect", "--max-age", "5m", "--check", "nac.dot1x"), &formal); err != nil {
		t.Fatal(err)
	}
	fr := formal.Result
	if !fr.ReportID.Valid() || fr.Collection.ID == "" || fr.Collection.Publication != "committed" || fr.Collection.Assessment != "published" || len(fr.Devices) != 1 || fr.Devices[0].Source.BatchID != fr.Collection.ID {
		t.Fatalf("formal report lost original publication %+v", fr.Collection)
	}
	history, err := environment.PreviewHistory(t.Context(), path, "lab", environment.Retention{Modules: []string{"baseline"}, FullDays: 7, DailyDays: 30}, time.Now())
	if err != nil || history.Held != 1 {
		t.Fatalf("published report not protected %+v %v", history, err)
	}

	var batch struct {
		Result struct {
			Receipts []backup.FileReceipt
			Latest   string
		}
	}
	if err := json.Unmarshal(execute("collect", "--max-age", "5m"), &batch); err != nil {
		t.Fatal(err)
	}
	if len(batch.Result.Receipts) != 1 || batch.Result.Receipts[0].Source != cache.SourceReused ||
		batch.Result.Latest != filepath.Join(env.ToolDir("lab"), "latest") {
		t.Fatalf("environment batch %+v", batch)
	}
	var status struct{ Result backup.Observations }
	if err := json.Unmarshal(execute("cache", "status", "--collection"), &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Result.Records) != 1 || status.Result.Records[0].Source != cache.SourceReused ||
		!status.Result.Oldest.Equal(obs.RecordedAt) || status.Result.Counts.Available != 1 {
		t.Fatalf("batch status %+v", status)
	}
	var cacheStatus struct {
		operationHeader
		Result struct {
			Environment string
			Devices     []struct {
				Device        string
				Configuration *archive.Head
			}
		}
	}
	if err := json.Unmarshal(execute("cache", "status", "--offline"), &cacheStatus); err != nil {
		t.Fatal(err)
	}
	selected := cacheStatus.Result.Devices
	if !cacheStatus.matches("cache.status") || cacheStatus.Result.Environment != "lab" || len(selected) != 1 ||
		selected[0].Device != d.ID || selected[0].Configuration == nil || !selected[0].Configuration.Checked.Equal(obs.RecordedAt) {
		t.Fatalf("environment cache status %+v", cacheStatus)
	}
	var preview struct {
		operationHeader
		Result struct {
			Kind    string
			Devices int
			DryRun  bool `json:"dry_run"`
		}
	}
	if err := json.Unmarshal(execute("cache", "import", batch.Result.Latest, "--offline", "--dry-run"), &preview); err != nil {
		t.Fatal(err)
	}
	if !preview.matches("cache.import") || preview.Result.Kind != "configuration" || preview.Result.Devices != 1 || !preview.Result.DryRun {
		t.Fatalf("environment backup preview %+v", preview)
	}
}

func decodeResult(data []byte, out any) error {
	var doc struct {
		operationHeader
		Result    json.RawMessage
		Generated string
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if !doc.matches("check") || doc.Generated == "" {
		return fmt.Errorf("unexpected result schema %q", doc.Schema)
	}
	return json.Unmarshal(doc.Result, out)
}
