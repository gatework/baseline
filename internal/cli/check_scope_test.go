package cli_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
)

func TestAuditOutputFailure(t *testing.T) {
	t.Parallel()
	reader, out := io.Pipe()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for _, cmd := range [][]string{
		{"check", "--check", "ntp.servers", "--format", "table"},
		{"report", "--check", "ntp.servers", "--format", "json"},
		{"check", "--check", "ntp.servers", "--format", "matrix"},
		{"checks"}, {"checks", "--topics", "--json"},
		{"cache", "status", "--collection"}, {"cache", "status", "--collection", "--json"},
		{"explain", "ntp.servers"}, {"explain", "ntp.servers", "--json"},
	} {
		var diag bytes.Buffer
		args := append([]string{"--no-settings", fixtureBackup, fixtures, "--select", "192.0.2.11"}, cmd...)
		code := runFixtureCLI(t, args, cli.Env{Stdout: out, Stderr: &diag})
		want := io.ErrClosedPipe.Error()
		if slices.Contains(cmd, "--json") || slices.Contains(cmd, "json") {
			want = "operation_failed"
		}
		if code != cli.ExitIncomplete || !strings.Contains(diag.String(), want) {
			t.Errorf("%v: exit %d, stderr %q", cmd, code, diag.String())
		}
	}
}

func TestCheckAndStatusAgreeOnChangedBackup(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	s, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{Name: "bad-sw", Vendor: "h3c", Mgmt: netip.MustParseAddr("192.0.2.1")}
	if err := backup.Begin(t.Context(), s, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	row, err := backup.Save(t.Context(), s, d, []byte("sysname sw1\n#\nreturn"), time.Now(), cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Finish(t.Context(), s, []backup.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, row.File), []byte("sysname new\n#\nreturn"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, op := range [][]string{{"check", "--check", "service.ssh"}, {"cache", "status", "--collection"}} {
		for _, scope := range [][]string{nil, {"--select", d.Mgmt.String()}} {
			args := append([]string{"--no-settings", fixtureBackup, root, "--json"}, op...)
			code, data := run(t, append(args, scope...)...)
			var o backup.Observations
			if op[0] == "check" {
				var r struct {
					Source   backup.Counts
					Evidence backup.Observations
				}
				if err := decodeResult([]byte(data), &r); err != nil {
					t.Fatal(err, data)
				}
				if r.Source != r.Evidence.Counts {
					t.Fatal(r)
				}
				o = r.Evidence
			} else {
				var doc struct{ Result backup.Observations }
				if err := json.Unmarshal([]byte(data), &doc); err != nil {
					t.Fatal(err, data)
				}
				o = doc.Result
			}
			if code != cli.ExitIncomplete || o.Counts != (backup.Counts{Selected: 1, Invalid: 1}) || len(o.Records) != 1 || o.Records[0].Reason != "integrity_mismatch" || !o.Oldest.IsZero() || !o.Newest.IsZero() || !o.Records[0].CapturedAt.IsZero() {
				t.Fatalf("%v %v: exit %d, %+v", op, scope, code, o)
			}
		}
	}
}

func TestSingleDeviceScopeAndSourceHealth(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		device         string
		exit           int
		source, errors int
		health         bool
	}{
		{"lab1-10-sw01", 0, 1, 0, true}, {"192.0.2.99", cli.ExitIncomplete, 0, 1, false},
	} {
		code, data := run(t, "check", "--no-settings", fixtureBackup, fixtures, "--select", tc.device, "--topic", "SNMP", "--check", "snmp.default_community", "--json")
		var v struct {
			report.Report
			Summary report.Summary
		}
		if err := decodeResult([]byte(data), &v); err != nil {
			t.Fatal(err, data)
		}
		if code != tc.exit || v.Source.Selected != 1 || v.Source.Available != tc.source || len(v.Devices) != 1 || len(v.Checks) != 1 || v.Checks[0].ID != "snmp.default_community" || v.Summary.Checks.Errors != tc.errors || (v.Summary.PassRate != nil) != tc.health {
			t.Fatalf("%s: exit %d summary %+v", tc.device, code, v.Summary)
		}
		if tc.errors > 0 && v.Devices[0].FailureReason() != "file_missing" {
			t.Errorf("failure reason %s", v.Devices[0].FailureReason())
		}
	}
}

func TestValidationBeforeOnline(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"--topic", "unknown-topic"}, {"--topic", "ntp", "--check", "service.ssh_acl"}, {"--device="}, {"--select="}, {"--export", "no-extension"}, {"--limit", "-1"}, {"--check="}} {
		code, out := run(t, append([]string{"check", "--no-settings", "--collect"}, args...)...)
		if code != 2 || strings.Contains(out, "正在读取在线") || strings.Contains(out, "inventory") {
			t.Fatal(args, code, out)
		}
	}
}

func TestDefaultAndDetailedReport(t *testing.T) {
	t.Parallel()
	base := []string{"check", "--no-settings", fixtureBackup, fixtures}
	code, out := run(t, base...)
	if code != cli.ExitIncomplete || strings.Contains(out, "未豁免问题（显示") || !strings.Contains(out, "检查项通过率") || strings.Count(out, "备份文件缺失") != 1 || strings.Contains(out, "LAB9-GONE") {
		t.Fatal(code, out)
	}
	code, out = run(t, append(base, "--limit", "1")...)
	if code != cli.ExitIncomplete || !strings.Contains(out, "未豁免问题（显示 1 /") || strings.Count(out, "LAB9-GONE") != 1 {
		t.Fatal(code, out)
	}
	code, out = run(t, append(base, "--select", "192.0.2.11", "--check", "ntp.servers", "--details")...)
	table := strings.Join(strings.Fields(out), " ")
	if code != cli.ExitOK || !strings.Contains(table, "停用 不适用 检查不完整 错误 检查内容") ||
		!strings.Contains(table, "ntp.servers medium 0 0 1 0 0 0 0 0 NTP 服务器") {
		t.Fatal(code, out)
	}
}

func TestPartialExcelIncludesEveryFinding(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.xlsx")
	var out, diag bytes.Buffer
	code := runFixtureCLI(t, []string{"check", "--no-settings", fixtureBackup, fixtures, "--json", "--export", path, "--limit", "1"}, cli.Env{Stdout: &out, Stderr: &diag})
	var v struct {
		Devices []report.Device
		Summary report.Summary
	}
	if code != cli.ExitIncomplete || decodeResult(out.Bytes(), &v) != nil || strings.Count(diag.String(), path) != 1 || strings.Contains(out.String(), path) {
		t.Fatalf("exit %d, stderr %s", code, diag.String())
	}
	b, err := excelize.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	rows, err := b.GetRows("问题明细")
	if err != nil || len(rows)-1 != v.Summary.OpenFindings+v.Summary.WaivedFindings || len(rows) < 3 {
		t.Fatalf("%d %v", len(rows), err)
	}
}

func TestDeviceAmbiguityAndMissingEvidence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if err := os.WriteFile(filepath.Join(dir, "SW-"+ip+".txt"), []byte("#\n sysname SW\n#\n snmp-agent unknown-syntax\n#\nreturn\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"check", "--no-settings", fixtureBackup, dir, "--select", "sw", "--check", "snmp.default_community"}
	code, out := run(t, "explain", "snmp.default_community", "--no-settings", fixtureBackup, dir, "--select", "hostname=SW")
	if code != cli.ExitError || !strings.Contains(out, "多台设备") {
		t.Fatal(code, out)
	}
	args[5] = "192.0.2.1"
	code, out = run(t, args...)
	if code != cli.ExitIncomplete || !strings.Contains(out, "暂无评分") || !strings.Contains(out, "证据不足 1") {
		t.Fatal(code, out)
	}
}
