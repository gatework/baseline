package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/baseline/internal/cli"
)

func saveShift(t *testing.T) issueFlow {
	t.Helper()
	f := issueFlow{home: t.TempDir()}
	dir := t.TempDir()
	for name, config := range map[string]string{
		"SW1-192.0.2.1.txt": "#\n sysname SW1\n#\n telnet server enable\n#\nreturn\n",
		"SW2-192.0.2.2.txt": "#\n sysname SW2\n#\n snmp-agent unknown-syntax\n#\nreturn\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.run(t, cli.ExitIncomplete, "check", fixtureBackup, dir, "--check", "snmp.default_community,service.telnet", "--save", "shift")
	return f
}

func TestIssueScopeSeparatesOriginalAndSelection(t *testing.T) {
	t.Parallel()
	f := saveShift(t)
	args := []string{"issues", "list", "--environment=fixture", "--from", "shift", "--select", "SW1", "--check", "service.telnet", "--severity", "critical"}
	body := f.run(t, cli.ExitIncomplete, args...)
	if !strings.Contains(body, "原报告") || !strings.Contains(body, "当前范围") || !strings.Contains(body, "符合筛选 0") {
		t.Fatalf("missing context for empty filtered page: %s", body)
	}
	var page struct {
		Status string
		Result struct {
			Report struct {
				Devices, Gaps, Checks int
				Partial               bool
			} `json:"report_summary"`
			Summary        struct{ Devices, Open, Gaps, Checks, Assessed int }
			Partial        bool
			ScopePartial   *bool `json:"scope_partial"`
			Matched, Total int
		}
	}
	raw := f.run(t, cli.ExitIncomplete, append(args, "--json")...)
	if err := json.Unmarshal([]byte(raw), &page); err != nil {
		t.Fatal(err)
	}
	v := page.Result
	if page.Status != "partial" || !v.Partial || !v.Report.Partial || v.Report.Devices != 2 || v.Report.Gaps != 1 || v.Report.Checks != 2 ||
		v.ScopePartial == nil || *v.ScopePartial || v.Summary.Devices != 1 || v.Summary.Open != 1 || v.Summary.Gaps != 0 || v.Summary.Checks != 1 || v.Summary.Assessed != 1 || v.Total != 0 || v.Matched != 0 {
		t.Fatalf("global partial attributed to filtered scope: %s", raw)
	}
}

func TestIssueGapTargetAndReference(t *testing.T) {
	t.Parallel()
	f := saveShift(t)
	args := []string{"issues", "gaps", "--environment=fixture", "--from", "shift", "--exclude", "SW1"}
	raw := f.run(t, cli.ExitIncomplete, args...)
	if !strings.Contains(raw, "--select ip=192.0.2.2") || strings.Contains(raw, "192.0.2.1") {
		t.Fatalf("unscoped cache diagnostic: %s", raw)
	}
	_, tail, found := strings.Cut(raw, "baseline cache status ")
	if !found || !strings.Contains(tail, "--snapshot") {
		t.Fatalf("missing pinned command: %s", raw)
	}
	cache := f.run(t, cli.ExitOK, append([]string{"cache", "status"}, strings.Fields(tail)...)...)
	if !strings.Contains(cache, "配置备份 1/1 台") {
		t.Fatalf("lookup returned unexpected device: %s", cache)
	}
	page := f.query(t, cli.ExitIncomplete, "gaps", "--environment=fixture", "--from", "shift", "--include-reference", "--limit", "1")
	if page.Summary.Gaps != 1 || page.Total != 3 || page.Next != 1 || len(page.Gaps) != 1 {
		t.Fatalf("missing independent reference rows: %+v", page)
	}
	f.query(t, cli.ExitUsage, "gaps", "--environment=fixture", "--from", "shift", "--offset", "1", "--revision", string(page.Revision))
	next := f.query(t, cli.ExitIncomplete, "gaps", "--environment=fixture", "--from", "shift", "--offset", "1", "--revision", string(page.Revision), "--include-reference")
	if len(next.Gaps) != 2 || next.Next != 0 || next.Total != 3 || page.Gaps[0].Device == next.Gaps[0].Device {
		t.Fatalf("lost or duplicated reference page: %+v", next)
	}
}
