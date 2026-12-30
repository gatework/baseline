package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/internal/issues"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
)

type issueFlow struct {
	home string
}

type issuePage struct {
	Source   string                           `json:"source"`
	Name     string                           `json:"report_name"`
	Digest   evidence.Digest                  `json:"report_sha256"`
	Revision evidence.Digest                  `json:"revision"`
	Total    int                              `json:"total"`
	Next     int                              `json:"next_offset"`
	Rows     []issues.Risk                    `json:"rows"`
	Gaps     []issues.Gap                     `json:"gaps"`
	Detail   *issues.Diagnosis                `json:"diagnosis"`
	Advice   *issues.Guidance                 `json:"guidance"`
	Summary  struct{ Open, Gaps, Waived int } `json:"summary"`
}

func (f issueFlow) run(t *testing.T, want int, args ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	env := cli.Env{Home: f.home, Stdout: &out, Stderr: &diag}
	code := runFixtureCLI(t, args, env)
	if code != want {
		t.Fatalf("%v returned %d, want %d: %.800s %.300s", args, code, want, out.String(), diag.String())
	}
	if args[0] == "issues" {
		for _, forbidden := range []string{"EXAMPLEONLY", "snmp-agent community", "telnet server enable", "password cipher", f.home} {
			if strings.Contains(out.String(), forbidden) {
				t.Fatalf("%s leaked configuration or a local path", args[1])
			}
		}
	}
	return out.String()
}

func (f issueFlow) query(t *testing.T, want int, args ...string) issuePage {
	t.Helper()
	body := f.run(t, want, append([]string{"issues"}, append(args, "--json")...)...)
	var doc struct {
		operationHeader
		Status   string
		Result   issuePage
		Evidence []string
		Next     []struct {
			Operation string
			Args      struct {
				Offset   int
				Revision evidence.Digest
			} `json:"arguments"`
		} `json:"next_actions"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil || !doc.matches("issues."+args[0]) {
		t.Fatalf("invalid %s response: %v %.500s", args[0], err, body)
	}
	status := map[int]string{0: "ok", 1: "partial", 2: "invalid", 3: "findings"}
	if doc.Status != status[want] {
		t.Fatalf("inconsistent status for %v: %s", args, doc.Status)
	}
	for _, row := range doc.Result.Rows {
		if row.Evidence != "" && !slices.Contains(doc.Evidence, row.Evidence) {
			t.Fatalf("missing evidence reference for %s", row.Finding)
		}
	}
	if doc.Result.Next != 0 {
		for _, next := range doc.Next {
			if next.Operation == doc.Operation && next.Args.Offset == doc.Result.Next && next.Args.Revision == doc.Result.Revision {
				return doc.Result
			}
		}
		t.Fatal("missing bound continuation")
	}
	return doc.Result
}

func TestIssueFlowNamedAndCurrent(t *testing.T) {
	t.Parallel()
	f := issueFlow{home: t.TempDir()}
	const rules = "service.telnet,snmp.default_community"
	const host = "LAB1-10-SW01"
	current := f.query(t, cli.ExitFindings, "list", fixtureBackup, fixtures, "--select", host, "--check", rules)
	if current.Source != "current" || len(current.Rows) != 2 || current.Rows[0].Rule != "snmp.default_community" || current.Rows[1].Rule != "service.telnet" {
		t.Fatalf("wrong offline priorities: %+v", current)
	}
	f.run(t, cli.ExitOK, "check", fixtureBackup, fixtures, "--select", host, "--check", rules, "--save", "shift")
	const env = "--environment=fixture"
	page := f.query(t, cli.ExitFindings, "list", env, "--from", "shift", "--limit", "1")
	if page.Source != "report" || page.Name != "shift" || !page.Digest.Valid() || !page.Revision.Valid() || page.Total != 2 || page.Summary.Open != 2 ||
		page.Next != 1 || len(page.Rows) != 1 || page.Rows[0].Finding != current.Rows[0].Finding {
		t.Fatalf("first page failed to preserve issue identity: %+v", page)
	}
	human := f.run(t, cli.ExitFindings, "issues", "list", env, "--from", "shift", "--limit", "1")
	if !strings.Contains(human, "--offset 1") || !strings.Contains(human, string(page.Revision)) || !strings.Contains(human, "--from shift") {
		t.Fatalf("missing text continuation: %s", human)
	}
	next := f.query(t, cli.ExitFindings, "list", env, "--from", "shift", "--offset", strconv.Itoa(page.Next), "--revision", string(page.Revision))
	if len(next.Rows) != 1 || next.Rows[0].Finding != current.Rows[1].Finding || next.Next != 0 || next.Revision != page.Revision {
		t.Fatalf("second page mismatch: %+v", next)
	}
	f.query(t, cli.ExitUsage, "list", env, "--from", "shift", "--offset", "1", "--revision", string(page.Revision), "--state", "all")
	critical := f.query(t, cli.ExitFindings, "list", env, "--from", "shift", "--state", "all", "--severity", "critical")
	if len(critical.Rows) != 1 || !critical.Rows[0].Open || critical.Rows[0].Severity != "critical" || critical.Rows[0].Finding != page.Rows[0].Finding {
		t.Fatalf("minimum severity filtering: %+v", critical)
	}
	id := critical.Rows[0].Finding
	if !evidence.Digest(id).Valid() {
		t.Fatalf("invalid finding ID %q", id)
	}
	row := f.query(t, cli.ExitFindings, "show", id[:12], env, "--from", "shift")
	if row.Detail == nil || row.Detail.Risk.Finding != id || len(row.Detail.Lines) == 0 || row.Advice == nil || len(row.Advice.Checks) == 0 || row.Advice.Impact == "" {
		t.Fatalf("diagnosis missing facts or next step: %+v", row)
	}
	for _, args := range [][]string{{"list"}, {"show", id[:12]}} {
		body := f.run(t, cli.ExitFindings, append([]string{"issues"}, append(args, env, "--from", "shift")...)...)
		for _, token := range []string{host, id[:12], critical.Rows[0].Rule} {
			if !strings.Contains(body, token) {
				t.Fatalf("%v cannot identify %q: %.500s", args, token, body)
			}
		}
	}
	layout := nboot.Env{App: "baseline", Home: f.home}
	path := filepath.Join(layout.EnvironmentDir("fixture"), "artifacts", "shift")
	local := f.query(t, cli.ExitFindings, "show", id, "--report", path, env)
	if local.Digest != page.Digest || local.Detail == nil || local.Detail.Risk.Finding != id {
		t.Fatal("local bundle replay changed the selected finding")
	}
	f.query(t, cli.ExitUsage, "show", strings.Repeat("0", 64), env, "--from", "shift")
}

func TestIssueFlowPartialAndMissingFacts(t *testing.T) {
	t.Parallel()
	f := issueFlow{home: t.TempDir()}
	dir := t.TempDir()
	body := "#\n sysname SW\n#\n telnet server enable\n#\n snmp-agent unknown-syntax\n#\nreturn\n"
	if err := os.WriteFile(filepath.Join(dir, "SW-192.0.2.1.txt"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	report := f.run(t, cli.ExitIncomplete, "check", fixtureBackup, dir, "--check", "snmp.default_community,service.telnet", "--json")
	path := filepath.Join(t.TempDir(), "fixed.json")
	if err := os.WriteFile(path, []byte(report), 0600); err != nil {
		t.Fatal(err)
	}
	open := f.query(t, cli.ExitIncomplete, "list", "--report", path)
	if open.Summary.Gaps == 0 || open.Summary.Open == 0 || len(open.Rows) != 1 || open.Rows[0].Rule != "service.telnet" {
		t.Fatalf("partial report dropped confirmed findings: %+v", open)
	}
	gaps := f.query(t, cli.ExitIncomplete, "gaps", "--report", path)
	if len(gaps.Rows) != 0 || len(gaps.Gaps) == 0 || gaps.Total != open.Summary.Gaps || gaps.Summary.Open != open.Summary.Open {
		t.Fatalf("gaps conflated with confirmed findings: %+v", gaps)
	}
	item := gaps.Gaps[0]
	if item.Rule != "snmp.default_community" || item.Code == "" || item.Next == "" || item.Recovery == "" || len(item.Dimensions) == 0 {
		t.Fatalf("no actionable gap: %+v", item)
	}
}

func TestIssueFlowRejectsUnsafeCombinations(t *testing.T) {
	t.Parallel()
	f := issueFlow{home: t.TempDir()}
	id := strings.Repeat("a", 12)
	for _, args := range [][]string{
		{"list", "--from", "../other"}, {"list", "--from", "a", "--report", "a"},
		{"list", "--check="}, {"list", "--topic="}, {"list", "--select="}, {"list", "--exclude="},
		{"list", "--state", "pending"}, {"list", "--severity", "urgent"},
		{"list", "--limit", "101"}, {"list", "--offset", "1"}, {"gaps", "--limit", "0"},
		{"show", "12345678901"}, {"show", "zzzzzzzzzzzz"}, {"show", id, "--live"},
		{"recheck", id}, {"recheck", id, "--from", "shift"},
		{"recheck", id, "--from", "shift", "--snapshot", strings.Repeat("a", 64), "--collection-id", "batch"},
	} {
		f.query(t, cli.ExitUsage, args...)
	}
}

func TestIssueFlowWaivedIsNotResolved(t *testing.T) {
	t.Parallel()
	f := issueFlow{home: t.TempDir()}
	path := filepath.Join(f.home, "baseline.yml")
	config := `policy:
  layers:
    - name: default
  waivers:
    - {id: W-1, scope: ["LAB1-*"], checks: [service.telnet], reason: lab, owner: ops, expires: 2099-01-01}
`
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	f.run(t, cli.ExitOK, "check", fixtureBackup, fixtures, "--select", "LAB1-10-SW01", "--check", "service.telnet", "--settings", path, "--save", "review", "--json")
	const env = "--environment=fixture"
	open := f.query(t, cli.ExitOK, "list", env, "--from", "review")
	if open.Total != 0 || len(open.Rows) != 0 || open.Summary.Waived != 1 || open.Summary.Open != 0 {
		t.Fatalf("waived finding counted as open: %+v", open)
	}
	waived := f.query(t, cli.ExitOK, "list", env, "--from", "review", "--state", "waived")
	if len(waived.Rows) != 1 || waived.Rows[0].Open || waived.Rows[0].Rule != "service.telnet" {
		t.Fatalf("expected an explicit waiver: %+v", waived)
	}
	f.query(t, cli.ExitUsage, "recheck", waived.Rows[0].Finding, env, "--from", "review", "--snapshot", strings.Repeat("a", 64))
}

func TestIssueFlowContinuationRejectsChangedInput(t *testing.T) {
	t.Parallel()
	f := issueFlow{home: t.TempDir()}
	doc := f.run(t, cli.ExitOK, "check", fixtureBackup, fixtures, "--select", "LAB1-10-SW01", "--check", "service.telnet,snmp.default_community", "--json")
	path := filepath.Join(f.home, "report.json")
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	first := f.query(t, cli.ExitFindings, "list", "--report", path, "--limit", "1")
	if first.Next != 1 || len(first.Rows) != 1 {
		t.Fatal("expected another page")
	}
	// A syntactically valid replacement with unchanged visible results still
	// represents different bytes. Continuing must not splice those reports.
	if err := os.WriteFile(path, []byte(" "+doc), 0600); err != nil {
		t.Fatal(err)
	}
	f.query(t, cli.ExitUsage, "list", "--report", path, "--offset", "1", "--revision", string(first.Revision))
}
