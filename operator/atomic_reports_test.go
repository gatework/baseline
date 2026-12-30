package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
)

func reportFixture(t *testing.T) (*op.Registry, string) {
	t.Helper()
	home := t.TempDir()
	for key, value := range map[string]string{"HOME": home, "GATEWORK_CONFIG_HOME": filepath.Join(home, "etc"), "GATEWORK_DATA_HOME": filepath.Join(home, "var"), "GATEWORK_ENVIRONMENT": "lab"} {
		t.Setenv(key, value)
	}
	layout := bootstrap.Env{App: "baseline", Home: home, Environ: bootstrap.Environ(os.Environ())}
	dir := filepath.Join(layout.ConfigDir(), "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"lab.yml": "inventory: devices.yml\n", "devices.yml": "devices:\n - {id: b, name: core, platform: h3c, mgmt: 192.0.2.2, site: east}\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	profile, err := layout.ReadEnvironment(t.Context(), "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "b", Name: "core", Platform: "h3c", Mgmt: netip.MustParseAddr("192.0.2.2"), Site: "east"}
	for i, name := range []string{"private-before", "private-after"} {
		snapshot, _ := scopeArchive(t, layout, profile, d, 7+i)
		var out, diag bytes.Buffer
		args := []string{"check", "--offline", "--snapshot", snapshot, "--check", "clock.timezone", "--save", name, "--json"}
		env := cli.Env{Home: home, Environ: layout.Environ, Stdout: &out, Stderr: &diag}
		if code := cli.Run(t.Context(), args, env); code != cli.ExitOK {
			t.Fatalf("save %d %.260s %.260s", code, out.String(), diag.String())
		}
	}
	root := filepath.Join(layout.EnvironmentDir("lab"), "artifacts")
	reg, err := op.NewRegistry(AtomicOperationsForEnvironment("lab", root))
	if err != nil {
		t.Fatal(err)
	}
	return reg, root
}

func TestAtomicReportDiscoveryAndComparison(t *testing.T) {
	reg, root := reportFixture(t)
	call := func(id string, args fields) fields {
		t.Helper()
		doc, err := reg.Call(t.Context(), "baseline."+id, args, nil)
		if err != nil {
			t.Fatalf("%s %v", id, err)
		}
		raw, err := json.Marshal(doc)
		if err != nil || len(raw) > maxDocument || bytes.Contains(raw, []byte("private-")) || bytes.Contains(raw, []byte("192.0.2.2")) || bytes.Contains(raw, []byte(root)) || bytes.Contains(raw, []byte("clock timezone ")) {
			t.Fatal("response contained private data or exceeded budget")
		}
		return doc
	}
	first := call("report.list", fields{"limit": 1})
	list, ok := first["result"].(reportPage)
	if !ok || list.Total != 2 || list.Next != 1 || list.Rows[0].Summary.Open != 0 {
		t.Fatalf("list: %+v", list)
	}
	rest := call("report.list", fields{"offset": 1, "revision": list.Revision})
	second, ok := rest["result"].(reportPage)
	if !ok || len(second.Rows) != 1 || second.Rows[0].Summary.Open != 1 {
		t.Fatalf("rest: %+v", second)
	}
	latest := call("report.list", fields{"latest": true})
	actions, _ := latest["next_actions"].([]fields)
	if len(actions) != 1 || actions[0]["operation"] != "baseline.risk.compare" {
		t.Fatalf("pair: %+v", latest)
	}
	args, _ := actions[0]["arguments"].(fields)
	doc := call("risk.compare", args)
	comparison, ok := doc["result"].(cli.Comparison)
	if !ok || comparison.Total != 1 || comparison.Counts.Passed != 1 || comparison.Counts.Pending != 1 || comparison.Counts.Resolved != 0 || comparison.Scope.Coverage.Comparable != 1 || comparison.Rows[0].Service != "not_verified" || doc["status"] != "findings" {
		t.Fatalf("comparison: %+v", doc)
	}
	verifyComparisonLinks(t, doc, call)
	args["state"] = "new"
	filtered, ok := call("risk.compare", args)["result"].(cli.Comparison)
	if !ok || filtered.Total != 0 || filtered.Counts.Passed != 1 || filtered.Revision == comparison.Revision {
		t.Fatal("filter changed evidence or kept unbound revision")
	}
	args["revision"] = comparison.Revision
	if _, err := reg.Call(t.Context(), "baseline.risk.compare", args, nil); op.ErrorIssue(err).Code != "revision_changed" {
		t.Fatalf("stale page %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "private-after", "report-00000.part"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	delete(args, "revision")
	if _, err := reg.Call(t.Context(), "baseline.risk.compare", args, nil); !errors.Is(err, op.ErrArguments) {
		t.Fatalf("corrupt report %v", err)
	}
	if _, err := reg.Call(t.Context(), "baseline.report.list", fields{"offset": 1, "revision": list.Revision}, nil); op.ErrorIssue(err).Code != "revision_changed" {
		t.Fatalf("stale catalog %v", err)
	}
}

func verifyComparisonLinks(t *testing.T, doc fields, call func(string, fields) fields) {
	t.Helper()
	raw, err := json.Marshal(doc["result"])
	if err != nil || !bytes.Contains(raw, []byte(`"next_step":"verify_configuration"`)) || bytes.Contains(raw, []byte(`"next_action"`)) {
		t.Fatalf("comparison must preserve guidance through MCP projection: %s (%v)", raw, err)
	}
	links, _ := doc["next_actions"].([]fields)
	if len(links) != 2 {
		t.Fatalf("expected diagnosis and sources: %+v", links)
	}
	for _, a := range links {
		id, _ := a["operation"].(string)
		params, _ := a["arguments"].(fields)
		got := call(strings.TrimPrefix(id, "baseline."), params)
		if got["result"] == nil {
			t.Fatalf("unfollowable action: %s", id)
		}
	}
}

func TestAtomicReportSelection(t *testing.T) {
	t.Parallel()
	stamp := time.Now()
	rows := []cli.ReportHeader{{Generated: stamp, Scope: "a"}, {Generated: stamp.Add(-time.Minute), Scope: "a"}, {Generated: stamp.Add(-2 * time.Minute), Scope: "a"}}
	if latestReportPair(rows) != "" || latestReportPair(rows[:1]) != "two_reports_required" {
		t.Fatal("pair selection")
	}
	rows[2].Generated = rows[1].Generated
	if latestReportPair(rows) != "ambiguous_reports" {
		t.Fatal("ambiguous previous report")
	}
	rows[1].Generated = stamp
	if latestReportPair(rows) != "ambiguous_reports" {
		t.Fatal("ambiguous latest report")
	}
	rows[1].Generated = stamp.Add(-time.Second)
	rows[1].Scope = "b"
	if latestReportPair(rows) != "report_scope_changed" {
		t.Fatal("different scope")
	}
}

func TestAtomicComparisonAdmission(t *testing.T) {
	t.Parallel()
	lock := make(chan struct{}, 1)
	lock <- struct{}{}
	s := scope{}
	operation := s.reportOperation(lock, op.Operation{ID: "baseline.report.list", Effect: "read", InputSchema: inputSchema(s, "latest", ""), OutputSchema: op.ResultSchemaFor[reportPage]()}, s.reportList)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := operation.Invoke(ctx, fields{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("admission ignored cancellation %v", err)
	}
}
