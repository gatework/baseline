package operator

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

func linkedRepairFixture(t *testing.T) (*op.Registry, string, string) {
	t.Helper()
	read, root := reportFixture(t)
	layout := bootstrap.Env{App: "baseline", Home: os.Getenv("HOME"), Environ: bootstrap.Environ(os.Environ())}
	const policy = "environment: lab\npolicy:\n  layers:\n    - name: time\n      checks:\n        ntp.servers: {params: {servers: [198.51.100.12, 198.51.100.13], order: any}}\n"
	if err := os.WriteFile(filepath.Join(layout.ConfigDir(), "baseline.yml"), []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	profile, err := layout.ReadEnvironment(ctx, "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "b", Name: "core", Platform: "h3c", Mgmt: netip.MustParseAddr("192.0.2.2"), Site: "east"}
	inv, _ := device.New([]device.Device{d})
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(ctx, st, inv.All()); err != nil {
		t.Fatal(err)
	}
	const config = "#\n version 7.1.070, Release 6351P06\n#\n sysname core\n#\n ntp-service enable\n ntp-service unicast-server 198.51.100.10\n ntp-service unicast-server 198.51.100.11\n#\nreturn\n"
	row, err := backup.Save(ctx, st, d, []byte(config), time.Now().UTC().Add(-time.Minute), cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	row.SessionIdentity, row.CollectionID = cache.IdentityMatched, "synthetic"
	if err := backup.Finish(ctx, st, []backup.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	_, set, err := snapshot.ImportSet(ctx, profile.CacheDir, "lab", inv, st.Root(), false)
	if err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	args := []string{"check", "--offline", "--snapshot", set.ID, "--check", "ntp.servers", "--save", "linked", "--json"}
	env := cli.Env{Home: layout.Home, Environ: layout.Environ, Stdout: &out, Stderr: &diag}
	if code := cli.Run(ctx, args, env); code != cli.ExitOK {
		t.Fatalf("save %d %.260s %.260s", code, out.String(), diag.String())
	}
	return read, root, cache.DeviceKey(d, "")
}

func TestRepairPreviewStagedPlan(t *testing.T) {
	read, root, deviceKey := linkedRepairFixture(t)
	query := func(opName string, args fields) fields {
		t.Helper()
		doc, err := read.Call(t.Context(), "baseline."+opName, args, nil)
		if err != nil {
			t.Fatalf("%s: %v", opName, err)
		}
		raw, err := json.Marshal(doc)
		if err != nil || bytes.Contains(raw, []byte("198.51.")) || bytes.Contains(raw, []byte("ntp-service")) || bytes.Contains(raw, []byte(root)) {
			t.Fatal("private inputs surfaced")
		}
		return doc
	}
	catalog, _ := query("report.list", fields{})["result"].(reportPage)
	if len(catalog.Rows) != 3 || catalog.Rows[0].Summary.Open != 2 {
		t.Fatalf("reports: %+v", catalog)
	}
	ref := string(catalog.Rows[0].Ref)
	doc := query("findings", fields{"report_ref": ref, "device_key": deviceKey})
	risks, _ := doc["result"].(page[riskRow])
	if len(risks.Rows) != 2 {
		t.Fatalf("findings: %.500v", doc)
	}
	doc = query("finding.repair_preview", fields{"report_ref": ref, "device_key": deviceKey, "finding_id": risks.Rows[0].Finding})
	preview, _ := doc["result"].(page[cli.RepairAssessment])
	if len(preview.Rows) != 1 || preview.Rows[0].State != "coupled" || preview.Rows[0].Qualified || len(preview.Rows[0].Required) != 2 {
		t.Fatalf("preview: %.1200v", doc)
	}
	p := preview.Rows[0]
	reg, err := op.NewRegistry(OperationsForEnvironment("lab", root))
	if err != nil {
		t.Fatal(err)
	}
	args := fields{"report_ref": ref, "finding_ids": p.Required, "scope_sha256": p.ScopeDigest}
	for _, key := range []string{"report_ref", "report"} {
		if key == "report" {
			delete(args, "report_ref")
			args["report"] = "linked"
		}
		plan, err := reg.Call(t.Context(), "baseline.change.plan", args, op.Grants{"plan": true})
		if err != nil || plan["status"] != "ok" {
			t.Fatalf("plan via %s: %v %.1000v", key, err, plan)
		}
	}
}

// Projecting a personal MCP catalog can reorder operations in place.
// Each handler must validate against its own declaration after projection.
func TestPlanAfterCatalogProjection(t *testing.T) {
	read, _, deviceKey := linkedRepairFixture(t)
	routes := Operations()
	planIndex := slices.IndexFunc(routes, func(o op.Operation) bool { return o.ID == "baseline.change.plan" })
	impactIndex := slices.IndexFunc(routes, func(o op.Operation) bool { return o.ID == "baseline.policy.impact" })
	if planIndex < 0 || impactIndex < 0 {
		t.Fatal("missing governance operations")
	}
	routes[planIndex], routes[impactIndex] = routes[impactIndex], routes[planIndex]
	plan := routes[impactIndex]
	data, err := read.Call(t.Context(), "baseline.report.list", fields{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reports, _ := data["result"].(reportPage)
	ref := string(reports.Rows[0].Ref)
	data, err = read.Call(t.Context(), "baseline.findings", fields{"report_ref": ref, "device_key": deviceKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := data["result"].(page[riskRow])
	if len(page.Rows) != 2 {
		t.Fatal("unexpected linked issues")
	}
	ids := []string{page.Rows[0].Finding, page.Rows[1].Finding}
	data, err = read.Call(t.Context(), "baseline.finding.repair_preview", fields{"report_ref": ref, "finding_ids": ids}, nil)
	if err != nil {
		t.Fatal(err)
	}
	batch, ok := data["result"].(repairPage)
	if !ok || len(batch.Actions) != 1 || batch.Actions[0].Count != len(batch.Rows) || batch.ScopeDigest == "" || batch.Devices != 1 || batch.Ready != 1 || len(batch.Required) != 2 {
		t.Fatalf("batch: %.900v", data)
	}
	args := fields{"environment": "lab", "report_ref": ref, "finding_ids": ids}
	if missing, err := plan.Invoke(t.Context(), args); err == nil && missing["status"] == "ok" {
		t.Fatal("issued without a reviewed scope")
	}
	args["scope_sha256"] = batch.ScopeDigest
	result, err := plan.Invoke(t.Context(), args)
	if err != nil || result["status"] != "ok" {
		t.Fatalf("plan after projection: %.450v %v", result, err)
	}
}

func TestCountRepairsAcrossPages(t *testing.T) {
	t.Parallel()
	rows := make([]cli.RepairItem, 12)
	for i := range rows {
		rows[i].Rule = "ntp.servers"
		rows[i].Change = "reconcile_endpoints"
	}
	rows[10].Change = "align_source_interface"
	rows[11].Rule = "syslog.servers"
	counts := countRepairs(rows)
	if len(counts) != 3 || counts[0].Count != 10 || counts[1].Change != rows[10].Change || counts[2].Rule != rows[11].Rule {
		t.Fatal(counts)
	}
}
