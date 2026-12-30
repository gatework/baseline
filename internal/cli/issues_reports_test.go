package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
)

func TestReportsInventory(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	code, raw := f.command(t, "issues", "reports", "--limit", "1")
	var doc struct {
		Operation string
		Result    struct {
			Environment string
			Total       int
			Revision    evidence.Digest
			Rows        []struct {
				Name, Integrity string
				Scope           evidence.Digest `json:"scope_sha256"`
				Digest          evidence.Digest `json:"report_sha256"`
				Generated       time.Time       `json:"generated_at"`
				Summary         struct{ Devices, Checks, Open, Gaps int }
			}
		}
	}
	if code != ExitOK || json.Unmarshal(raw, &doc) != nil || doc.Operation != "baseline.issues.reports" || doc.Result.Environment != "lab" || doc.Result.Total != 1 || len(doc.Result.Rows) != 1 || !doc.Result.Revision.Valid() {
		t.Fatalf("catalog %d %.500s", code, raw)
	}
	row := doc.Result.Rows[0]
	if row.Name != "shift" || row.Integrity != "verified" || !row.Scope.Valid() || !row.Digest.Valid() || row.Generated.IsZero() || row.Summary.Devices != 1 || row.Summary.Checks != 1 || row.Summary.Open != 1 || row.Summary.Gaps != 0 {
		t.Fatalf("unexpected report summary: %+v", row)
	}
	if bytes.Contains(raw, []byte(f.Home)) || bytes.Contains(raw, []byte("clock timezone BJ")) || strings.Contains(string(raw), "192.0.2.") {
		t.Fatal("catalog leaked local evidence")
	}
}

func catalogRootForTest(f boundFixture) string {
	a := app{env: f.Env}
	return filepath.Join(a.runtimeEnv().EnvironmentDir("lab"), "artifacts")
}

func catalogForTest(t *testing.T, f boundFixture, code int, opts ...string) reportCatalog {
	t.Helper()
	args := append([]string{"issues", "reports"}, opts...)
	got, raw := f.command(t, args...)
	var doc struct {
		Status string
		Result reportCatalog
		Next   []struct {
			Arguments struct {
				Revision evidence.Digest
				Offset   int
			}
		} `json:"next_actions"`
	}
	if got != code || json.Unmarshal(raw, &doc) != nil || bytes.Contains(raw, []byte(f.Home)) || doc.Status != map[int]string{0: "ok", 1: "partial", 2: "invalid"}[code] {
		t.Fatalf("catalog %v expected code %d, got %d: %.600s", opts, code, got, raw)
	}
	if doc.Result.Next > 0 && (len(doc.Next) != 1 || doc.Next[0].Arguments.Revision != doc.Result.Revision || doc.Next[0].Arguments.Offset != doc.Result.Next) {
		t.Fatal("missing continuation")
	}
	return doc.Result
}

func saveCatalogTest(t *testing.T, dir, name string, doc report.Report) {
	t.Helper()
	if _, err := publishBundle(t.Context(), filepath.Join(dir, name), doc, "ok"); err != nil {
		t.Fatal(err)
	}
}

func TestReportsStableOrderAndRevision(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	dir := catalogRootForTest(f)
	doc, err := readReport(filepath.Join(dir, "shift"))
	if err != nil {
		t.Fatal(err)
	}
	doc.GeneratedAt = doc.GeneratedAt.Add(-time.Hour)
	for _, name := range []string{"b", "a"} {
		saveCatalogTest(t, dir, name, doc)
	}
	first := catalogForTest(t, f, ExitOK, "--limit", "1")
	if len(first.Rows) != 1 || first.Rows[0].Name != "shift" || first.Next != 1 || first.Total != 3 {
		t.Fatalf("not ordered by report generation: %+v", first)
	}
	future := time.Now().Add(24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "b"), future, future); err != nil {
		t.Fatal(err)
	}
	paging := []string{"--offset", "1", "--revision", string(first.Revision)}
	rest := catalogForTest(t, f, ExitOK, paging...)
	if len(rest.Rows) != 2 || rest.Rows[0].Name != "a" || rest.Rows[1].Name != "b" || rest.Next != 0 || rest.Rows[0].Scope != first.Rows[0].Scope {
		t.Fatalf("unstable ties or policy scope: %+v", rest)
	}
	var out, diag bytes.Buffer
	f.Stdout, f.Stderr = &out, &diag
	if c := Run(t.Context(), []string{"issues", "reports", "--limit", "1", "--environment", "lab"}, f.Env); c != 0 || !strings.Contains(out.String(), first.Rows[0].Scope.Short()) || !strings.Contains(out.String(), "--offset 1") || !strings.Contains(out.String(), string(first.Revision)) {
		t.Fatalf("missing human navigation: %d %.500s %.300s", c, out.String(), diag.String())
	}
	saveCatalogTest(t, dir, "extra", doc)
	catalogForTest(t, f, ExitUsage, paging...)
}

func TestReportsDamagedRetiredAndForeign(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	dir := catalogRootForTest(f)
	doc, err := readReport(filepath.Join(dir, "shift"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "shift"), filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"other", "corrupt", "missing", "unsafe", "duplicate"} {
		saveCatalogTest(t, dir, name, doc)
	}
	if err := os.WriteFile(filepath.Join(dir, "other", "manifest.json"), []byte(`{"schema":"foreign.bundle.v1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "corrupt", partName(0)), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "missing", "manifest.json")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "unsafe", partName(0))
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "shift", partName(0)), link); err != nil {
		t.Fatal(err)
	}
	doc.PolicyBasis = policyTrial
	doc.PolicyDigest = evidence.DigestString("trial")
	saveCatalogTest(t, dir, "preview", doc)
	doc.PolicyBasis, doc.PolicyDigest = policyFormal, ""
	doc.Devices[0].Device.ID = "retired"
	saveCatalogTest(t, dir, "old", doc)
	doc.Environment = "other"
	saveCatalogTest(t, dir, "foreign", doc)
	catalog := catalogForTest(t, f, ExitIncomplete)
	if !catalog.Partial || catalog.Invalid != 3 || catalog.Total != 6 || len(catalog.Rows) != 6 {
		t.Fatalf("unexpected inventory %+v", catalog)
	}
	for _, r := range catalog.Rows {
		switch r.Name {
		case "old":
			if r.Summary == nil || r.Summary.Unverified != 1 {
				t.Fatalf("retired report %v", r)
			}
		case "shift", "duplicate":
			if r.Summary == nil || r.Summary.Unverified != 0 || r.Summary.Open != 1 {
				t.Fatalf("valid report %v", r)
			}
		case "corrupt", "missing", "unsafe":
			if r.Integrity != "invalid" || r.Summary != nil || r.Digest != "" || r.Reason == "" {
				t.Fatalf("trusted invalid report %+v", r)
			}
		default:
			t.Fatalf("listed non-report %s", r.Name)
		}
	}
}

func TestReportsNoImplicitWrites(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	f.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	dir := catalogRootForTest(f)
	catalog := catalogForTest(t, f, ExitOK)
	if catalog.Rows == nil || catalog.Total != 0 || !catalog.Revision.Valid() {
		t.Fatalf("empty catalog %+v", catalog)
	}
	for _, args := range [][]string{{"--offset", "-1"}, {"--offset", "1"}, {"--revision="}, {"--limit", "101"}, {"--limit", "0"}, {"--select", "leaf"}, {"--exclude", "leaf"}, {"--live"}, {"--snapshot", "id"}, {"--policy", "file"}} {
		catalogForTest(t, f, ExitUsage, args...)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("read-only discovery created storage")
	}
}

func TestReportsSeparateIntegrityAndCoverage(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	dir := catalogRootForTest(f)
	doc, err := readReport(filepath.Join(dir, "shift"))
	if err != nil {
		t.Fatal(err)
	}
	doc.GeneratedAt = doc.GeneratedAt.Add(-time.Minute)
	doc.Devices[0].Layers = []string{"other-policy"}
	doc.Devices[0].Source = report.Source{Environment: "lab"}
	if _, err = publishBundle(t.Context(), filepath.Join(dir, "incomplete"), doc, "partial"); err != nil {
		t.Fatal(err)
	}
	c := catalogForTest(t, f, ExitOK)
	if len(c.Rows) != 2 || c.Partial || c.Invalid != 0 || c.Rows[1].Integrity != "verified" || !c.Rows[1].Summary.Partial || c.Rows[1].Summary.Gaps == 0 || c.Rows[0].Scope == c.Rows[1].Scope {
		t.Fatalf("coverage and integrity conflated: %+v", c)
	}
	if err := os.WriteFile(filepath.Join(dir, "incomplete", partName(0)), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	catalogForTest(t, f, ExitUsage, "--offset", "1", "--revision", string(c.Revision))
}
