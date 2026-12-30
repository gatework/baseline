package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/netops/v2/evidence"
)

func TestAtomicReportListScope(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	dir := catalogRootForTest(f)
	doc, err := readReport(filepath.Join(dir, "shift"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(dir, "private-label"), os.DirFS(filepath.Join(dir, "shift"))); err != nil {
		t.Fatal(err)
	}
	saveCatalogTest(t, dir, "damaged", doc)
	if err := os.WriteFile(filepath.Join(dir, "damaged", partName(0)), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	doc.Environment = "elsewhere"
	saveCatalogTest(t, dir, "foreign", doc)
	doc.Environment = "lab"
	doc.Devices[0].Device.Name = "retired"
	saveCatalogTest(t, dir, "retired", doc)
	h := bootstrap.History{Environment: "lab", Members: f.inv}
	rows, bad, err := ListReports(t.Context(), dir, h, time.Now())
	if err != nil || len(rows) != 1 || bad != 2 || !rows[0].Ref.Valid() || rows[0].Summary.Open != 1 {
		t.Fatalf("invalid list: %+v invalid=%d err=%v", rows, bad, err)
	}
	raw, err := json.Marshal(rows)
	if err != nil || bytes.Contains(raw, []byte("private-label")) || bytes.Contains(raw, []byte(f.Home)) {
		t.Fatal("included local data")
	}
	if _, _, err := ListReports(t.Context(), dir, bootstrap.History{}, time.Now()); err == nil {
		t.Fatal("no environment")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := ListReports(ctx, dir, h, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("ignored cancellation %v", err)
	}
}

func TestAtomicHistoryNoDraftOrRetired(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	dir := catalogRootForTest(f)
	doc, err := readReport(filepath.Join(dir, "shift"))
	if err != nil {
		t.Fatal(err)
	}
	doc.GeneratedAt = doc.GeneratedAt.Add(time.Hour)
	saveCatalogTest(t, dir, "second", doc)
	doc.Devices[0].Device.Name = "retired"
	saveCatalogTest(t, dir, "retired", doc)
	h := bootstrap.History{Environment: "lab", Members: f.inv}
	cat := catalogForTest(t, f, ExitOK)
	refs := map[string]string{}
	for _, r := range cat.Rows {
		refs[r.Name] = string(r.Manifest)
	}
	for _, test := range []struct{ name, ref string }{
		{"unbound", refs["retired"]}, {"same", refs["shift"]}, {"missing", string(evidence.DigestString("unknown"))},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := CompareReports(t.Context(), dir, h, time.Now(), ComparisonRequest{Before: refs["shift"], After: test.ref, Limit: 5})
			if err == nil {
				t.Fatal("invalid comparison returned results")
			}
		})
	}
}
