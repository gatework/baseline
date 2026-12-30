package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

func sourcesForTest(t *testing.T, f boundFixture, want int, opts ...string) sourceList {
	t.Helper()
	code, raw := f.command(t, append([]string{"issues", "sources"}, opts...)...)
	var doc struct {
		Operation string
		Result    sourceList
		Next      []struct {
			Operation string
			Arguments map[string]any
		} `json:"next_actions"`
	}
	if code != want || json.Unmarshal(raw, &doc) != nil || doc.Operation != "baseline.issues.sources" {
		t.Fatalf("sources %v got %d want %d %.1000s", opts, code, want, raw)
	}
	if want == ExitUsage {
		return doc.Result
	}
	for _, s := range []string{f.Home, "clock timezone", "192.0.2.", `"core"`, `"shift"`} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatalf("disclosed %s in source metadata", s)
		}
	}
	if !doc.Result.Revision.Valid() || !evidence.Digest(doc.Result.DeviceKey).Valid() {
		t.Fatalf("missing scope %.600s", raw)
	}
	if doc.Result.Next > 0 && (len(doc.Next) == 0 || doc.Next[0].Arguments["revision"] != string(doc.Result.Revision)) {
		t.Fatal("missing continuation")
	}
	if doc.Result.Finding != "" {
		count := 0
		for _, row := range doc.Result.Rows {
			if row.Eligible {
				count++
			}
		}
		for _, action := range doc.Next {
			if action.Operation == "baseline.issues.recheck" {
				if action.Arguments["finding_id"] != doc.Result.Finding {
					t.Fatal("wrong finding ID")
				}
				count--
			}
		}
		if count != 0 {
			t.Fatal("only eligible candidates should have recheck links")
		}
	}
	return doc.Result
}

func TestIssueSourcesColdStartAndRecheck(t *testing.T) {
	t.Parallel()
	f, first, id := newIssueVerification(t)
	ctx := t.Context()
	dir := catalogRootForTest(f)
	byName := sourcesForTest(t, f, ExitOK, "--select", "core")
	if byName.Total != 2 || byName.Eligible != 1 || byName.Rows[0].Kind != "report" || byName.Rows[0].Eligible || byName.Rows[0].SourceVerified || byName.Rows[1].SnapshotID != first {
		t.Fatalf("cold start: %+v", byName)
	}
	ref := byName.Rows[0].ReportRef
	name, digest, err := ResolveReportRef(ctx, dir, ref)
	if err != nil || name != "shift" {
		t.Fatalf("resolve %s: %v", name, err)
	}
	doc, err := ReadAssessment(ctx, dir, name, "lab", byName.DeviceKey, f.inv)
	if err != nil || doc.Digest != digest || VerifyReportRef(ctx, dir, name, ref) != nil {
		t.Fatalf("opaque report binding: %v", err)
	}
	query := []string{"--from", "shift", "--finding-id", id[:12]}
	only := sourcesForTest(t, f, ExitIncomplete, query...)
	if only.Finding != id || only.ReportRef != ref || only.Reason != "new_observation_required" || only.Rows[1].Reason != "same_snapshot" || only.Eligible != 0 {
		t.Fatalf("original promoted: %+v", only)
	}

	host := f.inv.All()[1]
	weakDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(weakDir, backup.Target(host).File), []byte(verifyGood), 0o600); err != nil {
		t.Fatal(err)
	}
	one, _ := device.New([]device.Device{host})
	_, weak, err := snapshot.ImportSet(ctx, f.profile.CacheDir, "lab", one, weakDir, false)
	if err != nil {
		t.Fatal(err)
	}
	second := f.importConfig(t, host, verifyGood)
	batch := originalCollection(t, f, host, verifyGood, time.Now().UTC())
	after := sourcesForTest(t, f, ExitOK, query...)
	if after.Total != 5 || after.Eligible != 2 || after.Finding != id {
		t.Fatalf("recheck sources: %+v", after)
	}
	for _, r := range after.Rows {
		switch sourceID(r) {
		case weak.ID:
			if r.Reason != "file_mtime" || r.TimeBasis != report.TimeFile || r.Eligible {
				t.Fatalf("file time promoted: %+v", r)
			}
		case second.ID, batch:
			if !r.Eligible || !r.SourceVerified || r.TimeBasis != report.TimeObservation {
				t.Fatalf("trusted observation rejected: %+v", r)
			}
		}
	}
	var out, diag bytes.Buffer
	f.Stdout, f.Stderr = &out, &diag
	if c := Run(ctx, append([]string{"issues", "sources"}, query...), f.Env); c != 0 || !strings.Contains(out.String(), "--snapshot "+second.ID) || !strings.Contains(out.String(), "--collection-id "+batch) || strings.Contains(out.String(), "--snapshot "+first) || strings.Contains(out.String(), "--snapshot "+weak.ID) {
		t.Fatalf("unusable links %d %s %s", c, out.String(), diag.String())
	}
}

func TestIssueSourcesScopeAndPaging(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	for _, args := range [][]string{nil, {"--select", "*"}, {"--select", "unknown"}, {"--select", "core", "--live"}, {"--from", "shift"}, {"--select", "core", "--finding-id", "123456789012"}, {"--device-key", "invalid"}, {"--select", "core", "--offset", "1"}} {
		sourcesForTest(t, f, ExitUsage, args...)
	}
	empty := sourcesForTest(t, f, ExitIncomplete, "--select", "leaf")
	if empty.Total != 0 || empty.Reason != "no_sources" {
		t.Fatalf("foreign device evidence: %+v", empty)
	}
	p := sourcesForTest(t, f, ExitOK, "--select", "core", "--limit", "1")
	args := []string{"--device-key", p.DeviceKey, "--revision", string(p.Revision), "--offset", "1"}
	q := sourcesForTest(t, f, ExitOK, args...)
	if p.Next != 1 || q.Next != 0 || q.Revision != p.Revision || q.Rows[0].Kind != "configuration" {
		t.Fatal("broken paging")
	}
	f.importConfig(t, f.inv.All()[1], verifyGood)
	sourcesForTest(t, f, ExitUsage, args...)
}

func TestSourceRefsIgnoreAliasesDamageAndSwaps(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	ctx := t.Context()
	root := catalogRootForTest(f)
	set := sourcesForTest(t, f, ExitOK, "--select", "core")
	ref := set.Rows[0].ReportRef
	shift, alias := filepath.Join(root, "shift"), filepath.Join(root, "alias")
	if err := os.CopyFS(alias, os.DirFS(shift)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(shift, filepath.Join(root, "aa")); err != nil {
		t.Fatal(err)
	}
	h := bootstrap.History{Environment: "lab", Members: f.inv}
	var idx ReportIndex
	lookup := func(want int) {
		t.Helper()
		rows, err := idx.DiscoverSources(ctx, root, h, set.DeviceKey, time.Now())
		if err != nil || len(rows) != want {
			t.Fatalf("wanted %d: %+v %v", want, rows, err)
		}
	}
	lookup(1)
	name, digest, err := ResolveReportRef(ctx, root, ref)
	if err != nil || name != "alias" || !digest.Valid() || len(idx.entries) != 1 {
		t.Fatalf("duplicate refs: %s %v", name, err)
	}
	if err := os.WriteFile(filepath.Join(alias, partName(0)), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	lookup(1)
	if got, hash, err := ResolveReportRef(ctx, root, ref); err != nil || got != "shift" || hash != digest {
		t.Fatalf("skipped valid duplicate: %s %v", got, err)
	}
	if err := os.Rename(shift, filepath.Join(root, ".removed")); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReportRef(ctx, root, "shift", ref); err == nil {
		t.Fatal("accepted vanished report")
	}
	lookup(0)
	if _, _, err := ResolveReportRef(ctx, root, ref); err == nil {
		t.Fatal("accepted damaged bundle from cache")
	}
	if _, _, err := ResolveReportRef(ctx, root, "../shift"); err == nil {
		t.Fatal("accepted path as reference")
	}
}

func TestSourceIndexRebindsInventory(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	root := catalogRootForTest(f)
	members := f.inv.All()
	host := members[1]
	key := shiftDeviceKey(host)
	h := bootstrap.History{Environment: "lab", Members: f.inv}
	var idx ReportIndex
	lookup := func(want int) {
		t.Helper()
		rows, err := idx.DiscoverSources(t.Context(), root, h, key, time.Now())
		if err != nil || len(rows) != want {
			t.Fatalf("inventory changed: %+v %v", rows, err)
		}
	}
	doc, err := readReport(filepath.Join(root, "shift"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		doc.GeneratedAt = doc.GeneratedAt.Add(-time.Hour)
		saveCatalogTest(t, root, fmt.Sprintf("report%d", i), doc)
	}
	lookup(11)
	if len(idx.entries) > 8 {
		t.Fatal("unbounded metadata cache")
	}
	h.Environment = "other"
	lookup(0)
	if len(idx.entries) != 0 {
		t.Fatal("kept foreign metadata")
	}
	h.Environment = "lab"
	lookup(11)
	// The same device key remains valid, but a second report member has
	// left the inventory. A cached bundle must fail the whole binding.
	ds := f.inv.All()
	other := doc.Devices[0]
	other.Device = ds[0]
	doc.Devices = append(doc.Devices, other)
	saveCatalogTest(t, root, "multi", doc)
	lookup(12)
	h.Members, _ = device.New([]device.Device{host})
	lookup(11)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := idx.DiscoverSources(ctx, root, h, key, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestNativeSnapshotListFiltersWithoutKind(t *testing.T) {
	t.Parallel()
	f, first, _ := newIssueVerification(t)
	leaf := f.inv.All()[0]
	f.importConfig(t, leaf, "version 10.4\nhostname leaf\n")
	runtimeRoot := t.TempDir()
	c := capture.Capture{Host: leaf.Mgmt, Prompt: "leaf#", Outputs: []capture.Output{{Command: "show clock", Raw: "01:02:00", RecordedAt: time.Now()}}}
	if err := snapshot.WriteExport(t.Context(), filepath.Join(runtimeRoot, c.Host.String()), "lab", leaf, c); err != nil {
		t.Fatal(err)
	}
	one, _ := device.New([]device.Device{leaf})
	_, replay, err := snapshot.ImportSet(t.Context(), f.profile.CacheDir, "lab", one, runtimeRoot, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"--select", "core"}, []string{first}},
		{[]string{"--kind", "runtime", "--select", "core"}, []string{}},
		{[]string{"--kind", "runtime", "--select", "leaf"}, []string{replay.ID}},
	} {
		code, raw := f.command(t, append([]string{"snapshot", "list"}, tc.args...)...)
		var doc struct{ Result []string }
		if code != 0 || json.Unmarshal(raw, &doc) != nil || !slices.Equal(doc.Result, tc.want) {
			t.Fatalf("native %v: %d %.600s", tc.args, code, raw)
		}
	}
	partial := sourcesForTest(t, f, ExitIncomplete, "--select", "leaf")
	if partial.Total != 2 || partial.Rows[1].Kind != "runtime" || partial.Rows[1].Status != "gap" || partial.Rows[1].Eligible {
		t.Fatalf("missing runtime configuration: %+v", partial)
	}
}

func TestSourceIndexConcurrentDevices(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	root := catalogRootForTest(f)
	h := bootstrap.History{Environment: "lab", Members: f.inv}
	var idx ReportIndex
	var group sync.WaitGroup
	for i := range 8 {
		group.Go(func() {
			which := i % 2
			key := shiftDeviceKey(f.inv.All()[which])
			rows, err := idx.DiscoverSources(t.Context(), root, h, key, time.Now())
			if err != nil || len(rows) != which || which == 1 && rows[0].DeviceKey != key {
				t.Errorf("cross-device cache result: %+v %v", rows, err)
			}
		})
	}
	group.Wait()
	if len(idx.entries) != 1 {
		t.Fatal("did not coalesce cache misses")
	}
}

// BenchmarkReportIndex1000 compares the cold decode with authenticated hits.
func BenchmarkReportIndex1000(b *testing.B) {
	ctx := b.Context()
	dir := b.TempDir()
	var devices []device.Device
	doc := report.Report{Environment: "lab", PolicyBasis: policyFormal, GeneratedAt: time.Now(), SchemaVersion: report.SchemaVersion}
	rules := make([]assess.RuleOutcome, 55)
	for i := range rules {
		id := assess.RuleID(fmt.Sprintf("clock.check%d", i))
		doc.Checks = append(doc.Checks, report.Check{ID: id, Severity: assess.SeverityMedium})
		rules[i] = assess.RuleOutcome{Rule: id, State: assess.RuleRan}
	}
	for i := range 1000 {
		d := device.Device{ID: fmt.Sprintf("sw%d", i), Mgmt: netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", i+1)), Platform: "h3c"}
		devices = append(devices, d)
		doc.Devices = append(doc.Devices, report.Device{Device: d, Rules: rules, Source: report.Source{Environment: "lab"}})
	}
	inv, _ := device.New(devices)
	h := bootstrap.History{Environment: "lab", Members: inv}
	if _, err := publishBundle(ctx, filepath.Join(dir, "r"), doc, "ok"); err != nil {
		b.Fatal(err)
	}
	key := shiftDeviceKey(devices[0])
	for _, mode := range []string{"cold", "warm"} {
		b.Run(mode, func(b *testing.B) {
			var idx ReportIndex
			if mode == "warm" {
				_, _ = idx.DiscoverSources(ctx, dir, h, key, doc.GeneratedAt)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if mode == "cold" {
					idx.entries = nil
				}
				rows, err := idx.DiscoverSources(ctx, dir, h, key, doc.GeneratedAt)
				if err != nil || len(rows) != 1 {
					b.Fatalf("missing source: %v", err)
				}
			}
		})
	}
}
