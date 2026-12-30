package cli

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
)

func reportRetentionFixture(t *testing.T) (*app, string, report.Report) {
	t.Helper()
	ctx := t.Context()
	now := time.Now().UTC()
	a := app{env: Env{Home: t.TempDir()}}
	path, err := environment.Path(a.runtimeEnv().DatabaseTarget("lab"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	db, err := environment.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "a", Mgmt: netip.MustParseAddr("192.0.2.1")}
	for _, id := range []string{"local", "peer", "plan", "trial"} {
		col := environment.Collection{ID: id, Module: "baseline", Started: now, Finished: now, Devices: []environment.Member{{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeIncomplete}}}}
		if err := db.Save(ctx, col); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	r := report.Report{Environment: "lab", GeneratedAt: now, PolicyBasis: policyFormal, Devices: []report.Device{{Device: d, Source: report.Source{BatchID: "local"}, PeerCollections: []string{"local", "peer"}}}}
	return &a, path, r
}

func TestReportAndPlanProtectOnlyFormalReferences(t *testing.T) {
	t.Parallel()
	a, path, r := reportRetentionFixture(t)
	ctx, now, d := t.Context(), r.GeneratedAt, r.Devices[0].Device
	assertHeld := func(want int) {
		t.Helper()
		got, err := environment.PreviewHistory(ctx, path, "lab", environment.Retention{Modules: []string{"baseline"}, FullDays: 7, DailyDays: 30}, now.AddDate(0, 0, 60))
		if err != nil || got.Held != want {
			t.Fatalf("holds %+v %v", got, err)
		}
	}
	trial := report.Report{Environment: "lab", GeneratedAt: now, PolicyBasis: policyTrial, PolicyDigest: evidence.DigestString("policy"), Devices: []report.Device{{Device: d, Source: report.Source{BatchID: "trial"}}}}
	if err := a.protectReport(ctx, &trial, nil); err != nil || trial.ReportID != "" {
		t.Fatalf("trial protected: %v", err)
	}
	if err := a.recordAssessment(ctx, checkResult{Report: trial, Collection: &bootstrap.Collection{ID: "not-published", Environment: "lab"}}); err != nil {
		t.Fatal(err)
	}
	assertHeld(0)
	if err := a.protectReport(ctx, &r, nil); err != nil || !r.ReportID.Valid() {
		t.Fatalf("report %v: %v", r.ReportID, err)
	}
	assertHeld(2)
	if err := a.protect(ctx, "lab", "baseline-plan", "example", []string{"plan", "missing"}); err == nil {
		t.Fatal("orphaned reference accepted")
	}
	assertHeld(2)
	if err := a.protect(ctx, "lab", "baseline-plan", "example", []string{"plan", "peer"}); err != nil {
		t.Fatal(err)
	}
	assertHeld(3)
}

func reportHolds(t *testing.T, path string) []environment.Hold {
	t.Helper()
	holds, more, err := environment.ListHolds(t.Context(), path, "lab", environment.Hold{}, 100, 0)
	if err != nil || more {
		t.Fatalf("hold list: more %t, err %v", more, err)
	}
	return holds
}

func reportCommand(ctx context.Context) *cobra.Command {
	cmd := &cobra.Command{Use: "report"}
	cmd.SetContext(ctx)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	return cmd
}

func TestUnpublishedReportReleasesOnlyItsOwnHolds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		options checkOptions
		want    int
	}{
		{"bundle", checkOptions{bundle: t.TempDir()}, 0},
		{"workbook", checkOptions{excel: filepath.Join(t.TempDir(), "missing", "report.xlsx")}, 0},
		{"collect", checkOptions{collect: true, bundle: t.TempDir()}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, path, r := reportRetentionFixture(t)
			cmd := reportCommand(t.Context())
			out := checkResult{Report: r}
			err := a.publishCheck(cmd, tc.options, &out)
			if err == nil {
				err = a.writeCheck(cmd, tc.options, out)
			}
			if err == nil {
				t.Fatal("published to invalid destination")
			}
			if got := reportHolds(t, path); len(got) != tc.want {
				t.Fatalf("holds after unpublished export: %+v", got)
			}
		})
	}
}

func TestLinkedReportHoldsMoveAtPublication(t *testing.T) {
	t.Parallel()
	a, path, r := reportRetentionFixture(t)
	var first, other ExportPublication
	for _, p := range []*ExportPublication{&first, &other} {
		cmd := reportCommand(WithArtifactExport(t.Context(), p))
		out := checkResult{Report: r}
		opts := checkOptions{excel: filepath.Join(t.TempDir(), "report.xlsx")}
		if err := a.publishCheck(cmd, opts, &out); err != nil {
			t.Fatal(err)
		}
	}
	// Identical reports may still be in flight in separate workspaces.
	holds := reportHolds(t, path)
	if !first.ReportID.Valid() || first.ReportID != other.ReportID || len(holds) != 4 ||
		holds[0].Kind != "baseline-report-pending" || holds[0].Owner == holds[1].Owner {
		t.Fatalf("scratch file was finalized early or shared a pending owner: %+v", holds)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := first.Finish(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := other.Finish(ctx, false); err != nil {
		t.Fatal(err)
	}
	assertReportOwner(t, path, first.ReportID)
	// Releasing another attempt must never remove the existing report.
	cmd := reportCommand(t.Context())
	out := checkResult{Report: r}
	opts := checkOptions{bundle: t.TempDir()}
	if err := a.publishCheck(cmd, opts, &out); err != nil {
		t.Fatal(err)
	}
	if err := a.writeCheck(cmd, opts, out); err == nil {
		t.Fatal("overwrote existing bundle")
	}
	assertReportOwner(t, path, first.ReportID)
}

func assertReportOwner(t *testing.T, path string, owner evidence.Digest) {
	t.Helper()
	holds := reportHolds(t, path)
	if len(holds) != 2 || holds[0].CollectionID != "local" || holds[1].CollectionID != "peer" {
		t.Fatalf("missing local or peer batch: %+v", holds)
	}
	for _, h := range holds {
		if h.Kind != "baseline-report" || h.Owner != string(owner) {
			t.Fatalf("unexpected owner: %+v", h)
		}
	}
}

func TestFailedReportTransferPreservesPending(t *testing.T) {
	t.Parallel()
	a, path, r := reportRetentionFixture(t)
	var p ExportPublication
	if err := a.protectReport(t.Context(), &r, &p); err != nil {
		t.Fatal(err)
	}
	// Simulate a late constraint failure after inserting the first final hold.
	p.final[1].CollectionID = "absent"
	if err := p.Finish(t.Context(), true); err == nil {
		t.Fatal("orphaned hold accepted")
	}
	if err := p.Finish(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	holds := reportHolds(t, path)
	if len(holds) != 2 || holds[0].Kind != "baseline-report-pending" || holds[1].Kind != "baseline-report-pending" {
		t.Fatalf("atomic exchange lost pending holds: %+v", holds)
	}
}

func TestVisibleReportRetainsHolds(t *testing.T) {
	t.Parallel()
	a, path, r := reportRetentionFixture(t)
	cmd := reportCommand(t.Context())
	out := checkResult{Report: r}
	if err := a.publishCheck(cmd, checkOptions{excel: filepath.Join(t.TempDir(), "report.xlsx")}, &out); err != nil {
		t.Fatal(err)
	}
	assertReportOwner(t, path, out.ReportID)

	// A broken stdout after the rename must not release a visible bundle.
	out = checkResult{Report: r}
	out.GeneratedAt = out.GeneratedAt.Add(time.Second)
	opts := checkOptions{bundle: filepath.Join(t.TempDir(), "bundle")}
	if err := a.publishCheck(cmd, opts, &out); err != nil {
		t.Fatal(err)
	}
	reader, writer := io.Pipe()
	defer writer.Close()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	cmd.SetOut(writer)
	if err := a.writeCheck(cmd, opts, out); err == nil {
		t.Fatal("receipt unexpectedly delivered")
	}
	if _, err := os.Stat(filepath.Join(opts.bundle, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	holds := reportHolds(t, path)
	if len(holds) != 4 {
		t.Fatalf("visible bundle lost protection: %+v", holds)
	}
	for _, h := range holds {
		if h.Kind != "baseline-report" {
			t.Fatalf("unfinished hold: %+v", h)
		}
	}
}

func TestLinkedCollectionPendingHolds(t *testing.T) {
	t.Parallel()
	a, path, _ := reportRetentionFixture(t)
	a.json = true
	for _, published := range []bool{false, true} {
		var p ExportPublication
		cmd := reportCommand(WithArtifactExport(t.Context(), &p))
		if err := a.finishCollection(cmd, false, bootstrap.Collection{ID: "local", Environment: "lab"}, nil); err != nil {
			t.Fatal(err)
		}
		if held := reportHolds(t, path); len(held) != 1 || held[0].Kind != "baseline-export-pending" {
			t.Fatalf("staging: %+v", held)
		}
		if err := p.Finish(t.Context(), published); err != nil {
			t.Fatal(err)
		}
		held := reportHolds(t, path)
		if !published && len(held) != 0 || published && (len(held) != 1 || held[0].Kind != "baseline-export" || held[0].Owner != "local") {
			t.Fatalf("finish %t: %+v", published, held)
		}
	}
}

func TestCancelledExportDoesNotInitializeStore(t *testing.T) {
	t.Parallel()
	a := app{env: Env{Home: t.TempDir()}}
	path, err := environment.Path(a.runtimeEnv().DatabaseTarget("lab"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var p ExportPublication
	if err := a.stageExport(ctx, "lab", "baseline-export", "local", []string{"local"}, &p); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled stage: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled export initialized database: %v", err)
	}
}

func TestFailedBundleMarksCommittedCollection(t *testing.T) {
	t.Parallel()
	a := app{json: true}
	r := checkResult{Collection: &bootstrap.Collection{ID: "committed", Assessment: "published"}}
	err := a.writeCheck(reportCommand(t.Context()), checkOptions{bundle: t.TempDir()}, r)
	if !errors.Is(err, errIncomplete) || r.Collection.Export != "failed" || r.Collection.Assessment != "published" {
		t.Fatalf("assessment %q, export %q, error %v", r.Collection.Assessment, r.Collection.Export, err)
	}
}
