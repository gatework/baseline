package cli

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
)

func TestReportAndPlanProtectOnlyFormalReferences(t *testing.T) {
	t.Parallel()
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
	assertHeld := func(want int) {
		t.Helper()
		got, err := environment.PreviewHistory(ctx, path, "lab", environment.Retention{Modules: []string{"baseline"}, FullDays: 7, DailyDays: 30}, now.AddDate(0, 0, 60))
		if err != nil || got.Held != want {
			t.Fatalf("holds %+v %v", got, err)
		}
	}
	trial := report.Report{Environment: "lab", GeneratedAt: now, PolicyBasis: policyTrial, PolicyDigest: evidence.DigestString("policy"), Devices: []report.Device{{Device: d, Source: report.Source{BatchID: "trial"}}}}
	if err := a.protectReport(ctx, &trial); err != nil || trial.ReportID != "" {
		t.Fatalf("trial protected: %v", err)
	}
	if err := a.recordAssessment(ctx, checkResult{Report: trial, Collection: &bootstrap.Collection{ID: "not-published", Environment: "lab"}}); err != nil {
		t.Fatal(err)
	}
	assertHeld(0)
	r := report.Report{Environment: "lab", GeneratedAt: now, PolicyBasis: policyFormal, Devices: []report.Device{{Device: d, Source: report.Source{BatchID: "local"}, PeerCollections: []string{"local", "peer"}}}}
	if err := a.protectReport(ctx, &r); err != nil || !r.ReportID.Valid() {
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
