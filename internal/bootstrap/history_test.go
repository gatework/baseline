package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestRestoreOriginalObservation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := device.Device{ID: "sw", Name: "sw", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}
	inv, _ := device.New([]device.Device{d})
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(ctx, st, inv.All()); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1768000000, 0).UTC()
	const body = "sysname sw\n"
	row, err := backup.Save(ctx, st, d, []byte(body), at, cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	row.SessionIdentity, row.CollectionID = cache.IdentityMatched, "test-session"
	if err := backup.Finish(ctx, st, []backup.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	_, set, err := snapshot.ImportSet(ctx, root, "lab", inv, st.Root(), false)
	if err != nil {
		t.Fatal(err)
	}
	h := History{Environment: "lab", Snapshots: filepath.Join(root, "snapshots"), DatabaseRoot: t.TempDir(), Members: inv}
	batch, err := environment.PublishBackup(ctx, h.DatabaseRoot, "lab", Name, st.Root(), at.Add(-time.Second), at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []cache.Source{cache.SourceStored, cache.SourceCollected} {
		src := report.Source{Environment: "lab", Origin: origin, Status: backup.StatusAvailable, Identity: cache.IdentityMatched, CapturedAt: at, Digest: evidence.DigestString(body)}
		if origin == cache.SourceStored {
			src.Snapshot = evidence.Digest(set.ID)
			src.Identity = "" // Imports do not attest a physical session.
		} else {
			src.BatchID = batch
		}
		for name, mutate := range map[string]func(*report.Device){
			"claim_missing_original": func(v *report.Device) {
				v.Source.TimeBasis = report.TimeObservation
				v.Source.BatchID = "unavailable"
				v.Source.Snapshot = ""
			},
			"claim_wrong_digest": func(v *report.Device) {
				v.Source.TimeBasis = report.TimeObservation
				v.Source.Digest = evidence.DigestString("different")
			},
			"claim_valid":      func(v *report.Device) { v.Source.TimeBasis = report.TimeObservation },
			"valid":            func(*report.Device) {},
			"digest":           func(v *report.Device) { v.Source.Digest = evidence.DigestString("other") },
			"clock":            func(v *report.Device) { v.Source.CapturedAt = at.Add(time.Nanosecond) },
			"different_device": func(v *report.Device) { v.Device.Platform = "ios" },
			"unavailable":      func(v *report.Device) { v.Source.Snapshot = ""; v.Source.BatchID = "missing" },
			"different_env":    func(v *report.Device) { v.Source.Environment = "other" },
			"cached":           func(v *report.Device) { v.Source.Cached = true },
			"declared_weak":    func(v *report.Device) { v.Source.TimeBasis = report.TimeFile },
		} {
			rows := []report.Device{{Device: d, Source: src}}
			mutate(&rows[0])
			if err := h.RestoreTimes(ctx, rows); err != nil {
				t.Fatal(err)
			}
			if rows[0].Source.VerifiedForClosure() != (name == "valid" || name == "claim_valid") {
				t.Errorf("%s %s: %+v", origin, name, rows[0].Source)
			}
		}
	}
	unbound := []report.Device{{Source: report.Source{TimeBasis: report.TimeObservation}}}
	if err := (History{}).RestoreTimes(ctx, unbound); err != nil || unbound[0].Source.TimeBasis != "" {
		t.Fatalf("unbound claim retained: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := h.RestoreTimes(canceled, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
