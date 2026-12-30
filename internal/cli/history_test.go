package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
)

// Publish a second, independently addressable reference to the original
// device observation, preserving its bytes and per-device timestamp.
func originalCollection(t *testing.T, f boundFixture, host device.Device, body string, at time.Time) string {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(ctx, st, []device.Device{host}); err != nil {
		t.Fatal(err)
	}
	row, err := backup.Save(ctx, st, host, []byte(body), at, cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	row.SessionIdentity, row.CollectionID = cache.IdentityMatched, "synthetic-session"
	if err := backup.Finish(ctx, st, []backup.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	layout := nboot.Env{Home: f.Home, App: "baseline", Environ: f.Environ}
	id, err := environment.PublishBackup(ctx, layout.DatabaseTarget("lab"), "lab", "baseline", st.Root(), at.Add(-time.Second), at)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRecheckRestoresOriginalObservation(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	host := f.inv.All()[1]
	const bad = "sysname core\n#\n clock timezone BJ add 07:00:00\n#\nreturn\n"
	const good = "sysname core\n#\n clock timezone BJ add 08:00:00\n#\nreturn\n"
	first := f.importConfig(t, host, bad)
	code, raw := f.command(t, "report", "--offline", "--snapshot", first.ID, "--check", "clock.timezone")
	var doc struct {
		Schema        string        `json:"schema"`
		Operation     string        `json:"operation"`
		Status        string        `json:"status"`
		ResultVersion int           `json:"result_version"`
		Result        report.Report `json:"result"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Result.Devices) != 1 || len(doc.Result.Devices[0].Results) != 1 {
		t.Fatalf("original report failed: %d %.500s", code, raw)
	}
	src := doc.Result.Devices[0].Source
	src.TimeBasis = "" // v6 reports can lack this field.
	batch := src
	batch.Snapshot, batch.Origin, batch.Identity = "", cache.SourceCollected, cache.IdentityMatched
	batch.BatchID = originalCollection(t, f, host, bad, src.CapturedAt)
	missingBatch, missingSet, weak := batch, src, src
	missingBatch.BatchID = "missing"
	missingSet.Snapshot = evidence.DigestString("missing")
	weak.TimeBasis = report.TimeFile

	second := f.importConfig(t, host, good)
	for _, tt := range []struct {
		name     string
		source   report.Source
		restored bool
	}{
		{"original snapshot", src, true},
		{"original collection", batch, true},
		{"missing snapshot", missingSet, false},
		{"missing collection", missingBatch, false},
		{"explicit file time", weak, false},
	} {
		doc.Result.Devices[0].Source = tt.source
		legacy, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "legacy-v6.json")
			if err := os.WriteFile(path, legacy, 0o600); err != nil {
				t.Fatal(err)
			}
			code, raw := f.command(t, "recheck", "--offline", "--snapshot", second.ID, "--report", path)
			var got struct{ Result []remediate.RecheckReceipt }
			if json.Unmarshal(raw, &got) != nil || len(got.Result) != 1 {
				t.Fatalf("recheck failed: %d %.500s", code, raw)
			}
			row := got.Result[0]
			if tt.restored {
				if row.State != "config_resolved" || row.BeforeEvidence.TimeBasis != report.TimeObservation || row.AfterEvidence.TimeBasis != report.TimeObservation {
					t.Errorf("original observation was not restored: %+v", row)
				}
			} else if row.State != "insufficient_evidence" || row.Reason != "observation_time_unverified" || row.BeforeEvidence.TimeBasis != tt.source.TimeBasis {
				t.Errorf("missing or weak evidence was upgraded: %+v", row)
			}
			if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, legacy) {
				t.Fatal("recheck changed the original report")
			}
		})
	}
}
