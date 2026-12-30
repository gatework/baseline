package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/baseline/internal/bootstrap"
)

func saveShiftPair(t *testing.T, f boundFixture, name string, observed time.Time, leaf, core string) *snapshot.Set {
	t.Helper()
	ctx := t.Context()
	ds := f.inv.All()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(ctx, st, ds); err != nil {
		t.Fatal(err)
	}
	var rows []backup.FileReceipt
	for i, body := range []string{leaf, core} {
		row, err := backup.Save(ctx, st, ds[i], []byte(body), observed, cache.SourceCollected)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if err := backup.Finish(ctx, st, rows); err != nil {
		t.Fatal(err)
	}
	_, set, err := snapshot.ImportSet(ctx, f.profile.CacheDir, "lab", f.inv, st.Root(), false)
	if err != nil {
		t.Fatal(err)
	}
	code, raw := f.command(t, "check", "--offline", "--snapshot", set.ID, "--check", "clock.timezone", "--save", name)
	if code != ExitOK {
		t.Fatalf("save %s: %d %.400s", name, code, raw)
	}
	return set
}

func TestVerifyHandoffInventoryDrift(t *testing.T) {
	t.Parallel()
	for name, leaf := range map[string]string{
		"retired":  "",
		"renamed":  "  - {id: a, name: renamed, platform: cisco_nxos, mgmt: 192.0.2.1}\n",
		"replaced": "  - {id: other, name: leaf, platform: cisco_nxos, mgmt: 192.0.2.1}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newBoundFixture(t)
			f.OperatorEnvironment = ""
			f.Environ["GATEWORK_ENVIRONMENT"] = "lab"
			at := time.Now().UTC().Add(-2 * time.Hour)
			before := saveShiftPair(t, f, "morning", at, "version 10.4\nhostname leaf\nclock timezone UTC 0 0\n", verifyBad)
			after := saveShiftPair(t, f, "evening", at.Add(time.Hour), "version 10.4\nhostname leaf\nclock timezone CST 8 0\n", verifyGood)
			inventory := "devices:\n" + leaf + "  - {id: b, name: core, platform: h3c, mgmt: 192.0.2.2}\n"
			if err := os.WriteFile(f.profile.Inventory, []byte(inventory), 0600); err != nil {
				t.Fatal(err)
			}
			ds := f.inv.All()
			a := handoffApp(f, after.ID)
			dir, env, inv, err := a.snapshotInventory(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if name != "renamed" {
				if _, err := snapshot.OpenBoundSetAt(t.Context(), dir, env, before.ID, inv); err == nil {
					t.Fatal("strict reader was relaxed")
				}
			}
			h := bootstrap.History{Environment: env, Snapshots: dir, Members: inv}
			engine, err := h.BuildHandoffSnapshot(t.Context(), bootstrap.Config{}, after.ID, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			members, err := engine.Runner.Devices(t.Context(), noSelector())
			if err != nil || len(members) != 1 || members[0].ID != ds[1].ID {
				t.Fatalf("drifted member entered peer or assessment scope: %+v %v", members, err)
			}
			args := []string{"issues", "handoff", "--before", "morning", "--after", "evening", "--snapshot", after.ID}
			code, raw := f.command(t, args...)
			var receipt struct{ Result shiftResult }
			if code != ExitIncomplete || json.Unmarshal(raw, &receipt) != nil || receipt.Result.Counts.Resolved != 1 || receipt.Result.Counts.Pending != 1 || receipt.Result.Scope.Unverified != 1 {
				t.Fatalf("drift of one member must not invalidate its neighbor: %d %.1650s", code, raw)
			}
			for _, r := range receipt.Result.Rows {
				if r.Kind == "finding" && ((r.Device == shiftDeviceKey(ds[1])) != (r.Verification == "config_resolved")) {
					t.Fatalf("incorrect attribution: %+v", r)
				}
			}
			code, raw = f.command(t, append(args, "--select", "id=b")...)
			if code != ExitOK || json.Unmarshal(raw, &receipt) != nil || receipt.Result.Counts.Resolved != 1 || receipt.Result.Partial {
				t.Fatalf("verified subset was contaminated by retired member: %d %.950s", code, raw)
			}
		})
	}
}

func TestVerifyHandoffManifestBinding(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	set := f.importConfig(t, f.inv.All()[1], verifyGood)
	h := bootstrap.History{Environment: "elsewhere", Snapshots: f.profile.Storage().Snapshots, Members: f.inv}
	if _, err := h.BuildHandoffSnapshot(t.Context(), bootstrap.Config{}, set.ID, time.Now()); err == nil {
		t.Fatal("wrong environment accepted")
	}
	h.Environment = "lab"
	if err := os.WriteFile(filepath.Join(h.Snapshots, set.ID, "manifest.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.BuildHandoffSnapshot(t.Context(), bootstrap.Config{}, set.ID, time.Now()); err == nil {
		t.Fatal("corrupt manifest accepted")
	}
}
