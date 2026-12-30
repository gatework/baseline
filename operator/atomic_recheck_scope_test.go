package operator

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestAtomicRecheckBindsCurrentScope(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "etc"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "var"))
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	layout := bootstrap.Env{App: "baseline", Home: home, Environ: bootstrap.Environ(os.Environ())}
	dir := filepath.Join(layout.ConfigDir(), "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte("inventory: devices.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	inventory := func(site string) {
		t.Helper()
		data := "devices:\n  - {id: b, name: core, platform: h3c, mgmt: 192.0.2.2, site: " + site + "}\n"
		if err := os.WriteFile(filepath.Join(dir, "devices.yml"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	inventory("east")
	profile, err := layout.ReadEnvironment(t.Context(), "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "b", Name: "core", Platform: "h3c", Mgmt: netip.MustParseAddr("192.0.2.2"), Site: "east"}
	first, _ := scopeArchive(t, layout, profile, d, 7)
	next, batch := scopeArchive(t, layout, profile, d, 8)
	var out, diag bytes.Buffer
	args := []string{"check", "--offline", "--snapshot", first, "--check", "clock.timezone", "--save", "shift", "--json"}
	if code := cli.Run(t.Context(), args, cli.Env{Home: home, Environ: layout.Environ, Stdout: &out, Stderr: &diag}); code != cli.ExitOK {
		t.Fatalf("save %d %.300s %.300s", code, out.String(), diag.String())
	}
	reg, err := op.NewRegistry(AtomicOperationsForEnvironment("lab", filepath.Join(layout.EnvironmentDir("lab"), "artifacts")))
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"east", "west", "east"} {
		inventory(site)
		for flag, ref := range map[string]string{"snapshot_id": next, "collection_id": batch} {
			doc, err := reg.Call(t.Context(), "baseline.finding.recheck", fields{"device_key": deviceKey(d), "report": "shift", flag: ref}, nil)
			p, ok := doc["result"].(page[verification])
			if err != nil || !ok || len(p.Rows) != 1 {
				t.Fatalf("%s %s: %#v %v", site, flag, doc, err)
			}
			receipt := p.Rows[0]
			if site == "east" && receipt.State != "config_resolved" || site == "west" && (receipt.State != "policy_changed" || receipt.Reason != "scope_changed") || receipt.Service != "not_verified" {
				t.Errorf("%s %s: %+v", site, flag, receipt)
			}
		}
	}
}

func scopeArchive(t *testing.T, layout bootstrap.Env, profile *bootstrap.Environment, d device.Device, hour int) (string, string) {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := device.New([]device.Device{d})
	if err := backup.Begin(ctx, st, inv.All()); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, hour, 0, 0, 0, time.UTC)
	body := "sysname core\n#\n clock timezone BJ add " + at.Format("15:04:05") + "\n#\nreturn\n"
	row, err := backup.Save(ctx, st, d, []byte(body), at, cache.SourceCollected)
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
	batch, err := environment.PublishBackup(ctx, layout.DatabaseTarget("lab"), "lab", "baseline", st.Root(), at.Add(-time.Second), at)
	if err != nil {
		t.Fatal(err)
	}
	return set.ID, batch
}
