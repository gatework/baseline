package cli_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/baseline/internal/cli"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

// fixtureBackup marks a source to import before exercising a CLI command.
const fixtureBackup = "<backup fixture>"

func runFixtureCLI(t *testing.T, args []string, env cli.Env) int {
	t.Helper()
	idx := slices.Index(args, fixtureBackup)
	if idx < 0 {
		return cli.Run(t.Context(), args, env)
	}
	src := args[idx+1]
	if env.Home == "" {
		env.Home = t.TempDir()
	}
	hosts, err := snapshot.List(src)
	if err != nil {
		t.Fatal(err)
	}
	var ds []device.Device
	if len(hosts) > 0 {
		for _, dir := range hosts {
			ds = append(ds, device.Device{Mgmt: netip.MustParseAddr(filepath.Base(dir)), Platform: "cisco_nxos"})
		}
	} else {
		dir, err := backup.Open(t.Context(), src)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range dir.Records() {
			d := r.Device()
			ds = append(ds, d)
		}
	}
	inv, _ := device.New(ds)
	if len(hosts) > 0 {
		export := t.TempDir()
		for _, d := range inv.All() {
			c, err := snapshot.ReadLegacyDir(t.Context(), filepath.Join(src, d.Mgmt.String()), nil)
			if err != nil {
				t.Fatal(err)
			}
			for i, o := range c.Outputs {
				if o.RecordedAt.IsZero() {
					c.Outputs[i].RecordedAt = time.Unix(1700000000, 0)
				}
			}
			if err := snapshot.WriteExport(t.Context(), filepath.Join(export, d.Mgmt.String()), "fixture", d, c); err != nil {
				t.Fatal(err)
			}
		}
		src = export
	}
	shared := nboot.Env{App: "baseline", Home: env.Home, Environ: env.Environ}
	conf := filepath.Join(shared.ConfigDir(), "environments")
	if err = os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	b, err := yaml.Marshal(inventory.File{Devices: inv.All()})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(conf, "devices.yml"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(conf, "fixture.yml"), []byte("inventory: devices.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	profile, err := shared.ReadEnvironment(t.Context(), "fixture", "")
	if err != nil {
		t.Fatal(err)
	}
	_, set, err := snapshot.ImportSet(t.Context(), profile.CacheDir, "fixture", inv, src, false)
	if set == nil {
		t.Fatal(err)
	}
	args = slices.Replace(slices.Clone(args), idx, idx+2, "--environment", "fixture", "--snapshot", set.ID)
	return cli.Run(t.Context(), args, env)
}
