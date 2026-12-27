package bootstrap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
)

func TestManagedLatestAndLatestAttempt(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	env := nboot.Env{App: Name, Environ: map[string]string{"GATEWORK_HOME": root}}
	file := env.ConfigPath()
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(file), "devices.yml"), []byte("devices: [{name: sw, mgmt: 192.0.2.1, platform: h3c}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := ParseSettings(nboot.SettingsFile{Path: file, Body: []byte("inventory: devices.yml\n")}, env)
	if err != nil {
		t.Fatal(err)
	}
	if c.SSH.KnownHosts != filepath.Join(env.ConfigDir(), "known_hosts") {
		t.Fatalf("unexpected trust file %q", c.SSH.KnownHosts)
	}
	want := filepath.Join(root, "environments", "default", "data", "collections", "baseline")
	if c.BackupDir != want || c.Batches() != filepath.Join(want, "batches") || c.Source != filepath.Join(want, "latest") {
		t.Fatalf("unexpected paths %s %s %s", c.BackupDir, c.Batches(), c.Source)
	}
	now := time.Now()
	_, first, err := collect(ctx, c, device.Selector{}, now, CollectionEvents{}, func(context.Context, device.Device) (archive.ReadResult, error) { return observed("sysname sw"), nil })
	if err != nil || first.Latest != c.Source {
		t.Fatalf("first %#v %v", first, err)
	}
	_, last, err := collect(ctx, c, device.Selector{}, now.Add(time.Minute), CollectionEvents{}, func(context.Context, device.Device) (archive.ReadResult, error) {
		return archive.ReadResult{}, errors.New("unavailable")
	})
	if err != nil || last.Latest != "" {
		t.Fatalf("last %#v %v", last, err)
	}
	if link, err := os.Readlink(c.Source); err != nil || link != filepath.Join("batches", filepath.Base(first.Path)) {
		t.Fatalf("latest %q %v", link, err)
	}
	if path, err := backup.LatestAttempt(ctx, c.Batches()); err != nil || path != last.Path {
		t.Fatalf("attempt %q %v", path, err)
	}
	for _, s := range []string{"backup_dir: old", "environment: other", "policy: ../old.yml", "inventory: /tmp/x", "ssh: {known_hosts: /tmp/old}"} {
		if _, err := ParseSettings(nboot.SettingsFile{Path: file, Body: []byte(s)}, env); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
