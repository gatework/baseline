package source_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline/internal/source"
)

func TestDir(t *testing.T) {
	t.Parallel()
	d := source.NewDir("../../testdata/backup", nil)
	devices, err := d.Scan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 4 || devices[3].Source.Status != backup.StatusMissing || devices[3].Read != nil {
		t.Fatalf("devices %d: missing selection must have its own receipt", len(devices))
	}
	again, err := d.Scan(t.Context())
	if err != nil || len(again) != 4 {
		t.Fatalf("second scan: %d %v", len(again), err)
	}
	text, src, err := devices[0].Read(t.Context())
	if err != nil || src.CapturedAt.IsZero() || !strings.Contains(text, "sysname LAB1-10-SW01") {
		t.Fatalf("config: %v", err)
	}
}

func TestDir_scanWithoutManifest(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "A-B-SW01-192.0.2.7.txt"), []byte("#\n sysname A\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	devices, err := source.NewDir(dir, nil).Scan(t.Context())
	if err != nil || len(devices) != 1 || devices[0].Device.Name != "A-B-SW01" || devices[0].Device.Vendor != "" {
		t.Fatalf("devices %+v %v", devices, err)
	}
	if empty, err := source.NewDir(t.TempDir(), nil).Scan(t.Context()); err != nil || len(empty) != 0 {
		t.Errorf("empty dir: %v", err)
	}
}
