package source_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline/internal/source"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

func TestDir(t *testing.T) {
	t.Parallel()
	d := source.NewDir("../../testdata/backup", nil)
	devices, err := d.Scan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(devices.Targets) != 4 || devices.Targets[3].Source.Status != backup.StatusMissing || devices.Targets[3].Read != nil {
		t.Fatalf("devices %d: missing selection must have its own receipt", len(devices.Targets))
	}
	again, err := d.Scan(t.Context())
	if err != nil || len(again.Targets) != 4 {
		t.Fatalf("second scan: %d %v", len(again.Targets), err)
	}
	text, src, err := devices.Targets[0].Read(t.Context())
	if err != nil || src.CapturedAt.IsZero() || !strings.Contains(text, "sysname LAB1-10-SW01") {
		t.Fatalf("config: %v", err)
	}
}

func TestDirScopedConflictingRows(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	manifest := `{"selected":[
		{"host":"192.0.2.4","name":"first","backup_filename":"a.txt"},
		{"host":"192.0.2.4","name":"second","backup_filename":"b.txt"},
		{"host":"invalid","name":"bad","backup_filename":"c.txt"},
		{"host":"invalid","name":"bad","backup_filename":"d.txt"}
	]}`
	if err := os.WriteFile(filepath.Join(dir, "plan.json"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	d := source.NewDir(dir, nil)
	rows, err := d.Scan(t.Context())
	if err != nil || len(rows.Targets) != 4 {
		t.Fatalf("inventory: %d, %v", len(rows.Targets), err)
	}
	selected := []device.Device{rows.Targets[1].Device, rows.Targets[3].Device}
	obs, err := rows.Observations(t.Context(), selected, nil)
	if err != nil || len(obs.Records) != 2 || obs.Counts != (backup.Counts{Selected: 2, Conflicts: 1, Invalid: 1}) ||
		obs.Records[0].File != "b.txt" || obs.Records[1].File != "d.txt" {
		t.Fatalf("selected records: %+v, %v", obs, err)
	}
}

func TestDir_scanWithoutManifest(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "A-B-SW01-192.0.2.7.txt"), []byte("#\n sysname A\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	devices, err := source.NewDir(dir, nil).Scan(t.Context())
	if err != nil || len(devices.Targets) != 1 || devices.Targets[0].Device.Name != "A-B-SW01" || devices.Targets[0].Device.Vendor != "" {
		t.Fatalf("devices %+v %v", devices, err)
	}
	if empty, err := source.NewDir(t.TempDir(), nil).Scan(t.Context()); err != nil || len(empty.Targets) != 0 {
		t.Errorf("empty dir: %v", err)
	}
}

func TestObservationsBoundToScan(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := source.NewDir(dir, nil)
	read := func(text string) (workflow.Scan, report.Device) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "A-B-SW01-192.0.2.7.txt"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		scan, err := d.Scan(t.Context())
		if err != nil || len(scan.Targets) != 1 {
			t.Fatalf("scan: %v", err)
		}
		row := scan.Targets[0]
		_, src, err := row.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return scan, report.Device{Device: row.Device, Source: src}
	}
	a, first := read("sysname A")
	b, second := read("sysname BB")
	for i, scan := range []workflow.Scan{a, b} {
		row := []report.Device{first, second}[i]
		got, err := scan.Observations(t.Context(), []device.Device{row.Device}, []report.Device{row})
		if err != nil || len(got.Records) != 1 || got.Records[0].Bytes != row.Source.Bytes || !got.Records[0].CapturedAt.Equal(row.Source.CapturedAt) {
			t.Fatalf("scan %d: %+v err %v", i, got, err)
		}
	}
}
