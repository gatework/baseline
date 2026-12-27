package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
)

func TestLargeBundleReplay(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "report")
	r := report.NewWithChecks(time.Now(), []report.Check{{ID: "clock.timezone", Severity: assess.SeverityLow}}, nil)
	for i := range 5 {
		r.Devices = append(r.Devices, report.Device{Device: device.Device{ID: string(rune('a' + i)), Name: strings.Repeat("x", 7<<20)}})
	}
	receipt, err := publishBundle(t.Context(), path, r, "ok")
	if err != nil || receipt.Parts < 5 {
		t.Fatalf("publish %v %+v", err, receipt)
	}
	if _, err := publishBundle(t.Context(), path, r, "ok"); err == nil {
		t.Fatal("overwrote bundle")
	}
	got, err := readRecheckReport(t.Context(), path, device.Selector{}, nil, &reportBinding{})
	if err != nil || len(got.Devices) != 5 {
		t.Fatalf("replay %d: %v", len(got.Devices), err)
	}
	if err := os.WriteFile(filepath.Join(path, partName(1)), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readReport(path); err == nil {
		t.Fatal("accepted damaged bundle")
	}
}
func TestBundleCancelled(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "report")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := publishBundle(ctx, path, report.Report{}, "ok"); err == nil {
		t.Fatal("accepted canceled publication")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("partial bundle visible")
	}
}
