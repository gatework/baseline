package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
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

func TestBundleReaderReusesOnlyVerifiedBytes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r := bundleReader{root: root, check: t.Context().Err}
	for i, part := range []string{"abcd", "ef", "gh"} {
		r.parts = append(r.parts, bundlePart{Bytes: len(part), Digest: evidence.DigestOf([]byte(part))})
		if i == 2 {
			part = "xx"
		}
		if err := os.WriteFile(filepath.Join(dir, partName(i)), []byte(part), 0600); err != nil {
			t.Fatal(err)
		}
	}
	first := make([]byte, 4)
	if _, err := io.ReadFull(&r, first); err != nil || string(first) != "abcd" {
		t.Fatalf("first part %q: %v", first, err)
	}
	buf := &r.block[0]
	next, err := io.ReadAll(&r)
	if err == nil || string(next) != "ef" || buf != &r.block[0] || string(first) != "abcd" {
		t.Fatalf("verified prefix %q: %v", next, err)
	}
}
