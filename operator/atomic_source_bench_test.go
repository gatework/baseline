package operator

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	app "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

// Only the last member has evidence. The other records exercise the cost of
// lookup, identity binding and classification without opening unrelated bodies.
func atomicSnapshot(tb testing.TB, count int) (assessmentRun, string) {
	tb.Helper()
	root := tb.TempDir()
	cfg, err := app.Load(tb.Context(), "", root)
	if err != nil {
		tb.Fatal(err)
	}
	manifest := snapshot.Manifest{Schema: snapshot.Schema, Environment: "lab", Kind: "configuration"}
	addr := netip.MustParseAddr("2001:db8::1")
	devices := make([]device.Device, count)
	for i := range devices {
		name := fmt.Sprintf("LAB1-10-SW%04d", i+1)
		devices[i] = device.Device{ID: name, Name: name, Mgmt: addr, Platform: "h3c", Vendor: "h3c", Site: "LAB1"}
		manifest.Members = append(manifest.Members, snapshot.Member{Device: devices[i], Status: "missing"})
		addr = addr.Next()
	}
	last := &manifest.Members[count-1]
	body := "sysname " + last.Device.Name + "\n#\n clock timezone BJ add 08:00:00\n#\nreturn\n"
	last.Status, last.TimeBasis = "available", "observation"
	last.ObservedAt, last.Digest = time.Unix(1700000000, 0).UTC(), evidence.DigestString(body)
	data, err := json.Marshal(manifest)
	if err != nil {
		tb.Fatal(err)
	}
	id := string(evidence.DigestOf(data))
	dir := filepath.Join(root, id)
	configs := filepath.Join(dir, "configurations")
	if err := os.MkdirAll(configs, 0700); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600); err != nil {
		tb.Fatal(err)
	}
	path := filepath.Join(configs, backup.Target(last.Device).File)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		tb.Fatal(err)
	}
	inv, stats := device.New(devices)
	if stats.Accepted != count {
		tb.Fatal(stats)
	}
	input := assessmentInput{
		Environment: "lab", Device: deviceKey(last.Device), Snapshot: id, Rule: "clock.timezone",
	}
	run := assessmentRun{assessmentInput: input, cfg: cfg, readers: new(catalogReaders)}
	run.members, run.snapshotsDir = inv, root
	return run, path
}

func BenchmarkAtomicSnapshot(b *testing.B) {
	for _, size := range []int{1, 1000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			template, _ := atomicSnapshot(b, size)
			ctx := b.Context()
			warm := template
			if err := warm.evaluate(ctx); err != nil || warm.posture == nil {
				b.Fatalf("warmup %v", err)
			}
			b.ReportAllocs()
			for b.Loop() {
				r := template
				if err := r.evaluate(ctx); err != nil || r.posture == nil || len(r.current.Devices) != 1 {
					b.Fatalf("assessment %v", err)
				}
			}
		})
	}
}
