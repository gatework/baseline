package cli

import (
	"bytes"
	"context"
	"net/netip"
	"testing"

	"github.com/gatework/netops/v2/device"
)

func TestCancellationPrintsOnlyCounts(t *testing.T) {
	for _, phase := range []string{"采集备份", "基线检查"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var out bytes.Buffer
			p := newOnlineProgress(ctx, &out, true)
			defer p.Close()
			var targets []device.Device
			for i, name := range []string{"completed", "failed", "active", "queued"} {
				targets = append(targets, device.Device{Name: name, Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})})
			}
			p.collectionEvents().Batch("batch", len(targets))
			if phase == "基线检查" {
				for _, d := range targets {
					p.Start(d.Mgmt)
					p.Finish(d.Mgmt, true)
				}
				p.checkEvents(len(targets))
			}
			for i, d := range targets[:3] {
				p.Start(d.Mgmt)
				if i < 2 {
					p.Finish(d.Mgmt, i == 0)
				}
			}
			before := out.Len()
			cancel()
			p.Finish(targets[2].Mgmt, false) // SSH cleanup completes after the signal.
			p.Close()
			want := phase + "已取消：已成功 1 台，未成功完成 3 台（执行中 1，未开始 1，此前失败 1）。\n"
			if got := out.String()[before:]; got != want {
				t.Fatalf("cancellation output = %q, want %q", got, want)
			}
		})
	}
}
