package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/report"
)

type onlineProgress struct {
	*term.BatchProgress
	out  io.Writer
	dumb bool
}

func newOnlineProgress(ctx context.Context, out io.Writer, dumb bool) *onlineProgress {
	fmt.Fprintln(out, "正在读取在线采集设置和设备清单…")
	return &onlineProgress{term.NewBatchProgress(ctx, out, dumb), out, dumb}
}

func (p *onlineProgress) collectionEvents() bootstrap.CollectionEvents {
	phase := p.BatchProgress
	return bootstrap.CollectionEvents{
		Progress: func(ctx context.Context) func() {
			// The later check phase keeps its original, unexpired parent context.
			phase = term.NewBatchProgress(ctx, p.out, p.dumb)
			return phase.Close
		},
		Batch:    func(_ string, total int) { phase.Begin("采集备份", total) },
		Started:  func(d device.Device) { phase.Start(d.Mgmt) },
		Finished: func(d device.Device, ok bool) { phase.Finish(d.Mgmt, ok) },
	}
}

func (p *onlineProgress) checkEvents(total int) batch.Events[report.Device] {
	p.Begin("基线检查", total)
	return batch.Events[report.Device]{Started: func(d device.Device) { p.Start(d.Mgmt) }, Finished: func(r batch.Result[report.Device]) {
		p.Finish(r.Device.Mgmt, r.State == batch.StateSucceeded && r.Value.Error == "")
	}}
}
