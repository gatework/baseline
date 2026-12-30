package operator

import (
	"context"
	"sync"

	"github.com/gatework/baseline/internal/cli"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/snapshot"
)

// Each atomic catalog owns its readers. Both readers verify the requested
// file on every call. The derived key index only covers one immutable
// inventory and never retains a request's access decisions or observations.
type catalogReaders struct {
	reports   cli.ReportIndex
	inventory inventory.FileReader
	snapshots snapshot.SetReader

	mu      sync.Mutex
	indexed *device.Inventory
	byKey   map[string]string
}

func (c *catalogReaders) member(ctx context.Context, inv *device.Inventory, key string) (device.Device, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return device.Device{}, err
	}
	if c.indexed != inv {
		index := make(map[string]string, inv.Len())
		for _, d := range inv.All() {
			if err := ctx.Err(); err != nil {
				return device.Device{}, err
			}
			index[deviceKey(d)] = d.ID
		}
		c.indexed, c.byKey = inv, index
	}
	d, ok := inv.Lookup(c.byKey[key])
	if !ok {
		return device.Device{}, op.ErrDenied
	}
	return d, nil
}
