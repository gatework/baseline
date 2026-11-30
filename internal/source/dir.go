package source

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/backup"
)

// ErrNoConfigs reports a directory without configurations.
var ErrNoConfigs = errors.New("source: no configurations found")

// Dir retains the source index for subsequent concurrent configuration reads.
type Dir struct {
	root  string
	mu    sync.RWMutex
	index *backup.Directory
}

// NewDir describes a backup directory without reading it.
func NewDir(root string) *Dir { return &Dir{root: root} }

// Devices rescans the source and publishes a complete index.
func (d *Dir) Devices(ctx context.Context) ([]device.Device, error) {
	idx, err := backup.Open(ctx, d.root)
	if err != nil {
		return nil, err
	}
	if idx.Counts().Available == 0 {
		return nil, ErrNoConfigs
	}
	out := make([]device.Device, 0, idx.Counts().Available)
	for _, e := range idx.Entries() {
		dev := device.Device{ID: e.Host.String(), Name: e.Name, Mgmt: e.Host, Vendor: e.Vendor}
		out = append(out, dev.Normalize())
	}
	d.mu.Lock()
	d.index = idx
	d.mu.Unlock()
	return out, nil
}

// Config reads one of the devices returned by Devices.
func (d *Dir) Config(ctx context.Context, dev device.Device) (string, error) {
	d.mu.RLock()
	idx := d.index
	d.mu.RUnlock()
	if idx != nil {
		text, _, ok, err := idx.Read(ctx, dev.Mgmt, 64<<20)
		if err != nil || ok {
			return text, err
		}
	}
	return "", fmt.Errorf("source: no configuration for %s", dev.ID)
}

// Counts describes the last successful source scan.
func (d *Dir) Counts() backup.Counts {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.index == nil {
		return backup.Counts{}
	}
	return d.index.Counts()
}
