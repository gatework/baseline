package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"sync"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/backup"
)

// ErrNoConfigs reports a directory without configurations.
var ErrNoConfigs = fmt.Errorf("source: no configurations found: %w", fs.ErrNotExist)

// Dir retains the source index for subsequent concurrent configuration reads.
type Dir struct {
	root         string
	mu           sync.RWMutex
	index        *backup.Directory
	verification *backup.Verification
	reasons      map[netip.Addr]string
}

// NewDir describes a backup directory without reading it.
func NewDir(root string) *Dir { return &Dir{root: root} }

// Devices rescans the source and publishes a complete index.
func (d *Dir) Devices(ctx context.Context) ([]device.Device, error) {
	idx, err := backup.Open(ctx, d.root)
	if err != nil {
		return nil, err
	}
	inv, err := batchInventory(idx.Root())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if idx.Counts().Selected == 0 && inv == nil {
		return nil, ErrNoConfigs
	}
	out := make([]device.Device, 0, idx.Counts().Selected)
	reasons := make(map[netip.Addr]string)
	for _, e := range idx.Records() {
		// A legacy manifest may include a row without a unique device identity.
		// Keep such rows in the source counts without inventing a check target.
		if inv == nil && (!e.Host.IsValid() || e.Reason == "duplicate_host") {
			continue
		}
		if e.Reason != "" {
			reasons[e.Host] = e.Reason
		}
		out = append(out, e.Device())
	}
	if inv != nil {
		out, err = collectedDevices(ctx, inv, out)
		if err != nil {
			return nil, err
		}
	}
	d.mu.Lock()
	d.index, d.verification, d.reasons = idx, idx.Verification(), reasons
	d.mu.Unlock()
	return out, nil
}

// Config reads one of the devices returned by Devices.
func (d *Dir) Config(ctx context.Context, dev device.Device) (string, error) {
	d.mu.RLock()
	proof, reason := d.verification, d.reasons[dev.Mgmt]
	d.mu.RUnlock()
	if reason != "" {
		return "", readError(reason)
	}
	if proof != nil {
		text, r, err := proof.Read(ctx, dev.Mgmt)
		if err != nil && r.Reason != "" {
			return "", fmt.Errorf("%w: %w", readError(r.Reason), err)
		}
		if err != nil || r.Status == backup.StatusAvailable {
			return text, err
		}
	}

	return "", fmt.Errorf("source: no configuration for %s", dev.ID)
}

// readError carries only the receipt reader's validated reason code.
type readError string

func (e readError) Error() string        { return string(e) }
func (e readError) SourceReason() string { return string(e) }

// Counts describes the last successful source scan.
func (d *Dir) Counts() backup.Counts {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.index == nil {
		return backup.Counts{}
	}
	return d.index.Counts()
}

// VerifiedObservations reports the configurations read for this check and verifies other selected receipts.
// A nil selection includes invalid manifest rows that have no device identity.
func (d *Dir) VerifiedObservations(ctx context.Context, devices []device.Device) (backup.Observations, error) {
	d.mu.RLock()
	proof := d.verification
	d.mu.RUnlock()
	if proof == nil {
		return backup.Observations{}, ErrNoConfigs
	}
	if devices == nil {
		return proof.Observations(ctx, nil)
	}
	hosts := make(map[netip.Addr]bool, len(devices))
	for _, dev := range devices {
		hosts[dev.Mgmt] = true
	}
	return proof.Observations(ctx, func(r backup.Record) bool { return hosts[r.Host] })
}
