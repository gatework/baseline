package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"sync"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

// ErrNoConfigs reports a directory without an indexed configuration.
var ErrNoConfigs = fmt.Errorf("source: no configurations found: %w", fs.ErrNotExist)

// Dir opens an independent index and verification record for each scan.
type Dir struct {
	root         string
	mu           sync.RWMutex
	index        *backup.Directory
	verification *backup.Verification
	rows         []rowIdentity
}

// Naming may enrich site, role and labels. These inventory fields identify
// the original selected rows even when several records share an address.
type rowIdentity struct {
	id, name, vendor string
	mgmt             netip.Addr
}

func identity(d device.Device) rowIdentity { return rowIdentity{d.ID, d.Name, d.Vendor, d.Mgmt} }

// NewDir describes a backup directory without reading it.
func NewDir(root string) *Dir { return &Dir{root: root} }

// OpenArchive reconciles the optional inventory with the planned device identities.
func OpenArchive(ctx context.Context, root string) (*backup.Directory, error) {
	index, err := backup.Open(ctx, root)
	if err != nil {
		return nil, err
	}
	inv, err := batchInventory(index.Root())
	if errors.Is(err, fs.ErrNotExist) {
		return index, nil
	}
	if err != nil {
		return nil, err
	}
	return index.WithInventory(inv)
}

// Scan binds every manifest row to its own scan, including unavailable rows.
func (d *Dir) Scan(ctx context.Context) ([]workflow.Target, error) {
	index, err := OpenArchive(ctx, d.root)
	if err != nil {
		return nil, err
	}
	records := index.Records()
	devices := make([]device.Device, len(records))
	for i, r := range records {
		devices[i] = r.Device()
		if !r.Host.IsValid() {
			devices[i].ID = fmt.Sprintf("row-%d", i+1)
		}
	}
	proof := index.Verification()
	out := make([]workflow.Target, len(records))
	rows := make([]rowIdentity, len(records))
	for i, r := range records {
		rows[i] = identity(devices[i])
		out[i] = workflow.Target{Device: devices[i], Source: provenance(r)}
		if r.Status == backup.StatusAvailable {
			out[i].Read = func(ctx context.Context) (string, report.Source, error) {
				text, verified, err := proof.Read(ctx, r.Host)
				if err != nil && ctx.Err() != nil {
					return "", provenance(r), err
				}
				result := provenance(verified)
				if err == nil && result.Digest == "" {
					result.Digest = evidence.DigestString(text)
				}
				return text, result, err
			}
			out[i].ReadArchived = out[i].Read
		}
	}
	d.mu.Lock()
	d.index, d.verification, d.rows = index, proof, rows
	d.mu.Unlock()
	return out, nil
}

func provenance(r backup.Record) report.Source {
	return report.Source{Status: r.Status, Reason: r.Reason, File: r.File,
		CapturedAt: r.CapturedAt, Bytes: r.Bytes, Digest: evidence.Digest(r.Digest)}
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

// VerifiedObservations reports the configurations read during the last scan.
// A nil selection includes invalid manifest rows that have no device identity.
func (d *Dir) VerifiedObservations(ctx context.Context, devices []device.Device) (backup.Observations, error) {
	d.mu.RLock()
	proof, rows := d.verification, d.rows
	d.mu.RUnlock()
	if proof == nil {
		return backup.Observations{}, ErrNoConfigs
	}
	if devices == nil {
		return proof.Observations(ctx, nil)
	}
	requested := make(map[rowIdentity]int, len(devices))
	for _, dev := range devices {
		requested[identity(dev)]++
	}
	// Verification visits the immutable index in the same order as Scan.
	var i int
	return proof.Observations(ctx, func(backup.Record) bool {
		id := rows[i]
		i++
		if requested[id] == 0 {
			return false
		}
		requested[id]--
		return true
	})
}
