package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

// CleanConfig checks a single full-config command against the platform driver
// and returns the exact configuration text the live reader would return.
type CleanConfig func(platform, command string, body []string) (string, error)

// ErrNoConfigs reports a directory without an indexed configuration.
var ErrNoConfigs = fmt.Errorf("source: no configurations found: %w", fs.ErrNotExist)

// Dir opens an independent index and verification record for each scan.
type Dir struct {
	pinned       *snapshot.Set
	root         string
	environment  string
	currentBatch bool
	clean        CleanConfig
}

// Naming may enrich site, role and labels. These inventory fields identify
// the original selected rows even when several records share an address.
type rowIdentity struct {
	id, name, vendor string
	mgmt             netip.Addr
}

func identity(d device.Device) rowIdentity { return rowIdentity{d.ID, d.Name, d.Vendor, d.Mgmt} }

// NewDir describes a backup directory without reading it.
func NewDir(root string, clean CleanConfig) *Dir { return NewBatch(root, "", clean) }

// NewBatch binds the environment selected by collection to the replay source.
func NewBatch(root, environment string, clean CleanConfig) *Dir {
	return &Dir{root: root, environment: environment, clean: clean}
}

// NewCollectedBatch binds a batch produced by this invocation. A later
// replay of the same directory is stored evidence, even if the original
// acquisition came from a verified session.
func NewCollectedBatch(root, environment string, clean CleanConfig) *Dir {
	d := NewBatch(root, environment, clean)
	d.currentBatch = true
	return d
}

// OpenArchive reconciles the optional companion inventory with the original manifest.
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
	// When there are no backup rows, runtime membership comes from capture
	// directories. An explicitly empty backup selection stays empty.
	if index.Counts().Selected == 0 {
		return index, nil
	}
	return index.WithInventory(inv)
}

// Scan binds every manifest row to its own scan, including unavailable rows.
func (d *Dir) Scan(ctx context.Context) (workflow.Scan, error) {
	if d.pinned != nil {
		ts, err := d.scanPinned(ctx)
		return d.snapshotScan(ts), err
	}
	index, err := OpenArchive(ctx, d.root)
	if err != nil {
		return workflow.Scan{}, err
	}
	records := index.Records()
	if len(records) == 0 {
		ts, err := d.snapshotTargets(ctx, index.Root())
		return d.snapshotScan(ts), err
	}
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
		out[i] = workflow.Target{Device: devices[i], Source: d.provenance(r)}
		if r.Status == backup.StatusAvailable {
			out[i].Read = func(ctx context.Context) (string, report.Source, error) {
				text, verified, err := proof.Read(ctx, r.Host)
				if err != nil && ctx.Err() != nil {
					return "", d.provenance(r), err
				}
				result := d.provenance(verified)
				if err == nil && result.Digest == "" {
					result.Digest = evidence.DigestString(text)
				}
				return text, result, err
			}
			out[i].ReadArchived = out[i].Read
		}
	}
	return workflow.Scan{Targets: out, Observations: func(ctx context.Context, devices []device.Device, _ []report.Device) (backup.Observations, error) {
		return verifiedObservations(ctx, proof, rows, devices)
	}}, nil
}

func (d *Dir) snapshotScan(ts []workflow.Target) workflow.Scan {
	return workflow.Scan{Targets: ts, Observations: func(ctx context.Context, devices []device.Device, checked []report.Device) (backup.Observations, error) {
		return d.snapshotObservations(ctx, ts, devices, checked)
	}}
}

func verifiedObservations(ctx context.Context, proof *backup.Verification, rows []rowIdentity, devices []device.Device) (backup.Observations, error) {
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

func (d *Dir) provenance(r backup.Record) report.Source {
	origin := r.Source
	if r.Status != backup.StatusAvailable {
		origin = cache.SourceUnavailable
	} else if origin == "" || (!d.currentBatch && origin == cache.SourceCollected) {
		origin = cache.SourceStored
	}
	return report.Source{Environment: d.environment, Origin: origin, Identity: r.SessionIdentity, Cached: r.Source == cache.SourceReused, Status: r.Status, Reason: r.Reason, File: r.File,
		TimeBasis: report.ParseTimeBasis(r.TimeBasis), CapturedAt: r.CapturedAt, Bytes: r.Bytes, Digest: evidence.Digest(r.Digest)}
}

func (d *Dir) snapshotObservations(ctx context.Context, snapshots []workflow.Target, devices []device.Device, checked []report.Device) (backup.Observations, error) {
	if checked == nil {
		wanted := make(map[rowIdentity]bool, len(devices))
		for _, d := range devices {
			wanted[identity(d)] = true
		}
		for _, t := range snapshots {
			if devices != nil && !wanted[identity(t.Device)] {
				continue
			}
			src := t.Source
			if t.Read != nil {
				_, src, _ = t.Read(ctx)
			}
			if err := ctx.Err(); err != nil {
				return backup.Observations{}, err
			}
			checked = append(checked, report.Device{Device: t.Device, Source: src})
		}
	}
	return report.Observations(d.root, checked), nil
}

func (d *Dir) scanPinned(ctx context.Context) ([]workflow.Target, error) {
	ts := make([]workflow.Target, 0, len(d.pinned.Manifest.Members))
	for _, member := range d.pinned.Manifest.Members {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ts = append(ts, d.pinnedTarget(member))
	}
	return ts, nil
}
