package bootstrap

import (
	"context"
	"database/sql"
	"maps"
	"time"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/baseline/internal/inventory"
	"github.com/gatework/baseline/internal/source"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

// History identifies the local stores of the current authorized environment.
// No current/latest discovery or device access is permitted during recheck.
type History struct {
	Environment, Snapshots, DatabaseRoot string
	Members                              *device.Inventory
	naming                               *inventory.Naming
}

// Matches requires the complete inventory identity, not only a reused address.
func (h History) Matches(d device.Device) bool {
	if h.Members == nil {
		return false
	}
	member, ok := h.Members.ByAddr(d.Mgmt)
	return ok && sameMember(member, d)
}

// WithNaming binds the same classification rules used for policy resolution.
// Raw inventory and archived members can omit values derived from a hostname.
func (h History) WithNaming(cfg Config) (History, error) {
	n, err := cfg.namingRules()
	h.naming = n
	return h, err
}

// MatchesScope also checks the effective attributes used by policy selectors.
// Keep this distinct from physical identity for historical reads.
func (h History) MatchesScope(d device.Device) bool {
	return h.memberConflict(d) == ""
}

// RestoreTimes verifies declared observation times and fills omissions in
// selected, in-memory v6 rows. A report alone cannot attest its own source.
// Missing, inconsistent or unreadable originals leave the finding unresolved.
func (h History) RestoreTimes(ctx context.Context, rows []report.Device) error {
	return h.restoreTimes(ctx, rows, h.boundSet)
}

func (h History) memberConflict(d device.Device) string {
	if h.Members != nil {
		if m, ok := h.Members.ByAddr(d.Mgmt); ok {
			return h.conflict(m, d)
		}
	}
	return "identity_mismatch"
}

func (h History) conflict(a, b device.Device) string {
	if !sameMember(a, b) {
		return "identity_mismatch"
	}
	if sameScope(a, b) || h.naming != nil && sameScope(h.naming.Classify(a), h.naming.Classify(b)) {
		return ""
	}
	return "scope_changed"
}

func sameScope(a, b device.Device) bool {
	return a.Role == b.Role && a.Site == b.Site && maps.Equal(a.Labels, b.Labels)
}

type historicalSet func(context.Context, string) (*snapshot.Set, error)

func (h History) restoreTimes(ctx context.Context, rows []report.Device, open historicalSet) error {
	at := time.Now()
	sets := make(map[evidence.Digest]map[string]*report.Device)
	var collected []*report.Device
	for i := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		d := &rows[i]
		// Explicit weak or unknown origins are never upgraded. Re-establish
		// a claimed strong origin from retained bytes, even on a new report.
		if d.Source.TimeBasis == report.TimeObservation {
			d.Source.TimeBasis = ""
		}
		s := d.Source
		if h.Members == nil || h.Environment == "" || !historicalCandidate(s, h.Environment, at) {
			continue
		}
		if reason := h.memberConflict(d.Device); reason != "" {
			// Record only on the in-memory copy used by recheck. A changed
			// scope must remain explicit even if both archives still agree.
			d.Source.Reason = reason
			continue
		}
		switch {
		case s.Origin == cache.SourceStored && s.Snapshot.Valid() && s.BatchID == "":
			if sets[s.Snapshot] == nil {
				sets[s.Snapshot] = make(map[string]*report.Device)
			}
			sets[s.Snapshot][d.Device.ID] = d
		case s.Origin == cache.SourceCollected && s.BatchID != "" && s.Snapshot == "" && s.Identity == cache.IdentityMatched:
			collected = append(collected, d)
		}
	}
	for id, selected := range sets {
		if err := ctx.Err(); err != nil {
			return err
		}
		h.restoreSnapshot(ctx, string(id), selected, at, open)
	}
	if len(collected) > 0 && h.DatabaseRoot != "" {
		h.restoreCollection(ctx, collected)
	}
	return ctx.Err()
}

func historicalCandidate(s report.Source, env string, at time.Time) bool {
	return s.TimeBasis == "" && s.Environment == env && !s.CapturedAt.IsZero() && !s.CapturedAt.After(at) &&
		s.Digest.Valid() && !s.Incomplete() && !s.Cached
}

func sameMember(a, b device.Device) bool {
	return a.ID == b.ID && a.Mgmt == b.Mgmt && a.Platform == b.Platform && a.Labels["view"] == b.Labels["view"] &&
		a.Vendor == b.Vendor && a.Model == b.Model && a.Name == b.Name
}

func (h History) boundSet(ctx context.Context, id string) (*snapshot.Set, error) {
	return snapshot.OpenBoundSetAt(ctx, h.Snapshots, h.Environment, id, h.Members)
}

// Use the normal configuration reader, including the running-config command
// time for runtime sets. A manifest timestamp alone cannot attest the body.
func historicalScan(ctx context.Context, set *snapshot.Set) ([]workflow.Target, error) {
	scan, err := source.NewPinnedSet(set, ncboot.CleanConfig).Scan(ctx)
	return scan.Targets, err
}

func (h History) restoreSnapshot(ctx context.Context, id string, selected map[string]*report.Device, at time.Time, open historicalSet) {
	set, err := open(ctx, id)
	if err != nil {
		return
	}
	if len(selected) == 1 {
		reader := source.NewPinnedSet(set, ncboot.CleanConfig)
		for _, d := range selected {
			target, err := reader.PinnedTarget(ctx, d.Device.Mgmt)
			if err == nil {
				h.restoreTarget(ctx, d, target, at)
			}
		}
		return
	}
	targets, err := historicalScan(ctx, set)
	if err != nil {
		return
	}
	for _, target := range targets {
		if ctx.Err() != nil {
			return
		}
		h.restoreTarget(ctx, selected[target.Device.ID], target, at)
	}
}

func (h History) restoreTarget(ctx context.Context, d *report.Device, target workflow.Target, at time.Time) {
	if d == nil || target.Read == nil {
		return
	}
	if reason := h.conflict(d.Device, target.Device); reason != "" {
		d.Source.Reason = reason
		return
	}
	_, s, err := target.Read(ctx)
	if err == nil && s.VerifiedForClosureAt(at) && s.Identity == d.Source.Identity && s.Digest == d.Source.Digest && s.CapturedAt.Equal(d.Source.CapturedAt) {
		d.Source.TimeBasis = s.TimeBasis
	}
}

func (h History) restoreCollection(ctx context.Context, rows []*report.Device) {
	path, err := environment.Path(h.DatabaseRoot, h.Environment)
	if err != nil {
		return
	}
	// Only publish matches after the read generation has been validated.
	var verified []*report.Device
	var conflicts map[*report.Device]string
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		for _, d := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			ref := environment.CollectionRef{Environment: h.Environment, Module: Name, ID: d.Source.BatchID}
			m, err := environment.PinnedMemberInView(ctx, db, ref, cache.DeviceKey(d.Device, d.Device.Labels["view"]))
			if err != nil {
				continue
			}
			if reason := h.conflict(d.Device, m.Device); reason != "" {
				if conflicts == nil {
					conflicts = make(map[*report.Device]string)
				}
				conflicts[d] = reason
				continue
			}
			if m.Receipt.Source != cache.SourceCollected || m.Receipt.Identity != cache.IdentityMatched || !report.ConfigurationReceipt(m.Receipt, d.Source.CapturedAt) {
				continue
			}
			out, ok := m.Capture.Answer("running-config")
			if ok && out.OK() && out.RecordedAt.Equal(d.Source.CapturedAt) && evidence.DigestString(out.Raw) == d.Source.Digest {
				verified = append(verified, d)
			}
		}
		return nil
	})
	if err == nil {
		for d, reason := range conflicts {
			d.Source.Reason = reason
		}
		for _, d := range verified {
			d.Source.TimeBasis = report.TimeObservation
		}
	}
}
