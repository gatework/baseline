package bootstrap

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/internal/source"
	"github.com/gatework/baseline/report"
)

var issuedCollection = regexp.MustCompile("^baseline-[A-Z2-7]{26,64}$")

// IssuedCollectionID accepts opaque acquisition IDs produced by environment.NewCollection.
func IssuedCollectionID(id string) bool { return issuedCollection.MatchString(id) }

// Resolution never reflects the lookup text or discloses candidate names.
type Resolution struct {
	Status    string `json:"status"`
	DeviceKey string `json:"device_key,omitempty"`
	Matches   int    `json:"matches"`
}

func sourceKey(d device.Device) string { return cache.DeviceKey(d, d.Labels["view"]) }

// ResolveDevice matches literal IDs, names or management addresses. An exact
// match in one namespace does not override a match on another device.
func ResolveDevice(ctx context.Context, members *device.Inventory, target string) (Resolution, error) {
	if members == nil || target == "" || len(target) > 256 || !utf8.ValidString(target) ||
		strings.TrimSpace(target) != target || strings.IndexFunc(target, unicode.IsControl) != -1 {
		return Resolution{}, errors.New("需要准确的设备名称、资产 ID 或管理地址")
	}
	ip, _ := netip.ParseAddr(target)
	r := Resolution{Status: "not_found"}
	for _, d := range members.All() {
		if err := ctx.Err(); err != nil {
			return Resolution{}, err
		}
		if target == d.Name || target == d.ID || ip.IsValid() && ip.Unmap() == d.Mgmt.Unmap() {
			r.Matches++
			if r.Matches == 1 {
				r.Status, r.DeviceKey = "resolved", sourceKey(d)
			} else {
				r.Status, r.DeviceKey = "ambiguous", ""
			}
		}
	}
	return r, ctx.Err()
}

// SourceCandidate identifies a single fixed input. Eligible only describes
// the configuration observation. A report is a starting point and can never
// establish a second observation, even with a later generation time.
type SourceCandidate struct {
	SourceVerified bool             `json:"source_verified"`
	Kind           string           `json:"kind"`
	DeviceKey      string           `json:"device_key"`
	ReportRef      string           `json:"report_ref,omitempty"`
	SnapshotID     string           `json:"snapshot_id,omitempty"`
	CollectionID   string           `json:"collection_id,omitempty"`
	ObservedAt     time.Time        `json:"observed_at,omitzero"`
	TimeBasis      report.TimeBasis `json:"time_basis,omitempty"`
	GeneratedAt    time.Time        `json:"generated_at,omitzero"`
	Status         string           `json:"status"`
	Reason         string           `json:"reason_code,omitempty"`
	Eligible       bool             `json:"eligible"`
}

func (r *SourceCandidate) observation(src report.Source, at time.Time, scoped bool, err error) {
	if err != nil {
		r.Status, r.Reason = "gap", issues.ClosureLimit(src, at)
		if r.Reason == "" {
			r.Reason = "configuration_missing"
		}
		return
	}
	r.ObservedAt, r.TimeBasis = src.CapturedAt, report.ParseTimeBasis(string(src.TimeBasis))
	r.Reason = issues.ClosureLimit(src, at)
	r.SourceVerified = r.Reason == ""
	if !scoped {
		r.Reason = "scope_changed"
	}
	if r.Reason != "" {
		r.Status = "reference_only"
		return
	}
	r.Status, r.Eligible = "available", true
}

// ConfigSources inspects only imported sets and immutable local batches.
// The selected configuration is verified with the same body and receipt
// readers as assessment. No default, live or fallback request is issued.
func (h History) ConfigSources(ctx context.Context, key string, at time.Time) ([]SourceCandidate, error) {
	if !evidence.Digest(key).Valid() || h.Environment == "" || h.Members == nil {
		return nil, ErrMissingConfiguration
	}
	for _, d := range h.Members.All() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if sourceKey(d) != key {
			continue
		}
		rows, err := h.snapshotSources(ctx, d, key, at)
		if err != nil {
			return nil, err
		}
		return h.collectionSources(ctx, rows, key, at)
	}
	return nil, ErrMissingConfiguration
}

func (h History) snapshotSources(ctx context.Context, d device.Device, key string, at time.Time) ([]SourceCandidate, error) {
	rows := []SourceCandidate{}
	if h.Snapshots == "" {
		return rows, nil
	}
	ids, err := snapshot.SetIDsAt(h.Snapshots)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		set, err := snapshot.OpenBoundSetAt(ctx, h.Snapshots, h.Environment, id, h.Members)
		if err != nil {
			continue
		}
		t, err := source.NewPinnedSet(set, ncboot.CleanConfig).PinnedTarget(ctx, d.Mgmt)
		if err != nil || sourceKey(t.Device) != key {
			continue
		}
		row := SourceCandidate{DeviceKey: key, Kind: set.Manifest.Kind, SnapshotID: id}
		s, readErr := t.Source, ErrMissingConfiguration
		if t.Read != nil {
			body, src, err := t.Read(ctx)
			s, readErr = src, err
			if !ValidConfigurationBody(body) {
				readErr = ErrMissingConfiguration
			}
		}
		row.observation(s, at, h.MatchesScope(t.Device), readErr)
		rows = append(rows, row)
	}
	return rows, ctx.Err()
}

func (h History) collectionSources(ctx context.Context, rows []SourceCandidate, key string, at time.Time) ([]SourceCandidate, error) {
	if h.DatabaseRoot == "" {
		return rows, ctx.Err()
	}
	path, err := environment.Path(h.DatabaseRoot, h.Environment)
	if err != nil {
		return nil, err
	}
	const size = 100
	ref := environment.CollectionRef{Environment: h.Environment, Module: Name}
	allow := func(d device.Device) bool { return sourceKey(d) == key }
	for {
		page, err := environment.ListScopedBatches(ctx, path, ref, size, allow)
		if errors.Is(err, fs.ErrNotExist) && ref.ID == "" {
			return rows, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		for _, batch := range page {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			ref.ID = batch.ID
			if !IssuedCollectionID(batch.ID) {
				continue
			}
			row := SourceCandidate{DeviceKey: key, Kind: "collection", CollectionID: batch.ID}
			m, err := environment.PinnedMember(ctx, path, ref, key)
			if err != nil {
				row.Status, row.Reason = "gap", "configuration_missing"
			} else {
				_, src, err := collectionConfiguration(m.Member, ref, path, key)
				row.observation(src, at, h.MatchesScope(m.Device), err)
			}
			rows = append(rows, row)
		}
		if len(page) < size {
			return rows, ctx.Err()
		}
	}
}

// FilterRecheckSources narrows verified observations to those independent
// of the restored original. Rechecking the rule, object and policy still
// requires explicit evaluation. Only the caller's fresh rows are modified.
func (h History) FilterRecheckSources(rows []SourceCandidate, original report.Device, at time.Time) string {
	key := sourceKey(original.Device)
	before := original.Source
	reason := h.memberConflict(original.Device)
	if reason == "" && (before.Environment != h.Environment || !before.VerifiedForClosureAt(at)) {
		reason = "original_unverified"
	}
	for i := range rows {
		r := &rows[i]
		if !r.Eligible {
			continue
		}
		switch {
		case r.DeviceKey != key:
			r.Reason = "identity_mismatch"
		case reason != "":
			r.Reason = reason
		case r.SnapshotID != "" && r.SnapshotID == string(before.Snapshot):
			r.Reason = "same_snapshot"
		case r.CollectionID != "" && r.CollectionID == before.BatchID:
			r.Reason = "same_collection"
		case !r.ObservedAt.After(before.CapturedAt):
			r.Reason = "not_newer"
		default:
			continue
		}
		r.Eligible, r.Status = false, "reference_only"
	}
	return reason
}
