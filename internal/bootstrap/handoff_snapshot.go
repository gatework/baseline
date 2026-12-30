package bootstrap

import (
	"context"
	"errors"

	"time"

	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

// RestoreHandoffTimes limits inventory drift to the affected members. All
// other users of RestoreTimes retain the strict whole-set inventory binding.
func (h History) RestoreHandoffTimes(ctx context.Context, rows []report.Device) error {
	return h.restoreTimes(ctx, rows, h.handoffSet)
}

// BuildHandoffSnapshot admits only current members of the explicit set, even
// for peer context. The unfiltered set is never exposed to the review runner.
func (h History) BuildHandoffSnapshot(ctx context.Context, c Config, id string, at time.Time) (*App, error) {
	set, err := h.handoffSet(ctx, id)
	if err != nil {
		return nil, err
	}
	c.Pinned = set
	return h.BuildReviewSnapshot(ctx, c, at)
}

// BuildReviewSnapshot binds a previously opened set to the current device
// scopes, keeping missing peers available for name matching only.
func (h History) BuildReviewSnapshot(ctx context.Context, c Config, at time.Time) (*App, error) {
	if c.Pinned == nil || h.Members == nil || h.Environment == "" || c.Pinned.Manifest.Environment != h.Environment {
		return nil, ErrMissingConfiguration
	}
	h, err := h.WithNaming(c)
	if err != nil {
		return nil, err
	}
	targets, err := h.reviewTargets(ctx, c.Pinned)
	if err != nil {
		return nil, err
	}
	c.Environment = h.Environment
	return buildSource(ctx, c, c.Logger, h.naming, func() time.Time { return at }, handoffTargets(targets))
}

type handoffTargets []workflow.Target

func (t handoffTargets) Scan(ctx context.Context) (workflow.Scan, error) {
	return workflow.Scan{Targets: t}, ctx.Err()
}

func (h History) handoffSet(ctx context.Context, id string) (*snapshot.Set, error) {
	// OpenSetAt validates the manifest digest, schema and unique addresses.
	// The immutable per-target readers still authenticate the selected bodies.
	set, err := snapshot.OpenSetAt(ctx, h.Snapshots, id)
	if err != nil {
		return nil, err
	}
	if h.Members == nil || h.Environment == "" || set.Manifest.Environment != h.Environment {
		return nil, errors.New("交接快照与当前环境不一致")
	}
	return set, ctx.Err()
}

// reviewTargets never admits out-of-environment or replaced members. Keep
// the names of authorized peers missing from a partial set as hints only.
// Otherwise a cable label naming such a peer could look like an end host.
func (h History) reviewTargets(ctx context.Context, set *snapshot.Set) ([]workflow.Target, error) {
	targets, err := historicalScan(ctx, set)
	if err != nil {
		return nil, err
	}
	valid := targets[:0]
	for i := range targets {
		if h.bindTarget(&targets[i]) {
			valid = append(valid, targets[i])
		}
	}
	clear(targets[len(valid):])
	targets = valid
	if len(targets) == h.Members.Len() {
		return targets, ctx.Err()
	}
	seen := make(map[string]bool, len(targets))
	for _, t := range targets {
		seen[t.Device.ID] = true
	}
	for _, d := range h.Members.All() {
		if !seen[d.ID] {
			targets = append(targets, workflow.Target{Device: d, PeerOnly: true})
		}
	}
	return targets, ctx.Err()
}

func (h History) bindTarget(t *workflow.Target) bool {
	reason := h.memberConflict(t.Device)
	if reason == "identity_mismatch" {
		return false
	}
	if reason != "" {
		t.Source.Status, t.Source.Reason = backup.StatusConflict, reason
		t.Read, t.ReadArchived = nil, nil
	}
	return true
}
