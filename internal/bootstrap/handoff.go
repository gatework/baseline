package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

// WithCollectionAssessment keeps one read-only generation open for the entire
// review. Configuration bodies are loaded only by the bounded worker pool.
// Discard all results when the final generation check fails.
func WithCollectionAssessment(ctx context.Context, c Config, root, batch string, inv *device.Inventory, at time.Time, review func(context.Context, *App) error) error {
	path, err := environment.Path(root, c.Environment)
	if err != nil {
		return err
	}
	ref := environment.CollectionRef{Environment: c.Environment, Module: Name, ID: batch}
	// A missing batch is a request failure, a missing member is a local gap.
	if _, err := environment.DescribeBatch(ctx, path, ref); err != nil {
		return err
	}
	return withBatch(ctx, c, collectionReview{path: path, ref: ref, history: History{Members: inv}}, at, review)
}

// ReplayCollection runs one policy and one clock over the archived membership.
// Both peer resolution and device reads use the same read-only generation.
func ReplayCollection(ctx context.Context, c Config, path, batch string, at time.Time) (report.Report, error) {
	ref := environment.CollectionRef{Environment: c.Environment, Module: Name, ID: batch}
	source := collectionReview{path: path, ref: ref, archived: true}
	var rep report.Report
	err := withBatch(ctx, c, source, at, func(ctx context.Context, engine *App) error {
		var err error
		rep, err = engine.Runner.Check(ctx, device.Selector{})
		return err
	})
	if err != nil {
		return report.Report{}, err
	}
	rep.Environment, rep.PolicyBasis = c.Environment, "formal"
	return rep, nil
}

func withBatch(ctx context.Context, c Config, source collectionReview, at time.Time, review func(context.Context, *App) error) error {
	naming, err := c.namingRules()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	return environment.Read(ctx, source.path, func(db *sql.DB) error {
		batch, err := environment.OpenPinnedBatch(ctx, db, source.ref)
		if err != nil {
			return err
		}
		defer batch.Close()
		source.batch, source.history.naming, source.cancel = batch, naming, cancel
		engine, err := buildSource(ctx, c, c.Logger, naming, func() time.Time { return at }, source)
		if err != nil {
			return err
		}
		err = review(ctx, engine)
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		return err
	})
}

type collectionReview struct {
	batch    *environment.PinnedBatch
	archived bool
	path     string
	ref      environment.CollectionRef
	history  History
	cancel   context.CancelCauseFunc
}

func (s collectionReview) Scan(ctx context.Context) (workflow.Scan, error) {
	var devices []device.Device
	if s.archived {
		members, err := s.batch.Devices(ctx)
		if err != nil {
			return workflow.Scan{}, err
		}
		devices = members
	} else {
		devices = s.history.Members.All()
	}
	targets := make([]workflow.Target, 0, len(devices))
	for _, d := range devices {
		read := func(ctx context.Context) (string, report.Source, error) {
			key := cache.DeviceKey(d, d.Labels["view"])
			m, err := s.batch.Member(ctx, key)
			if err != nil {
				if !errors.Is(err, environment.ErrReplayUnavailable) {
					// A damaged store must not degrade into a per-device gap.
					s.cancel(err)
				}
				return "", report.Source{Status: backup.StatusMissing, Reason: "configuration_missing"}, ErrMissingConfiguration
			}
			// A stale collection cannot borrow the current inventory's
			// scope to appear covered by a policy it never matched.
			if reason := s.history.conflict(d, m.Device); reason != "" {
				return "", report.Source{Status: backup.StatusConflict, Reason: reason}, ErrMissingConfiguration
			}
			return collectionConfiguration(m.Member, s.ref, s.path, key)
		}
		targets = append(targets, workflow.Target{Device: d, Source: report.Source{Status: backup.StatusAvailable}, Read: read, ReadArchived: read})
	}
	return workflow.Scan{Targets: targets}, ctx.Err()
}
