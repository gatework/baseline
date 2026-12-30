package bootstrap

import (
	"context"
	"time"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/baseline/internal/source"
	"github.com/gatework/baseline/internal/workflow"
)

// AssessmentRequest selects one device in a pinned set or immutable batch.
// Empty Rules means the complete catalog, including peer-dependent rules.
type AssessmentRequest struct {
	Device device.Device
	Rules  []assess.RuleID
	Batch  string
	At     time.Time
}

// WithAssessment keeps all reads in the requested generation. Rules that
// cannot use peers open just one member even on a large inventory. Callers
// must not publish results until this method returns successfully.
func (h History) WithAssessment(ctx context.Context, c Config, req AssessmentRequest, review func(context.Context, *App) error) error {
	if h.Environment == "" || h.Members == nil || (c.Pinned == nil) == (req.Batch == "") || !h.Matches(req.Device) {
		return ErrMissingConfiguration
	}
	c.Environment = h.Environment
	peers := workflow.NeedsPeers(req.Rules)
	if req.Batch != "" && peers {
		return WithCollectionAssessment(ctx, c, h.DatabaseRoot, req.Batch, h.Members, req.At, review)
	}
	h, err := h.WithNaming(c)
	if err != nil {
		return err
	}
	targets, err := h.assessmentTargets(ctx, c, req, peers)
	if err != nil {
		return err
	}
	engine, err := buildSource(ctx, c, c.Logger, h.naming, func() time.Time { return req.At }, handoffTargets(targets))
	if err != nil {
		return err
	}
	return review(ctx, engine)
}

func (h History) assessmentTargets(ctx context.Context, c Config, req AssessmentRequest, peers bool) ([]workflow.Target, error) {
	var target workflow.Target
	var err error
	if req.Batch != "" {
		key := cache.DeviceKey(req.Device, req.Device.Labels["view"])
		target, err = CollectionTarget(ctx, c, h.DatabaseRoot, h.Environment, req.Batch, key)
	} else {
		if c.Pinned.Manifest.Environment != h.Environment {
			return nil, ErrMissingConfiguration
		}
		if peers {
			return h.reviewTargets(ctx, c.Pinned)
		}
		target, err = source.NewPinnedSet(c.Pinned, ncboot.CleanConfig).PinnedTarget(ctx, req.Device.Mgmt)
	}
	if err != nil {
		return nil, err
	}
	if !h.bindTarget(&target) {
		return nil, ErrMissingConfiguration
	}
	return []workflow.Target{target}, ctx.Err()
}
