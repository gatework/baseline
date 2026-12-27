package operator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/baseline"
	app "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
)

type assessmentInput struct {
	Environment string `json:"environment"`
	Report      string `json:"report"`
	Snapshot    string `json:"snapshot_id"`
	Batch       string `json:"collection_id"`
	Device      string `json:"device_key"`
	Rule        string `json:"rule"`
	Topic       string `json:"topic,omitempty"`
	Platform    string `json:"platform,omitempty"`
	Objects     bool   `json:"objects,omitempty"`
	Finding     string `json:"finding_id"`
	Revision    string `json:"revision"`
	Limit       int    `json:"limit"`
	Offset      int    `json:"offset"`
}

type assessmentRun struct {
	assessmentInput
	cfg            app.Config
	layout         bootstrap.Env
	members        *device.Inventory
	snapshotsDir   string
	readers        *catalogReaders
	fleet          *fleetPage
	saved, current report.Report
	posture        *baseline.Posture
	partial        bool
	reportDigest   evidence.Digest
	policyDigest   evidence.Digest
}

var errMissingEvidence = errors.New("evidence unavailable")

func deviceKey(d device.Device) string { return cache.DeviceKey(d, d.Labels["view"]) }

func (s scope) prepareRun(ctx context.Context, in assessmentInput, action string) (*assessmentRun, error) {
	if op.DeviceAuthorization(ctx) != nil {
		return nil, op.ErrDenied
	}
	r := &assessmentRun{assessmentInput: in}
	cfg, err := s.metadata(ctx, in.Environment)
	if err != nil {
		return nil, metadataError(err)
	}
	r.cfg = cfg
	if action == "rules" {
		r.Environment = cfg.Environment
		return r, nil
	}
	home, _ := os.UserHomeDir()
	r.layout = bootstrap.Env{App: app.Name, Home: home, Environ: bootstrap.Environ(os.Environ())}
	if s.bound {
		r.Environment = s.environment
	}
	profile, err := r.layout.ReadEnvironment(ctx, r.Environment, cfg.Environment)
	if err != nil || profile == nil {
		return nil, op.ErrDenied
	}
	r.Environment = profile.Name
	r.snapshotsDir = profile.Storage().Snapshots
	r.readers = s.readers
	r.members, err = s.readers.inventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return nil, op.ErrDenied
	}
	if action == "members" {
		return r, nil
	}
	if in.Report != "" {
		root := s.artifacts
		if !s.bound {
			root = filepath.Join(r.layout.EnvironmentDir(r.Environment), "artifacts")
		}
		if in.Device == "" && (action == "findings" || action == "gaps") {
			return r, r.scanFleet(ctx, root, action)
		}
		archive, err := cli.ReadAssessment(ctx, root, in.Report, r.Environment, in.Device, r.members)
		if err != nil {
			return nil, op.ErrArguments
		}
		r.saved, r.partial, r.reportDigest = archive.Report, archive.Partial, archive.Digest
		r.current = r.saved
	}
	if in.Batch != "" || in.Snapshot != "" {
		if err := r.evaluate(ctx); err != nil {
			return nil, err
		}
	}
	return r, ctx.Err()
}

func (r *assessmentRun) pinned(ctx context.Context) (*snapshot.Set, error) {
	if !evidence.Digest(r.Snapshot).Valid() {
		return nil, op.ErrArguments
	}
	return r.readers.snapshots.OpenBoundSetAt(ctx, r.snapshotsDir, r.Environment, r.Snapshot, r.members)
}

func (r *assessmentRun) engine(ctx context.Context) (*app.App, error) {
	cfg := r.cfg
	if r.Snapshot != "" {
		set, err := r.pinned(ctx)
		if err != nil || set.Manifest.Kind != "configuration" {
			return nil, errMissingEvidence
		}
		cfg.Pinned = set
		cfg.Source, cfg.Environment, cfg.Snapshot = set.ConfigDir(), set.Manifest.Environment, set.ID
		return app.BuildAt(ctx, cfg, cfg.Logger, time.Now)
	}
	path, err := environment.Path(r.layout.DatabaseTarget(r.Environment), r.Environment)
	if err != nil {
		return nil, errMissingEvidence
	}
	ref := environment.CollectionRef{Environment: r.Environment, Module: app.Name, ID: r.Batch}
	m, err := environment.PinnedMember(ctx, path, ref, r.Device)
	if err != nil {
		return nil, errMissingEvidence
	}
	req := replay.Request{Member: m.Member, DeviceKey: r.Device, Ref: ref, Path: path}
	c, ids, gaps := req.Select([]string{"running-config"})
	if len(gaps) != 0 || len(ids) != 1 || len(c.Outputs) != 1 || !ConfigurationReceipt(m.Receipt, c.Outputs[0].RecordedAt) {
		return nil, errMissingEvidence
	}
	raw := c.Outputs[0].Raw
	if !ValidConfigurationBody(raw) {
		return nil, errMissingEvidence
	}
	src := report.Source{
		Status: backup.StatusAvailable, BatchID: r.Batch, Environment: r.Environment,
		Origin: m.Receipt.Source, Identity: m.Receipt.Identity, CapturedAt: c.Outputs[0].RecordedAt,
		Digest: evidence.DigestString(raw), Bytes: int64(len(raw)), Cached: m.Receipt.Source != cache.SourceCollected,
		Attempt: &cache.Status{Receipt: &m.Receipt},
	}
	target := workflow.Target{Device: m.Device, Source: src, Read: func(ctx context.Context) (string, report.Source, error) { return raw, src, ctx.Err() }}
	return app.BuildAssessment(ctx, cfg, target)
}

func (r *assessmentRun) evaluate(ctx context.Context) error {
	d, err := r.readers.member(ctx, r.members, r.Device)
	if err != nil {
		return err
	}
	engine, err := r.engine(ctx)
	if err != nil {
		return err
	}
	// Inventory display names can change independently of identity. Resolve
	// the address only inside the already bound manifest, then check the full
	// identity (including platform and view) before any source read.
	sel, err := device.ParseSelection([]string{"ip=" + d.Mgmt.String()}, nil)
	if err != nil {
		return op.ErrArguments
	}
	selection, err := engine.Runner.Select(ctx, sel)
	if err != nil {
		return errMissingEvidence
	}
	targets := selection.Devices()
	if len(targets) != 1 || deviceKey(targets[0]) != r.Device {
		return errMissingEvidence
	}
	var ids []assess.RuleID
	if r.Rule != "" {
		id, err := r.resolveRule(ctx)
		if err != nil {
			return err
		}
		ids = []assess.RuleID{id}
	}
	rep, models, err := engine.Runner.ReviewInputs(ctx, selection, ids)
	if err != nil {
		return op.ErrArguments
	}
	if len(rep.Devices) != 1 || deviceKey(rep.Devices[0].Device) != r.Device {
		return errMissingEvidence
	}
	rep.Environment, rep.PolicyBasis = r.Environment, "formal"
	r.current, r.posture = rep, models[d.ID]
	r.policyDigest, err = remediate.PolicyFingerprint(rep.Devices[0], rep.Checks)
	if err != nil {
		return op.ErrResult
	}
	return ctx.Err()
}

func (s scope) refreshOne(ctx context.Context, in assessmentInput, refresh op.Operation) (fields, error) {
	r, err := s.prepareRun(ctx, in, "refresh.one")
	if err != nil {
		return nil, err
	}
	d, err := r.readers.member(ctx, r.members, r.Device)
	if err != nil {
		return nil, err
	}
	ctx = collection.WithTargetGuard(ctx, func(ds []device.Device) error {
		if len(ds) != 1 || deviceKey(ds[0]) != in.Device {
			return op.ErrDenied
		}
		return nil
	})
	args := fields{"select": []string{"ip=" + d.Mgmt.String()}, "dimension": []string{"configuration"}}
	if !s.bound {
		args["environment"] = r.Environment
	}
	doc, err := refresh.Invoke(ctx, args)
	if err == nil {
		doc["schema"] = "baseline.refresh.one.v1"
	}
	return doc, err
}
