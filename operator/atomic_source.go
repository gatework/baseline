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
	"github.com/gatework/netops/v2/store/snapshot"
)

type assessmentInput struct {
	Findings      []string `json:"finding_ids,omitempty"`
	PatrolRef     string   `json:"patrol_ref,omitempty"`
	BeforeRef     string   `json:"before_ref,omitempty"`
	AfterRef      string   `json:"after_ref,omitempty"`
	State         string   `json:"state,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	GroupRef      string   `json:"group_ref,omitempty"`
	View          string   `json:"view,omitempty"`
	AssessmentRef string   `json:"assessment_ref,omitempty"`
	ReportRef     string   `json:"report_ref,omitempty"`
	GroupBy       string   `json:"group_by,omitempty"`
	Target        string   `json:"target,omitempty"`
	Latest        bool     `json:"latest,omitempty"`
	Environment   string   `json:"environment"`
	Report        string   `json:"report"`
	Snapshot      string   `json:"snapshot_id"`
	Batch         string   `json:"collection_id"`
	Device        string   `json:"device_key"`
	Rule          string   `json:"rule"`
	Topic         string   `json:"topic,omitempty"`
	Platform      string   `json:"platform,omitempty"`
	Objects       bool     `json:"objects,omitempty"`
	Finding       string   `json:"finding_id"`
	Revision      string   `json:"revision"`
	Limit         int      `json:"limit"`
	Offset        int      `json:"offset"`
}

type assessmentRun struct {
	assessmentInput
	group          groupSelection
	at             time.Time
	cfg            app.Config
	layout         bootstrap.Env
	members        *device.Inventory
	snapshotsDir   string
	readers        *catalogReaders
	fleet          *fleetPage
	saved, current report.Report
	posture        *baseline.Posture
	partial        bool
	notice         string
	reportDigest   evidence.Digest
	policyDigest   evidence.Digest
}

var errMissingEvidence = errors.New("evidence unavailable")

func deviceKey(d device.Device) string { return cache.DeviceKey(d, d.Labels["view"]) }

func (s scope) prepareRun(ctx context.Context, in assessmentInput, action string) (*assessmentRun, error) {
	if op.DeviceAuthorization(ctx) != nil {
		return nil, op.ErrDenied
	}
	r := &assessmentRun{assessmentInput: in, at: time.Now()}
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
	if action == "reports" || action == "members" || action == "device.resolve" || action == "sources" && in.ReportRef == "" {
		return r, nil
	}
	if in.Report != "" || in.ReportRef != "" {
		if err := r.loadReport(ctx, s.reportRoot(r), action); err != nil {
			return nil, err
		}
	}
	if in.Batch != "" || in.Snapshot != "" {
		if err := r.evaluate(ctx); err != nil {
			return nil, err
		}
	}
	return r, ctx.Err()
}

func (s scope) reportRoot(r *assessmentRun) string {
	if s.bound {
		return s.artifacts
	}
	return filepath.Join(r.layout.EnvironmentDir(r.Environment), "artifacts")
}
func (r *assessmentRun) pinned(ctx context.Context) (*snapshot.Set, error) {
	if !evidence.Digest(r.Snapshot).Valid() {
		return nil, op.ErrArguments
	}
	return r.readers.snapshots.OpenBoundSetAt(ctx, r.snapshotsDir, r.Environment, r.Snapshot, r.members)
}

func (r *assessmentRun) withEngine(ctx context.Context, d device.Device, ids []assess.RuleID, review func(context.Context, *app.App) error) error {
	cfg := r.cfg
	if r.Snapshot != "" {
		set, err := r.pinned(ctx)
		if err != nil {
			return errMissingEvidence
		}
		cfg.Pinned = set
		cfg.Source, cfg.Environment, cfg.Snapshot = set.ConfigDir(), set.Manifest.Environment, set.ID
		if set.Manifest.Kind == "runtime" {
			cfg.Source = set.RuntimeDir()
		}
	}
	history := app.History{Environment: r.Environment, Members: r.members, Snapshots: r.snapshotsDir, DatabaseRoot: r.layout.DatabaseTarget(r.Environment)}
	req := app.AssessmentRequest{Device: d, Rules: ids, Batch: r.Batch, At: r.decisionTime()}
	err := history.WithAssessment(ctx, cfg, req, review)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, workflow.ErrNoTargets) || errors.Is(err, app.ErrMissingConfiguration) ||
		err != nil && r.Batch != "" && !errors.Is(err, op.ErrArguments) && !errors.Is(err, op.ErrResult) {

		return errMissingEvidence
	}
	return err
}

func (r *assessmentRun) evaluate(ctx context.Context) error {
	d, err := r.readers.member(ctx, r.members, r.Device)
	if err != nil {
		return err
	}
	var ids []assess.RuleID
	if r.Rule != "" {
		id, err := r.resolveRule(ctx)
		if err != nil {
			return err
		}
		ids = []assess.RuleID{id}
	}
	return r.withEngine(ctx, d, ids, func(ctx context.Context, engine *app.App) error {
		return r.evaluateSelected(ctx, d, ids, engine)
	})
}

func (r *assessmentRun) evaluateSelected(ctx context.Context, d device.Device, ids []assess.RuleID, engine *app.App) error {
	// Narrow the bound source before any target or archived peer is read.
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

func (r *assessmentRun) loadReport(ctx context.Context, root, action string) error {
	var err error
	var expected evidence.Digest
	if r.ReportRef != "" {
		r.Report, expected, err = cli.ResolveReportRef(ctx, root, r.ReportRef)
		if err != nil {
			return op.ErrArguments
		}
	}
	verify := func(digest evidence.Digest) error {
		if r.ReportRef != "" && (digest != expected || cli.VerifyReportRef(ctx, root, r.Report, r.ReportRef) != nil) {
			return op.RevisionChanged()
		}
		return nil
	}
	if action == "repair.batch" {
		if err := r.selectRepairs(ctx, root); err != nil {
			return err
		}
		return verify(r.reportDigest)
	}
	if r.Device == "" && (action == "findings" || action == "gaps") {
		if err := r.scanFleet(ctx, root, action); err != nil {
			return err
		}
		return verify(r.reportDigest)
	}
	archive, err := cli.ReadAssessment(ctx, root, r.Report, r.Environment, r.Device, r.members)
	if err != nil {
		return op.ErrArguments
	}
	if err := verify(archive.Digest); err != nil {
		return err
	}
	r.saved, r.partial, r.reportDigest = archive.Report, archive.Partial, archive.Digest
	if action == "finding.recheck" || action == "compare" || action == "sources" {
		history := app.History{Environment: r.Environment, Snapshots: r.snapshotsDir, DatabaseRoot: r.layout.DatabaseTarget(r.Environment), Members: r.members}
		history, err = history.WithNaming(r.cfg)
		if err != nil {
			return metadataError(err)
		}
		if err := history.RestoreTimes(ctx, r.saved.Devices); err != nil {
			return err
		}
	}
	if r.GroupRef != "" && !r.inGroup(&r.saved.Devices[0], r.saved.Checks) {
		return invalidGroup()
	}
	r.current = r.saved
	return nil
}
