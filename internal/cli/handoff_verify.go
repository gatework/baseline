package cli

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

type handoffProof struct {
	digest                  evidence.Digest
	port                    string
	collected               bool
	State, Reason, Evidence string
	ObservedAt              time.Time
}

// verifyHandoff consumes only the caller's inventory-bound original rows after
// restoreTimes. A report comparison alone cannot certify a correction.
func (a *app) verifyHandoff(ctx context.Context, env, batch string, at time.Time, original report.Report, after map[string]time.Time) (map[string]handoffProof, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if env == "" || original.Environment != env || (batch == "") == (a.snapshotID == "") || a.read.Live {
		return nil, usageError("交接复验需要同一环境的一份固定快照或采集批次")
	}
	ids, declared, err := a.recheckRules(ctx, original)
	if err != nil {
		return nil, err
	}
	review := handoffReview{
		env: env, at: at, after: after, original: original,
		ids: ids, declared: declared, proofs: make(map[string]handoffProof),
	}
	if batch != "" {
		err = a.withHandoffBatch(ctx, env, batch, at, review.run)
	} else {
		err = a.withHandoffSnapshot(ctx, env, at, review.run)
	}
	if cause := ctx.Err(); cause != nil {
		return nil, cause
	}
	if err != nil {
		return nil, err
	}
	return review.proofs, nil
}

type handoffRun func(context.Context, *bootstrap.App) error

func (a *app) withHandoffSnapshot(ctx context.Context, env string, at time.Time, run handoffRun) error {
	cfg, err := a.inspectionSettings(ctx)
	if err != nil {
		return err
	}
	dir, bound, inv, err := a.snapshotInventory(ctx)
	if err != nil {
		return err
	}
	if inv == nil || bound != env {
		return errors.New("未找到同一环境的指定快照")
	}
	h := bootstrap.History{Environment: env, Snapshots: dir, Members: inv}
	engine, err := h.BuildHandoffSnapshot(ctx, cfg, a.snapshotID, at)
	if err != nil {
		return err
	}
	return run(ctx, engine)
}

func (a *app) withHandoffBatch(ctx context.Context, env, batch string, at time.Time, run handoffRun) error {
	cfg, err := a.inspectionSettings(ctx)
	if err != nil {
		return err
	}
	_, bound, inv, err := a.snapshotInventory(ctx)
	if err != nil {
		return err
	}
	if inv == nil || bound != env {
		return bootstrap.ErrMissingConfiguration
	}
	cfg.Environment = env
	return bootstrap.WithCollectionAssessment(ctx, cfg, a.runtimeEnv().DatabaseTarget(env), batch, inv, at, run)
}

type handoffReview struct {
	env      string
	at       time.Time
	after    map[string]time.Time
	original report.Report
	ids      []assess.RuleID
	declared []report.Check
	proofs   map[string]handoffProof
}

func (v *handoffReview) run(ctx context.Context, engine *bootstrap.App) error {
	byKey := make(map[string]int, len(v.original.Devices))
	for i, d := range v.original.Devices {
		key := shiftDeviceKey(d.Device)
		if _, exists := byKey[key]; exists {
			return errors.New(errReport)
		}
		byKey[key] = i
	}
	// ReviewEach calls the visitor concurrently, once per selected device.
	// Per-device slots avoid locking or retaining parsed configuration models.
	slots := make([]map[string]handoffProof, len(v.original.Devices))
	visit := func(now report.Device, p *baseline.Posture, checks []report.Check) error {
		if now.Source.Reason == "integrity_mismatch" || now.Source.Reason == "file_missing" {
			return backup.ErrIntegrity
		}
		key := shiftDeviceKey(now.Device)
		i, found := byKey[key]
		if !found {
			return errors.New(errReport)
		}
		proofs, err := v.project(ctx, key, v.original.Devices[i], now, p, checks)
		slots[i] = proofs
		return err
	}
	if len(v.ids) > 0 && len(byKey) > 0 {
		sel, err := handoffSelection(ctx, engine, byKey)
		if err == nil {
			if err := engine.Runner.ReviewEach(ctx, sel, v.ids, visit); err != nil {
				return err
			}
		} else if !errors.Is(err, workflow.ErrNoTargets) {
			return err
		}
	}
	for key, i := range byKey {
		proofs := slots[i]
		if proofs == nil {
			var err error
			proofs, err = v.project(ctx, key, v.original.Devices[i], report.Device{}, nil, v.declared)
			if err != nil {
				return err
			}
		}
		for id, proof := range proofs {
			if _, exists := v.proofs[id]; exists {
				return errors.New(errReport)
			}
			v.proofs[id] = proof
		}
	}
	return ctx.Err()
}

// Intersect the original scope with immutable evidence while retaining peer
// context and letting absent members receive individual unresolved receipts.
func handoffSelection(ctx context.Context, engine *bootstrap.App, keys map[string]int) (workflow.Selection, error) {
	all, err := engine.Runner.Select(ctx, device.Selector{})
	if err != nil {
		return workflow.Selection{}, err
	}
	selected := make([]report.Device, 0, len(keys))
	for _, d := range all.Devices() {
		if _, found := keys[shiftDeviceKey(d)]; found {
			selected = append(selected, report.Device{Device: d})
		}
	}
	return all.Reviewed(selected, device.Selector{})
}

func (v *handoffReview) project(ctx context.Context, key string, old, now report.Device, model *baseline.Posture, checks []report.Check) (map[string]handoffProof, error) {
	rows, err := remediate.RecheckAt(ctx, old, now, model, v.original.Checks, checks, v.at)
	if err != nil {
		return nil, err
	}
	proofs := make(map[string]handoffProof, len(rows))
	var ports reviewPorts
	for _, row := range rows {
		obj := issues.ObjectID(v.env, key, row.ObjectKey)
		id := issues.FindingID(obj, row.Rule, report.Deviation{
			ObjectKey: row.ObjectKey, Port: row.Port, Binding: row.Binding,
			Endpoint: row.Endpoint, Deviation: row.Deviation,
		})
		if _, ok := proofs[id]; ok {
			return nil, errors.New(errReport)
		}
		proof := handoffProof{State: row.State, Reason: row.Reason}
		if now.Source.Digest.Valid() && row.Reason != "device_mismatch" {
			proof.Evidence = issues.EvidenceID(now.Source, key)
			proof.ObservedAt = now.Source.CapturedAt
			proof.digest = now.Source.Digest
			proof.collected = now.Source.BatchID != ""
			if row.State == "config_resolved" && row.Port != "" {
				proof.port = ports.lookup(model, row.Port, string(row.Rule))
			}
			if proof.ObservedAt.Before(v.after[key]) && row.State != "policy_changed" {
				proof.State, proof.Reason = "insufficient_evidence", "before_after_report"
			}
		}
		proofs[id] = proof
	}
	return proofs, nil
}
