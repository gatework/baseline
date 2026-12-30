package cli

import (
	"context"
	"errors"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
)

type issueVerification struct {
	Registrations   []manualProgress      `json:"manual_changes,omitempty"`
	TrackingPartial bool                  `json:"tracking_partial,omitempty"`
	NewRef          string                `json:"evidence_ref,omitempty"`
	Finding         string                `json:"finding_id"`
	State           string                `json:"state"`
	Reason          string                `json:"reason_code,omitempty"`
	Before          remediate.EvidenceRef `json:"before_evidence"`
	After           remediate.EvidenceRef `json:"after_evidence"`
	Service         string                `json:"service_recovery"`
	Review          *runtimeFollowup      `json:"runtime_review,omitempty"`
	proof           handoffProof
}

// Verification is scoped to one exact original deviation. Never infer closure
// from the absence of a row in a later report or from a label match.
func (a *app) verifyIssue(ctx context.Context, o issueOptions, q *issueQuery, r *issueResult) error {
	row := r.Rows[0]
	if !row.Open {
		return usageError("仅能复验原报告中的未结问题")
	}
	h, err := a.reviewHistory(ctx)
	if err != nil {
		return runError(err)
	}
	if h.Members == nil || h.Environment != r.Environment {
		return runError(bootstrap.ErrMissingConfiguration)
	}
	saved := []report.Device{*q.selected}
	if err := h.RestoreTimes(ctx, saved); err != nil {
		return err
	}
	original := saved[0]
	cfg, err := a.inspectionSettings(ctx)
	if err != nil {
		return runError(err)
	}
	if o.batch == "" {
		cfg, err = a.load(ctx)
		if err != nil {
			return runError(err)
		}
		if cfg.Pinned == nil || cfg.Environment != h.Environment || cfg.Pinned.ID != a.snapshotID {
			return runError(errors.New("未找到同一环境的指定快照"))
		}
	}
	req := bootstrap.AssessmentRequest{Device: original.Device, Rules: []assess.RuleID{assess.RuleID(row.Rule)}, Batch: o.batch, At: q.at}
	if err := h.WithAssessment(ctx, cfg, req, func(ctx context.Context, engine *bootstrap.App) error {
		return q.reviewIssue(ctx, r, original, engine)
	}); err != nil {
		return err
	}
	a.issueProgress(ctx, r, original.Device)
	v := r.Verification
	if v.State != "config_resolved" {
		return nil
	}
	// Use the same eligibility, clock and port checks as a shift handoff.
	// Pairing can only suggest an offline review, never attest recovery.
	target := shiftRow{Risk: row.Risk, Observed: v.After.ObservedAt}
	target.planRuntime(v.proof)
	v.Review = target.Review
	if o.runtimeID == "" || v.Review.Operation == "" {
		return nil
	}
	selection := handoffOptions{issueOptions: o, runtime: o.runtimeID}
	s := shiftResult{all: []shiftRow{target}}
	if err := a.prepareRuntime(ctx, selection, h, q.at, &s, map[string]handoffProof{row.Finding: v.proof}); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		v.Review.Status = "blocked"
		v.Review.Window = &bootstrap.RuntimeWindow{Reason: "runtime_unavailable"}
	}
	return nil
}

func (q *issueQuery) reviewIssue(ctx context.Context, r *issueResult, original report.Device, engine *bootstrap.App) error {
	row := r.Rows[0]
	sel, err := device.ParseSelection([]string{"ip=" + original.Device.Mgmt.String()}, nil)
	if err != nil {
		return runError(err)
	}
	targets, err := engine.Runner.Select(ctx, sel)
	if err != nil {
		return runError(err)
	}
	ds := targets.Devices()
	if len(ds) != 1 || cache.DeviceKey(ds[0], ds[0].Labels["view"]) != row.Device {
		return runError(errors.New("新证据与原设备身份不一致"))
	}
	now, models, err := engine.Runner.ReviewInputs(ctx, targets, []assess.RuleID{assess.RuleID(row.Rule)})
	if errors.Is(err, workflow.ErrUnknownCheck) {
		s := original.Source
		before := remediate.EvidenceRef{TimeBasis: s.TimeBasis, CollectionID: s.BatchID, Snapshot: s.Snapshot, ObservedAt: s.CapturedAt, Origin: s.Origin, Identity: s.Identity, Environment: s.Environment}
		r.Verification = &issueVerification{Finding: row.Finding, State: "policy_changed", Reason: "rule_retired", Before: before, Service: "not_verified"}
		return nil
	}
	if err != nil {
		return runError(err)
	}
	if len(now.Devices) != 1 {
		return runError(errors.New("新证据未能唯一定位原设备"))
	}
	receipts, err := remediate.RecheckAt(ctx, original, now.Devices[0], models[original.Device.ID], q.checks, now.Checks, q.at)
	if err != nil {
		return runError(err)
	}
	for _, rec := range receipts {
		obj := issues.ObjectID(r.Environment, row.Device, rec.ObjectKey)
		id := issues.FindingID(obj, rec.Rule, report.Deviation{ObjectKey: rec.ObjectKey, Port: rec.Port, Binding: rec.Binding, Endpoint: rec.Endpoint, Deviation: rec.Deviation})
		if id == row.Finding {
			if r.Verification != nil {
				return usageError("原报告中存在重复复验对象")
			}
			var ref string
			if now.Devices[0].Source.Digest.Valid() {
				ref = issues.EvidenceID(now.Devices[0].Source, row.Device)
			}
			r.Verification = &issueVerification{NewRef: ref, Finding: id, State: rec.State, Reason: rec.Reason, Before: rec.BeforeEvidence, After: rec.AfterEvidence, Service: "not_verified"}
			if rec.State == "config_resolved" {
				var ports reviewPorts
				r.Verification.proof = handoffProof{
					digest:    now.Devices[0].Source.Digest,
					collected: rec.AfterEvidence.CollectionID != "",
					port:      ports.lookup(models[original.Device.ID], rec.Port, string(rec.Rule)),
				}
			}
		}
	}
	if r.Verification == nil {
		return usageError("原问题缺少可核验的对象依据")
	}
	return ctx.Err()
}
