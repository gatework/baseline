package cli

import (
	"context"
	"errors"
	"maps"
	"time"

	base "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/backup"
	store "github.com/gatework/netops/v2/store/environment"
)

// ReadPatrol reviews sealed outcomes or replays configuration-only collections
// under one current policy. Replaying never saves or closes an assessment.
func ReadPatrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	r := patrol.Report{Source: "frozen_evaluation"}
	after := q.After
	if operator.DeviceAuthorization(ctx) != nil {
		return r, operator.ErrDenied
	}
	ref := store.CollectionRef{Environment: q.Environment, Module: "baseline"}
	if q.After == "" {
		batches, err := store.ListBatches(ctx, q.Path, ref, 1)
		if err != nil || len(batches) == 0 {
			r.Gaps = []string{"collection_unavailable"}
			return r, ctx.Err()
		}
		after = batches[0].ID
		if batches[0].Failed > 0 {
			r.Gaps = append(r.Gaps, "incomplete_collection")
		}
	}
	data, frozen := assessmentPair(ctx, q, ref, after, &r)
	if r.After == "" {
		r.Before = ""
		r.Source = "unavailable"
		return r, ctx.Err()
	}
	if !frozen[1] {
		r.Source = "current_policy_replay"
	}
	r.Comparable = len(data[0]) > 0 && len(data[1]) > 0 && frozen[0] == frozen[1]
	if frozen[0] != frozen[1] && r.Before != "" {
		r.Gaps = append(r.Gaps, "assessment_basis_changed")
	}
	if !r.Comparable {
		data[0] = nil
	}
	ttl := bootstrap.DefaultConfigTTL
	if q.Profile != nil {
		policy, e := q.Profile.ResolveCollection("baseline", 0)
		if e != nil {
			return r, e
		}
		ttl = policy.ConfigTTL
	}
	summarizePatrol(&r, data[0], data[1], q.Now, ttl)
	return r, ctx.Err()
}

func assessmentPair(ctx context.Context, q patrol.Query, ref store.CollectionRef, after string, r *patrol.Report) ([2][]assess.Observation, [2]bool) {
	var data [2][]assess.Observation
	var frozen [2]bool
	var cfg *base.Config
	for i, id := range []string{q.Before, after} {
		if id == "" {
			continue
		}
		ref.ID = id
		rows, err := store.EvaluatedOutcomes(ctx, q.Path, ref, "", nil)
		switch {
		case errors.Is(err, store.ErrReplayUnavailable):
			if cfg == nil {
				cfg, err = assessmentSettings(ctx, q)
				if err != nil {
					r.Gaps = append(r.Gaps, "policy_unavailable")
					continue
				}
			}
			rows, err = replayPatrol(ctx, q.Path, ref, *cfg, r)
		case err == nil:
			frozen[i] = true
		}
		if err != nil || len(rows) == 0 {
			r.Gaps = append(r.Gaps, "assessment_unavailable")
			continue
		}
		data[i] = rows
		if i == 0 {
			r.Before = id
		} else {
			r.After = id
		}
	}

	return data, frozen
}

func assessmentSettings(ctx context.Context, q patrol.Query) (*base.Config, error) {
	env := maps.Clone(q.Layout.Environ)
	if env == nil {
		env = map[string]string{}
	}
	if q.Profile != nil {
		env["GATEWORK_ENVIRONMENT"] = q.Environment
	}
	cfg, err := base.LoadSettings(ctx, "", env, q.Layout.Home, false)
	if err != nil {
		return nil, err
	}
	if cfg.Environment != "" && cfg.Environment != q.Environment {
		return nil, store.ErrReplayUnavailable
	}
	return &cfg, nil
}

func markAssessmentTimes(r *patrol.Report, b []assess.Observation, now time.Time, ttl time.Duration) {
	r.Checked = len(b)
	for i, row := range b {
		if row.ObservedAt.IsZero() || row.ObservedAt.After(now) || now.Sub(row.ObservedAt) > ttl || row.ObservationID == "" || row.Policy == "" {
			b[i].Status = "unknown"
			r.Gaps = append(r.Gaps, "stale_evidence")
		}

		if row.ObservedAt.After(r.ObservedAt) && !row.ObservedAt.After(now) {
			r.ObservedAt = row.ObservedAt
		}
	}

}

func summarizePatrol(r *patrol.Report, a, b []assess.Observation, now time.Time, ttl time.Duration) {
	markAssessmentTimes(r, b, now, ttl)
	for _, t := range assess.Compare(a, b) {
		t = t.Current(now, ttl)
		if t.Before != nil && t.Before.ObservationID == "" {
			t.State = "incomparable"
		}
		row := t.After
		if row == nil {
			row = t.Before
		}
		status := row.Status
		if t.After == nil || row.Status == "unknown" {
			status = "unknown"
			t.State = "incomparable"
		}
		if status == "pass" && !r.Comparable {
			continue
		}
		summary := "基线证据不足，需复核"
		switch status {
		case "fail":
			summary = "基线检查未通过"
		case "pass":
			if t.State == "resolved" {
				summary = "后次配置检查通过，业务恢复仍需验证"
			} else {
				status = "unknown"
			}
		default:
			status = "unknown"
		}
		if status == "unknown" || r.Comparable && t.State == "incomparable" {
			r.Gaps = append(r.Gaps, "object_incomparable")
		}
		item := patrol.Item{Subject: row.DeviceKey + " / " + row.Subject, Rule: row.Rule, Status: status, Severity: row.Severity, Summary: summary, Change: t.State, Impact: 1, Unit: "对象"}
		if row.ObservationID != "" {
			item.Evidence = []string{row.ObservationID}
		}
		r.Items = append(r.Items, item)
	}
}

func replayPatrol(ctx context.Context, path string, ref store.CollectionRef, cfg base.Config, r *patrol.Report) ([]assess.Observation, error) {
	var out []assess.Observation
	for offset := 0; ; offset += 100 {
		page, err := store.ListMembers(ctx, path, ref, offset, 100)
		if err != nil {
			return nil, err
		}
		for _, member := range page {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			rows, err := assessMember(ctx, path, ref, member.Key, cfg)
			if err != nil || len(rows) == 0 {
				r.Gaps = append(r.Gaps, "member_unassessed")
				continue
			}
			out = append(out, rows...)
		}
		if len(page) < 100 {
			return out, nil
		}
	}
}

func assessMember(ctx context.Context, path string, ref store.CollectionRef, key string, cfg base.Config) ([]assess.Observation, error) {
	m, err := store.PinnedMember(ctx, path, ref, key)
	if err != nil {
		return nil, err
	}
	output, _, gap := base.ConfigurationOutput(replay.Request{Member: m.Member, DeviceKey: key, Ref: ref, Path: path})
	if gap != "" || cfg.DialectConflict(m.Device) {
		return nil, store.ErrReplayUnavailable
	}
	raw := output.Raw
	src := report.Source{Status: backup.StatusAvailable, BatchID: ref.ID, Environment: ref.Environment, Origin: m.Receipt.Source, Identity: m.Receipt.Identity, CapturedAt: output.RecordedAt, Digest: evidence.DigestString(raw), Bytes: int64(len(raw)), Cached: m.Receipt.Source != cache.SourceCollected, Attempt: &cache.Status{Receipt: &m.Receipt}}
	target := workflow.Target{Device: m.Device, Source: src, Read: func(ctx context.Context) (string, report.Source, error) { return raw, src, ctx.Err() }}
	engine, err := base.BuildAssessment(ctx, cfg, target)
	if err != nil {
		return nil, err
	}
	selection, err := engine.Runner.Select(ctx, device.Selector{})
	if err != nil {
		return nil, err
	}
	rep, _, err := engine.Runner.ReviewInputs(ctx, selection, nil)
	if err != nil {
		return nil, err
	}
	if len(rep.Devices) != 1 {
		return nil, store.ErrReplayUnavailable
	}
	rep.Environment, rep.PolicyBasis = ref.Environment, "formal"
	return rep.Outcomes(ref.ID)
}
