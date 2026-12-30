package cli

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/gatework/baseline/check"
	base "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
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
	summarizePatrol(&r, data[0], data[1], q, ttl)
	return r, ctx.Err()
}

type patrolPair struct {
	rows          [2][]assess.Observation
	frozen        [2]bool
	before, after string
	gaps          []string
}

func assessmentPair(ctx context.Context, q patrol.Query, ref store.CollectionRef, after string, r *patrol.Report) ([2][]assess.Observation, [2]bool) {
	// The outer generation guard also covers the batch-local reads made by
	// ReplayCollection. A concurrent publication invalidates both projections.
	ctx = store.WithPrivateEnvironment(ctx, q.Environment)
	for range 2 {
		var pair patrolPair
		err := store.Read(ctx, q.Path, func(db *sql.DB) error {
			return pair.load(ctx, db, q, ref, after)
		})
		if errors.Is(err, store.ErrGenerationChanged) {
			continue
		}
		if err != nil {
			r.Gaps = append(r.Gaps, "assessment_unavailable")
			return [2][]assess.Observation{}, [2]bool{}
		}
		r.Before, r.After = pair.before, pair.after
		r.Gaps = append(r.Gaps, pair.gaps...)
		return pair.rows, pair.frozen
	}
	r.Gaps = append(r.Gaps, "generation_changed")
	return [2][]assess.Observation{}, [2]bool{}
}

func (pair *patrolPair) load(ctx context.Context, db *sql.DB, q patrol.Query, ref store.CollectionRef, after string) error {
	settings := sync.OnceValues(func() (*base.Config, error) { return assessmentSettings(ctx, q) })
	for i, id := range []string{q.Before, after} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id == "" {
			continue
		}
		ref.ID = id
		rows, err := store.EvaluatedOutcomesInView(ctx, db, ref, "", nil)
		switch {
		case errors.Is(err, store.ErrReplayUnavailable):
			cfg, cfgErr := settings()
			if cfgErr != nil {
				pair.gaps = append(pair.gaps, "policy_unavailable")
				continue
			}
			rows, err = pair.replay(ctx, q, *cfg, id)
		case err == nil:
			pair.frozen[i] = true
		}
		if errors.Is(err, store.ErrGenerationChanged) {
			return err
		}
		if err != nil || len(rows) == 0 {
			pair.gaps = append(pair.gaps, "assessment_unavailable")
			continue
		}
		pair.rows[i] = rows
		if i == 0 {
			pair.before = id
		} else {
			pair.after = id
		}
	}
	return ctx.Err()
}

func (pair *patrolPair) replay(ctx context.Context, q patrol.Query, cfg base.Config, id string) ([]assess.Observation, error) {
	rep, err := base.ReplayCollection(ctx, cfg, q.Path, id, q.Now)
	if err != nil {
		return nil, err
	}
	for j := range rep.Devices {
		if rep.Devices[j].Error != "" {
			pair.gaps = append(pair.gaps, "member_unassessed")
			break
		}
	}
	return rep.OutcomesAt(id, q.Now)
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
	cfg.Environment = q.Environment
	return &cfg, nil
}

// A decision and its comparability are separate. Waived and excluded objects
// belong in the denominator without prompting unnecessary evidence collection.
func excludedDecision(status string) bool {
	v := report.Status(status)
	return v == report.StatusDisabled || v == report.StatusNotApplicable || v == report.StatusWaived || v == report.StatusUnsupported
}

func observationGap(row assess.Observation, now time.Time, ttl time.Duration) string {
	switch {
	case row.ObservationID == "":
		return "missing_observation"
	case row.ObservedAt.IsZero() || now.IsZero() || ttl <= 0:
		return "missing_freshness"
	case row.ObservedAt.After(now):
		return "future_evidence"
	case now.Sub(row.ObservedAt) > ttl:
		return "stale_evidence"
	case row.Policy == "" && !check.SensitiveParam(row.Rule, "forbidden"):
		return "missing_policy"
	}
	return ""
}

func summarizePatrol(r *patrol.Report, a, b []assess.Observation, q patrol.Query, ttl time.Duration) {
	r.Checked = len(b)
	r.CheckCounts = make(map[string]int)
	for _, row := range b {
		r.CheckCounts[row.Status]++
		if row.ObservedAt.After(r.ObservedAt) && !row.ObservedAt.After(q.Now) {
			r.ObservedAt = row.ObservedAt
		}
	}
	// Compare omits unchanged passes. They still require fresh evidence.
	eligible := 0
	for _, row := range b {
		if excludedDecision(row.Status) {
			continue
		}
		eligible++
		if row.Status == "pass" {
			if gap := observationGap(row, q.Now, ttl); gap != "" {
				r.Gaps = append(r.Gaps, gap)
			}
		}
	}
	if len(b) > 0 && eligible == 0 {
		r.Gaps = append(r.Gaps, "no_applicable_checks")
	}
	for _, t := range assess.Compare(a, b) {
		appendTransition(r, t.Current(q.Now, ttl), q, ttl)
	}
}

func coverageOnly(t assess.Transition, row assess.Observation, gap string) bool {
	if t.Reason == "duplicate_outcome" || t.Before != nil && t.Before.Status == "fail" {
		return false
	}
	if excludedDecision(row.Status) {
		return true
	}
	// Two masked passes require no action. Never infer equivalence or
	// suppress an invalid observation in the current batch.
	return gap == "" && t.After != nil && row.Policy == "" && row.Status == "pass" && t.Before != nil && t.Before.Status == "pass"
}

func appendTransition(r *patrol.Report, t assess.Transition, q patrol.Query, ttl time.Duration) {
	row := t.After
	if row == nil {
		row = t.Before
	}
	gap := observationGap(*row, q.Now, ttl)
	if coverageOnly(t, *row, gap) {
		return
	}
	if t.Reason != "duplicate_outcome" && t.Before != nil && t.Before.ObservationID == "" {
		t.State, t.Reason = "incomparable", "missing_observation"
	}
	status, summary := row.Status, "基线证据不足，需复核"
	switch {
	case t.After == nil:
		status, summary = "unknown", "本轮未观测到原对象，不能确认整改"
	case t.Reason == "duplicate_outcome" || row.DeviceKey == "" || row.Rule == "" || row.Subject == "":
		status, summary = "unknown", "检查对象重复或身份不完整，请核对原批次"
	case excludedDecision(row.Status):
		status, t.State, t.Reason = "unknown", "incomparable", row.Status
		summary = "上次违规，本次" + report.Status(row.Status).Chinese() + "，原问题仍待复核"
	case gap != "":
		status, t.State, t.Reason = "unknown", "incomparable", gap
		r.Gaps = append(r.Gaps, gap)
	case status == "fail":
		summary = "基线检查未通过"
		// A masked policy cannot establish equivalence across runs. The
		// current decision is still valid, but cannot authorize a drill-down.
		if row.Policy == "" {
			t.State, t.Reason = "incomparable", "masked_policy"
			summary = "本次检查未通过，敏感参数已遮蔽，无法比较历史变化"
		}
	case status == "pass" && !r.Comparable:
		return
	case status == "pass" && t.State == "resolved":
		summary = "后次配置检查通过，原偏差及业务恢复仍需独立复验"
	case status == "pass":
		status, summary = "unknown", "本次通过，无法确认历史整改"
		if row.Policy == "" {
			t.Reason = "masked_policy"
		}
	case status == "error" || status == "incomplete":
		t.Reason, status = status, "unknown"
		summary = report.Status(row.Status).Chinese() + "，请核对原批次配置和解析记录"
	default:
		status = "unknown"
	}
	if status == "unknown" || r.Comparable && t.State == "incomparable" {
		r.Gaps = append(r.Gaps, "object_incomparable")
	}
	item := transitionItem(r, t, q, row, status, summary)
	r.Items = append(r.Items, item)
}

func transitionItem(r *patrol.Report, t assess.Transition, q patrol.Query, row *assess.Observation, status, summary string) patrol.Item {
	item := patrol.Item{DeviceKey: row.DeviceKey, ObjectKey: report.ObjectID(q.Environment, row.DeviceKey, row.Subject),
		CheckStatus: row.Status, Reason: t.Reason, Subject: row.DeviceKey + " / " + row.Subject, Rule: row.Rule,
		Status: status, Severity: row.Severity, Summary: summary, Change: t.State, Impact: 1, Unit: "对象"}
	if t.Before != nil && t.After != nil && t.Before.Status == "fail" && excludedDecision(row.Status) && t.Before.ObservationID != "" {
		item.Evidence = append(item.Evidence, t.Before.ObservationID)
	}
	if row.ObservationID != "" {
		item.Evidence = append(item.Evidence, row.ObservationID)
	}
	public, err := base.ExportedRule(row.Rule)
	if q.Assistant {
		item.Subject = item.ObjectKey
		item.Rule = public
		if err != nil {
			item.Rule = "custom"
		}
	}
	if status == "fail" && err == nil && t.Reason != "duplicate_outcome" {
		item.PatrolRef = report.PatrolRef(q.Environment, r.After, *row)
		if item.PatrolRef != "" {
			item.Rule = public
			item.Next = "baseline.findings"
		}
	}
	return item
}
