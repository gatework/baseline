package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"slices"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/baseline/remediate"
)

// ClockInspector is provided by the unified CLI only. It decodes two pinned
// members, never a user-provided verdict, new capture or "current" query.
type ClockInspector func(ctx context.Context, config, runtime replay.Request) (syncState, comparison, gap string, err error)

// ClockReview binds the selected member to the completed deployment readback.
type ClockReview struct {
	Device     remediate.DevicePlan
	VerifiedAt time.Time
	Observed   evidence.Digest
	Aliases    map[string]string
	Inspect    ClockInspector
}

// ClockPins identify the exact collection pair a user can review.
type ClockPins struct {
	Configuration string `json:"configuration_id"`
	Runtime       string `json:"runtime_id"`
}

// ClockEvidence preserves the raw observation identity separately from the
// normalized configuration fingerprint in the deployment report.
type ClockEvidence struct {
	ClockPins
	ConfigObservation string          `json:"configuration_observation"`
	ConfigAt          time.Time       `json:"configuration_at"`
	ConfigDigest      evidence.Digest `json:"configuration_sha256"`
	Window            RuntimeWindow   `json:"runtime_window"`
	Sync              string          `json:"sync_observation"`
	Source            string          `json:"source_comparison"`
}

// ClockResult contains no server addresses, credentials or raw output.
type ClockResult struct {
	Evidence   *ClockEvidence `json:"evidence,omitempty"`
	Candidates []ClockPins    `json:"candidates,omitempty"`
	Reason     string         `json:"reason_code,omitempty"`
}

// CheckClock uses a single generation for both discovery and inspection.
// Uniqueness is decided before decoding the verdict, so a failed observation
// cannot be discarded in favor of a more convenient successful observation.
func (h History) CheckClock(ctx context.Context, sel RuntimeSelection, q ClockReview) (ClockResult, error) {
	if q.Inspect == nil || q.VerifiedAt.IsZero() || !q.Observed.Valid() || !h.MatchesScope(q.Device.Device) ||
		(sel.Configuration == "") != (sel.Runtime == "") || !sel.At.After(q.VerifiedAt) {
		return ClockResult{Reason: "receipt_unverified"}, ctx.Err()
	}
	profile, err := sel.Layout.ReadEnvironment(ctx, h.Environment, "")
	if err != nil {
		return ClockResult{}, err
	}
	if profile == nil || profile.Name != h.Environment {
		return ClockResult{}, ErrMissingConfiguration
	}
	path, err := environment.Path(h.DatabaseRoot, h.Environment)
	if err != nil {
		return ClockResult{}, err
	}
	ctx = environment.WithPrivateEnvironment(ctx, h.Environment)
	var result ClockResult
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		reader := clockReader{History: h, db: db, review: q, sel: sel, profile: profile, key: sourceKey(q.Device.Device)}
		var e error
		result, e = reader.check(ctx)
		return e
	})
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, environment.ErrReplayUnavailable) || errors.Is(err, environment.ErrUnattestedCommand) {
		return ClockResult{Reason: "member_unavailable"}, ctx.Err()
	}
	if err != nil {
		return ClockResult{}, err
	}
	return result, nil
}

type clockReader struct {
	History
	db      *sql.DB
	review  ClockReview
	sel     RuntimeSelection
	profile *nboot.Environment
	key     string
}

func (r clockReader) ids(ctx context.Context, module, pin string) ([]string, bool, error) {
	if pin != "" {
		return []string{pin}, false, nil
	}
	sel, err := device.ParseSelector(r.review.Device.Device.Mgmt.String())
	if err != nil {
		return nil, false, err
	}
	from := r.review.VerifiedAt
	ttl := r.profile.RuntimeTTL
	if module == Name {
		ttl = r.profile.ConfigTTL
	}
	if cutoff := r.sel.At.Add(-ttl); cutoff.After(from) {
		from = cutoff
	}
	runs, more, err := environment.SelectRuns(ctx, r.db, module, sel, from, r.sel.At.Add(time.Nanosecond), 100)
	if err != nil || more {
		return nil, more, err
	}
	ids := make([]string, 0, len(runs))
	for _, run := range runs {
		ids = append(ids, run.ID)
	}
	return ids, false, nil
}

func clockMember(ctx context.Context, db *sql.DB, ref environment.CollectionRef, key string) (replay.Request, string, error) {
	m, err := environment.PinnedMemberInView(ctx, db, ref, key)
	if errors.Is(err, environment.ErrReplayUnavailable) || errors.Is(err, environment.ErrUnattestedCommand) {
		return replay.Request{}, "member_unavailable", nil
	}
	if err != nil {
		return replay.Request{}, "", err
	}
	receipt := m.Receipt
	if sourceKey(m.Device) != key || receipt.DeviceKey() != key || receipt.Identity != cache.IdentityMatched || receipt.IdentityConflict() {
		return replay.Request{}, "identity_unverified", nil
	}
	if !receipt.Stored || receipt.Source != cache.SourceCollected || receipt.Failure != "" || receipt.StorageFailure != "" || receipt.CloseFailure != "" {
		return replay.Request{}, "member_incomplete", nil
	}
	return replay.Request{Ref: ref, DeviceKey: key, Member: m.Member}, "", nil
}

func (r clockReader) member(ctx context.Context, module, id string) (replay.Request, string, error) {
	req, gap, err := clockMember(ctx, r.db, environment.CollectionRef{Environment: r.Environment, Module: module, ID: id}, r.key)
	if err == nil && gap == "" && !r.MatchesScope(req.Member.Device) {
		gap = "identity_unverified"
	}
	return req, gap, err
}

func (r clockReader) configuration(ctx context.Context, req replay.Request) (ClockEvidence, string) {
	output, id, gap := ConfigurationOutput(req)
	if gap != "" {
		return ClockEvidence{}, gap
	}
	if !output.RecordedAt.After(r.review.VerifiedAt) {
		return ClockEvidence{}, "before_verification"
	}
	if output.Identity != cache.IdentityMatched || output.CollectionID == "" {
		return ClockEvidence{}, "identity_unverified"
	}
	raw := evidence.DigestString(output.Raw)
	observed := raw
	if r.review.Device.StateDigest != "" {
		sum, err := ReadbackFingerprint(ctx, r.review.Device.Device, output.Raw, r.review.Aliases)
		if err != nil {
			return ClockEvidence{}, "configuration_unverified"
		}
		observed = sum
	}
	if observed != r.review.Observed {
		return ClockEvidence{}, "configuration_changed"
	}
	return ClockEvidence{Configuration: req.Ref.ID, ConfigAt: output.RecordedAt, ConfigDigest: raw, ConfigObservation: id}, ""
}

func (r clockReader) check(ctx context.Context) (ClockResult, error) {
	// A matching configuration cannot renew pre-change service or save
	// verification. Check the shared prerequisite before either selection path.
	if gap, err := ClockBoundary(ctx, r.sel.Layout, r.Environment, r.key, r.review.VerifiedAt); err != nil || gap != "" {
		return ClockResult{Reason: "verification_incomplete"}, err
	}
	cfgs, more, err := r.ids(ctx, Name, r.sel.Configuration)
	if err != nil || more {
		return ClockResult{Reason: "selection_incomplete"}, err
	}
	runs, more, err := r.ids(ctx, "swtele", r.sel.Runtime)
	if err != nil || more {
		return ClockResult{Reason: "selection_incomplete"}, err
	}
	configurations, reason, err := r.configurations(ctx, cfgs)
	if err != nil || len(configurations) == 0 {
		return ClockResult{Reason: reason}, err
	}
	return r.pairs(ctx, configurations, runs)
}

func (r clockReader) configurations(ctx context.Context, cfgs []string) ([]ClockEvidence, string, error) {
	configurations := make([]ClockEvidence, 0, len(cfgs))
	reason := "configuration_missing"
	for _, id := range cfgs {
		req, gap, err := r.member(ctx, Name, id)
		if err != nil {
			return nil, "", err
		}
		if gap != "" {
			reason = gap
			continue
		}
		cfg, gap := r.configuration(ctx, req)
		if gap != "" {
			reason = gap
			continue
		}
		configurations = append(configurations, cfg)
	}
	return configurations, reason, ctx.Err()
}

func (r clockReader) pairs(ctx context.Context, configurations []ClockEvidence, runs []string) (ClockResult, error) {
	var selected ClockEvidence
	var candidates []ClockPins
	reason := "runtime_missing"
	for _, id := range runs {
		req, gap, err := r.member(ctx, "swtele", id)
		if err != nil {
			return ClockResult{}, err
		}
		if gap != "" {
			reason = gap
			continue
		}
		w := inspectWindow(req, "ntp")
		if w.Reason != "" {
			reason = w.Reason
			continue
		}
		for _, cfg := range configurations {
			target := RuntimeTarget{Dimension: "ntp", ObservedAt: cfg.ConfigAt}
			if gap = target.windowReason(r.profile, r.sel.At, w); gap != "" {
				reason = gap
				continue
			}
			cfg.Runtime, cfg.Window = id, w
			candidates = append(candidates, cfg.ClockPins)
			selected = cfg
			if len(candidates) == 20 {
				return ClockResult{Candidates: candidates, Reason: "multiple_pairs"}, nil
			}
		}
	}
	switch len(candidates) {
	case 0:
		return ClockResult{Reason: reason}, ctx.Err()
	case 1:
		return r.decode(ctx, selected)
	default:
		return ClockResult{Candidates: candidates, Reason: "multiple_pairs"}, nil
	}
}

func (r clockReader) decode(ctx context.Context, v ClockEvidence) (ClockResult, error) {
	cfg, gap, err := r.member(ctx, Name, v.Configuration)
	if gap != "" || err != nil {
		return ClockResult{Reason: gap}, err
	}
	run, gap, err := r.member(ctx, "swtele", v.Runtime)
	if gap != "" || err != nil {
		return ClockResult{Reason: gap}, err
	}
	v.Sync, v.Source, gap, err = r.review.Inspect(ctx, cfg, run)
	if err != nil {
		return ClockResult{}, err
	}
	switch {
	case gap != "":
	case v.Sync != "synchronized":
		gap = "clock_not_synchronized"
	case v.Source != "matched":
		gap = "clock_source_unverified"
	}
	return ClockResult{Evidence: &v, Reason: gap}, ctx.Err()
}

// ClockBoundary checks both producers from the original verification, before
// the paired configuration and clock captures.
func ClockBoundary(ctx context.Context, layout nboot.Env, env, key string, verifiedAt time.Time) (string, error) {
	for _, owner := range []string{Name, "swtele"} {
		layout.App = owner
		fences, err := environment.ReadBoundaries(ctx, layout.ChangeRoot(env))
		if err != nil {
			return "", err
		}
		if reason := fences.Reason(key, verifiedAt); reason != "" {
			return reason, nil
		}
	}
	return "", ctx.Err()
}

// ClockHoldKind binds the independent retention references to the receipt.
const ClockHoldKind = "baseline-clock"

// CheckSources verifies the immutable receipt against both retained originals.
// Age was evaluated at acceptance. A historical acceptance does not claim that
// the clock is still synchronized now.
func (v ClockEvidence) CheckSources(ctx context.Context, layout nboot.Env, env, key string, receipt evidence.Digest) error {
	path, err := environment.Path(layout.DatabaseTarget(env), env)
	if err != nil {
		return err
	}
	if !receipt.Valid() || v.Configuration == v.Runtime {
		return ErrMissingConfiguration
	}
	filter := environment.Hold{Kind: ClockHoldKind, Owner: string(receipt)}
	holds, more, err := environment.ListHolds(ctx, path, env, filter, 2, 0)
	if err != nil {
		return err
	}
	if more || len(holds) != 2 || holds[0].CollectionID != min(v.Configuration, v.Runtime) || holds[1].CollectionID != max(v.Configuration, v.Runtime) {
		return ErrMissingConfiguration
	}
	ctx = environment.WithPrivateEnvironment(ctx, env)
	return environment.Read(ctx, path, func(db *sql.DB) error {
		cfg, gap, err := clockMember(ctx, db, environment.CollectionRef{Environment: env, Module: Name, ID: v.Configuration}, key)
		if err != nil || gap != "" {
			return ErrMissingConfiguration
		}
		output, id, gap := ConfigurationOutput(cfg)
		if gap != "" || id != v.ConfigObservation || !output.RecordedAt.Equal(v.ConfigAt) || evidence.DigestString(output.Raw) != v.ConfigDigest {
			return ErrMissingConfiguration
		}
		run, gap, err := clockMember(ctx, db, environment.CollectionRef{Environment: env, Module: "swtele", ID: v.Runtime}, key)
		if err != nil || gap != "" {
			return ErrMissingConfiguration
		}
		w := inspectWindow(run, "ntp")
		if w.Reason != "" || !w.First.Equal(v.Window.First) || !w.Last.Equal(v.Window.Last) || !slices.Equal(w.Evidence, v.Window.Evidence) {
			return ErrMissingConfiguration
		}
		return ctx.Err()
	})
}
