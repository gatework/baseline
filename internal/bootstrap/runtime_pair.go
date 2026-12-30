package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/store/environment"
)

// RuntimeTarget binds a requested dimension to the configuration just
// verified. Several ports normally share one physical runtime sample.
type RuntimeTarget struct {
	Key        string
	Dimension  evidence.Dimension
	ObservedAt time.Time
	Digest     evidence.Digest
}

// RuntimeSelection only accepts explicit collection IDs. A configuration
// snapshot has no collection identity and cannot be used as a pin.
type RuntimeSelection struct {
	Configuration, Runtime string
	At                     time.Time
	Layout                 nboot.Env
}

// RuntimeWindow establishes eligibility for offline replay. Only the
// cross-module inspector can decode the sample and compare its facts.
type RuntimeWindow struct {
	First    time.Time `json:"first_observed_at,omitzero"`
	Last     time.Time `json:"last_observed_at,omitzero"`
	Evidence []string  `json:"observation_ids,omitempty"`
	Reason   string    `json:"reason,omitempty"`
}

// RuntimePairs validates exact members and command receipts within a single
// stable read. A late import never substitutes for a missing or failed member.
func (h History) RuntimePairs(ctx context.Context, sel RuntimeSelection, targets []RuntimeTarget) (map[RuntimeTarget]RuntimeWindow, error) {
	profile, err := sel.Layout.ReadEnvironment(ctx, h.Environment, "")
	if err != nil {
		return nil, err
	}
	if profile == nil || profile.Name != h.Environment || sel.Configuration == "" || sel.Runtime == "" || sel.At.IsZero() {
		return nil, ErrMissingConfiguration
	}
	path, err := environment.Path(h.DatabaseRoot, h.Environment)
	if err != nil {
		return nil, err
	}
	windows := make(map[RuntimeTarget]RuntimeWindow, len(targets))
	ctx = environment.WithPrivateEnvironment(ctx, h.Environment)
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		for _, target := range targets {
			if _, done := windows[target]; done {
				continue
			}
			sample, err := h.pair(ctx, db, sel, target, path)
			if errors.Is(err, environment.ErrReplayUnavailable) || errors.Is(err, environment.ErrUnattestedCommand) {
				sample = RuntimeWindow{Reason: "member_unavailable"}
			} else if err != nil {
				return err
			}
			if sample.Reason == "" {
				sample.Reason = target.windowReason(profile, sel.At, sample)
			}
			windows[target] = sample
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	for _, owner := range []string{Name, "swtele"} {
		sel.Layout.App = owner
		boundaries, err := environment.ReadBoundaries(ctx, sel.Layout.ChangeRoot(h.Environment))
		if err != nil {
			return nil, err
		}
		for target, sample := range windows {
			// Eligible samples start no earlier than the recheck. Either
			// producer's boundary can invalidate the earlier observation.
			if sample.Reason == "" {
				sample.Reason = boundaries.Reason(target.Key, target.ObservedAt)
				windows[target] = sample
			}
		}
	}
	return windows, ctx.Err()
}

func (h History) pair(ctx context.Context, db *sql.DB, sel RuntimeSelection, target RuntimeTarget, path string) (RuntimeWindow, error) {
	ref := environment.CollectionRef{Environment: h.Environment, Module: Name, ID: sel.Configuration}
	cfg, err := environment.PinnedMemberInView(ctx, db, ref, target.Key)
	if err != nil {
		return RuntimeWindow{}, err
	}
	_, src, err := collectionConfiguration(cfg.Member, ref, path, target.Key)
	if err != nil && !errors.Is(err, ErrMissingConfiguration) {
		return RuntimeWindow{}, err
	}
	if !h.MatchesScope(cfg.Device) || !src.VerifiedForClosureAt(sel.At) || !target.ObservedAt.Equal(src.CapturedAt) || target.Digest != src.Digest {
		return RuntimeWindow{Reason: "configuration_changed"}, nil
	}
	ref.Module, ref.ID = "swtele", sel.Runtime
	m, err := environment.PinnedMemberInView(ctx, db, ref, target.Key)
	if err != nil {
		return RuntimeWindow{}, err
	}
	r := m.Receipt
	if !h.MatchesScope(m.Device) || r.DeviceKey() != target.Key || r.Identity != cache.IdentityMatched || r.IdentityConflict() {
		return RuntimeWindow{Reason: "identity_unverified"}, nil
	}
	if !r.Stored || r.Source != cache.SourceCollected || r.Failure != "" || r.StorageFailure != "" || r.CloseFailure != "" {
		return RuntimeWindow{Reason: "member_incomplete"}, nil
	}
	req := replay.Request{Ref: ref, DeviceKey: target.Key, Member: m.Member}
	return inspectWindow(req, target.Dimension), nil
}

func inspectWindow(req replay.Request, dim evidence.Dimension) RuntimeWindow {
	var commands []string
	var session string
	for _, d := range req.Member.Receipt.Dimensions {
		if d.Dimension != dim {
			continue
		}
		if len(commands) != 0 || !d.Status.Complete() || d.Source != cache.SourceCollected || d.Identity != cache.IdentityMatched || len(d.Commands) == 0 ||
			!d.ObservedAt.Equal(cache.SummarizeCommands(dim, d.Commands).ObservedAt) {
			return RuntimeWindow{Reason: "dimension_incomplete"}
		}
		for _, p := range d.Commands {
			if p.Identity != cache.IdentityMatched || p.Source != cache.SourceCollected || p.Failure != "" || p.CollectionID == "" || session != "" && session != p.CollectionID {
				return RuntimeWindow{Reason: "independent_observation_required"}
			}
			session = p.CollectionID
			commands = append(commands, p.Command)
		}
	}
	if len(commands) == 0 {
		return RuntimeWindow{Reason: "dimension_unavailable"}
	}
	raw, ids, gaps := req.Select(commands)
	if len(gaps) > 0 || len(ids) != len(commands) {
		return RuntimeWindow{Reason: "receipt_unverified"}
	}
	w := RuntimeWindow{Evidence: ids}
	for _, out := range raw.Outputs {
		if w.First.IsZero() || out.RecordedAt.Before(w.First) {
			w.First = out.RecordedAt
		}
		if out.RecordedAt.After(w.Last) {
			w.Last = out.RecordedAt
		}
	}
	return w
}

func (t RuntimeTarget) windowReason(profile *nboot.Environment, at time.Time, w RuntimeWindow) string {
	ttl := profile.RuntimeTTL
	switch t.Dimension {
	case "access_sessions":
		ttl = profile.FastAge()
	case "interfaces", "ntp":
	default:
		return "dimension_unavailable"
	}
	switch {
	case t.ObservedAt.IsZero() || w.First.IsZero() || w.Last.Before(w.First) || w.Last.After(at):
		return "time_unverified"
	case w.First.Before(t.ObservedAt):
		return "before_recheck"
	case w.Last.Sub(t.ObservedAt) > 5*time.Minute:
		return "observation_time_skew"
	case profile.ConfigTTL <= 0 || ttl <= 0 || at.Sub(t.ObservedAt) > profile.ConfigTTL || at.Sub(w.First) > ttl:
		return "stale_evidence"
	default:
		return ""
	}
}
