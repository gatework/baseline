package operator

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/baseline"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
)

const maxClockLines = 64

// ClockObservation describes NTP configuration, never synchronization.
// Counts include all declared associations. Lines lists up to 64 association
// lines in configuration order. EnabledLine is zero for implicit state.
type ClockObservation struct {
	Enabled        bool      `json:"enabled"`
	EnabledLine    int       `json:"enabled_line,omitempty"`
	Servers        int       `json:"servers"`
	Peers          int       `json:"peers"`
	Lines          []int     `json:"lines"`
	LinesTruncated bool      `json:"lines_truncated,omitempty"`
	ObservationID  string    `json:"observation_id"`
	ObservedAt     time.Time `json:"observed_at"`

	sources    map[evidence.Digest]struct{}
	unresolved bool
}

// MatchSource compares an observed synchronization address with unscoped
// numeric sources, without resolving names. A negative result is conclusive
// only with at least one source and no unresolved names or VRFs. The private
// address index is available only on a fresh InspectClock result.
func (c ClockObservation) MatchSource(addr netip.Addr) (matched, conclusive bool) {
	key, ok := clockSourceKey(addr)
	if !ok || len(c.sources) == 0 {
		return false, false
	}
	_, matched = c.sources[key]
	return matched, matched || !c.unresolved
}

func clockSourceKey(addr netip.Addr) (evidence.Digest, bool) {
	if addr.Zone() != "" || !addr.Unmap().IsGlobalUnicast() {
		return "", false
	}
	return evidence.DigestString(addr.Unmap().String()), true
}

// InspectClock reads configured NTP associations from one authorized pinned
// member, under the same receipt contract as InspectInterface.
func InspectClock(ctx context.Context, req replay.Request) (ClockObservation, string, error) {
	cfg, gap, err := inspectConfiguration(ctx, req, baseline.FacetNTP)
	if err != nil || gap != "" {
		return ClockObservation{}, gap, err
	}
	t := cfg.posture.Time
	if t.NTPState == baseline.StateUnset {
		return ClockObservation{}, "unknown_ntp_state", nil
	}
	c := ClockObservation{
		Enabled: t.NTPState.Enabled(), EnabledLine: t.NTPStateLine,
		Lines: make([]int, 0, min(len(t.NTP), maxClockLines)), LinesTruncated: len(t.NTP) > maxClockLines,
		ObservationID: cfg.id, ObservedAt: cfg.at, sources: make(map[evidence.Digest]struct{}),
	}
	for _, s := range t.NTP {
		if err := ctx.Err(); err != nil {
			return ClockObservation{}, "", err
		}
		if s.NTPPeer {
			c.Peers++
		} else {
			c.Servers++
		}
		if len(c.Lines) < maxClockLines {
			c.Lines = append(c.Lines, s.Line)
		}
		addr, err := netip.ParseAddr(s.Host)
		key, ok := clockSourceKey(addr)
		if err != nil || s.VRF != "" || !ok {
			c.unresolved = true
			continue
		}
		c.sources[key] = struct{}{}
	}
	slices.Sort(c.Lines)
	return c, "", nil
}
