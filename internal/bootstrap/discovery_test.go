package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"
)

func TestResolveDeviceExactOnly(t *testing.T) {
	t.Parallel()
	inv, accepted := device.New([]device.Device{
		{ID: "A", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"},
		{ID: "B", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "h3c"},
		{ID: "C", Name: "B", Mgmt: netip.MustParseAddr("192.0.2.3"), Platform: "h3c"},
		{ID: "D", Name: "SW01", Mgmt: netip.MustParseAddr("2001:db8::1"), Platform: "h3c"},
	})
	if accepted.Accepted != 4 {
		t.Fatal(accepted)
	}
	for _, tc := range []struct {
		target, status, key string
		count               int
	}{
		{"A", "resolved", "A", 1}, {"192.0.2.2", "resolved", "B", 1}, {"SW01", "resolved", "D", 1},
		{"2001:db8::1", "resolved", "D", 1}, {"edge", "ambiguous", "", 2}, {"B", "ambiguous", "", 2},
		{"*", "not_found", "", 0}, {"id=A", "not_found", "", 0}, {"SW0", "not_found", "", 0},
	} {
		got, err := ResolveDevice(t.Context(), inv, tc.target)
		if err != nil || got.Status != tc.status || got.Matches != tc.count {
			t.Fatalf("%s: %+v %v", tc.target, got, err)
		}
		want := ""
		if d, ok := inv.Lookup(tc.key); ok {
			want = sourceKey(d)
		}
		if got.DeviceKey != want {
			t.Fatalf("%s got key %s, expected %s", tc.target, got.DeviceKey, want)
		}
	}
	for _, target := range []string{"", " SW01", "A\x1b", strings.Repeat("a", 257)} {
		if _, err := ResolveDevice(t.Context(), inv, target); err == nil {
			t.Fatal("accepted malformed target")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ResolveDevice(ctx, inv, "A"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestSourceEligibilityNeverPromotesWeakEvidence(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	src := report.Source{Origin: cache.SourceStored, Status: backup.StatusAvailable, TimeBasis: report.TimeObservation, CapturedAt: at, Digest: evidence.DigestString("body"), Snapshot: evidence.DigestString("set"), Environment: "lab"}
	for _, tc := range []struct {
		reason string
		change func(*report.Source)
	}{
		{"file_mtime", func(s *report.Source) { s.TimeBasis = report.TimeFile }},
		{"batch_generated", func(s *report.Source) { s.TimeBasis = report.TimeBatch }},
		{"time_unverified", func(s *report.Source) { s.TimeBasis = "" }},
		{"reused", func(s *report.Source) { s.Origin = cache.SourceReused }},
		{"fallback", func(s *report.Source) { s.Origin = cache.SourceFallback }},
		{"future_evidence", func(s *report.Source) { s.CapturedAt = at.Add(time.Second) }},
	} {
		s := src
		tc.change(&s)
		r := SourceCandidate{}
		r.observation(s, at, true, nil)
		if r.Status != "reference_only" || r.Eligible || r.SourceVerified || r.Reason != tc.reason {
			t.Fatalf("%s: %+v", tc.reason, r)
		}
	}
	d := device.Device{ID: "A", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}
	inv, _ := device.New([]device.Device{d})
	h := History{Environment: "lab", Members: inv}
	original := report.Device{Device: d, Source: src}
	rows := []SourceCandidate{{DeviceKey: sourceKey(d), SnapshotID: string(evidence.DigestString("new"))}}
	rows[0].observation(src, at, true, nil)
	h.FilterRecheckSources(rows, original, at)
	if rows[0].Eligible || rows[0].Reason != "not_newer" {
		t.Fatalf("same-time copy: %+v", rows)
	}
	rows[0].observation(src, at, true, nil)
	original.Source.TimeBasis = ""
	if code := h.FilterRecheckSources(rows, original, at); code != "original_unverified" || rows[0].Eligible {
		t.Fatalf("unverified original: %s %+v", code, rows)
	}
}
