package issues_test

import (
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"
)

func TestClosureLimitTracksSourceEligibility(t *testing.T) {
	t.Parallel()
	at := time.Unix(30, 0)
	for _, tc := range []struct {
		name string
		edit func(*report.Source)
		want string
	}{
		{"snapshot", func(*report.Source) {}, ""},
		{"collected", func(s *report.Source) {
			s.Origin = cache.SourceCollected
			s.Identity = cache.IdentityMatched
			s.Snapshot = ""
		}, ""},
		{"unbound", func(s *report.Source) { s.Snapshot = "" }, "snapshot_required"},
		{"legacy", func(s *report.Source) { s.TimeBasis = "" }, "time_unverified"},
		{"zero", func(s *report.Source) { s.CapturedAt = time.Time{} }, "time_unverified"},
		{"file", func(s *report.Source) { s.TimeBasis = report.TimeFile; s.CapturedAt = at.Add(time.Hour) }, "file_mtime"},
		{"batch", func(s *report.Source) { s.TimeBasis = report.TimeBatch }, "batch_generated"},
		{"future", func(s *report.Source) { s.CapturedAt = at.Add(time.Second) }, "future_evidence"},
		{"cached", func(s *report.Source) { s.Cached = true }, "reused"},
		{"receipt", func(s *report.Source) { s.Attempt = &cache.Status{Receipt: &cache.Receipt{Source: cache.SourceReused}} }, "reused"},
		{"stale", func(s *report.Source) { s.Stale = true }, "stale_evidence"},
		{"fallback", func(s *report.Source) { s.Cached = true; s.Origin = cache.SourceFallback }, "fallback"},
		{"identity", func(s *report.Source) { s.Identity = cache.IdentityMismatch }, "identity_mismatch"},
		{"receipt conflict", func(s *report.Source) {
			s.Attempt = &cache.Status{Receipt: &cache.Receipt{Identity: cache.IdentityMismatch}}
		}, "identity_mismatch"},
		{"missing", func(s *report.Source) { s.Status = backup.StatusMissing }, "configuration_missing"},
		{"version only", func(s *report.Source) { s.Reason = "configuration_missing" }, "configuration_missing"},
		{"invalid body", func(s *report.Source) { s.Reason = "integrity_mismatch" }, "integrity_mismatch"},
		{"imported", func(s *report.Source) { s.Reason = "private" }, "evidence_incomplete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			src := report.Source{
				Digest: evidence.DigestString("config"), Snapshot: evidence.DigestString("snapshot"),
				TimeBasis: report.TimeObservation, CapturedAt: at, Status: backup.StatusAvailable, Origin: cache.SourceStored,
			}
			tc.edit(&src)
			got := issues.ClosureLimit(src, at)
			label := issues.ClosureReason(got)
			if got != tc.want || (got == "") != src.VerifiedForClosureAt(at) || (got == "") != (label == "") || strings.Contains(label, "private") {
				t.Fatalf("got %q (%q), want %q", got, label, tc.want)
			}
		})
	}
	if issues.ClosureReason("private") != "证据不完整" {
		t.Fatal("unknown restriction disclosed")
	}
}
