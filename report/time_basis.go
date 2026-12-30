package report

import (
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/store/backup"
)

// TimeBasis distinguishes a device observation from a timestamp assigned by storage.
// A missing value on an older report cannot establish a new observation.
type TimeBasis string

// Values mirror the verified backup record and immutable snapshot member.
const (
	TimeObservation TimeBasis = "observation"
	TimeFile        TimeBasis = "file_mtime"
	TimeBatch       TimeBasis = "batch_generated"
)

// ParseTimeBasis projects only known origins into public evidence.
func ParseTimeBasis(value string) TimeBasis {
	switch basis := TimeBasis(value); basis {
	case TimeObservation, TimeFile, TimeBatch:
		return basis
	default:
		return ""
	}
}

// SnapshotOrigin retains adverse provenance on import. Replaying an exported
// observation cannot by itself attest a new live device session.
func SnapshotOrigin(origin cache.Source) cache.Source {
	if origin == cache.SourceReused || origin == cache.SourceFallback {
		return origin
	}
	return cache.SourceStored
}

// ForAssessment keeps readable facts but prevents future evidence from proving compliance.
func (s Source) ForAssessment(at time.Time) Source {
	if s.TimeBasis != TimeFile && s.TimeBasis != TimeBatch && s.CapturedAt.After(at) && s.Reason == "" {
		s.Reason = "future_evidence"
	}
	return s
}

// RecommendationEligible permits a vote only from a complete independent observation.
// File and batch times may be displayed but carry no vote.
func (s Source) RecommendationEligible(at time.Time) bool {
	if s.TimeBasis != TimeObservation || s.Status != backup.StatusAvailable || s.Cached || !s.Digest.Valid() ||
		s.Incomplete() || s.CapturedAt.IsZero() || s.CapturedAt.After(at) {
		return false
	}
	if s.Attempt != nil && s.Attempt.Receipt != nil {
		r := s.Attempt.Receipt
		// A receipt cannot be made independent by changing the report summary.
		if !s.matchesReceipt(*r, at) {
			return false
		}
	}
	switch s.Origin {
	case cache.SourceCollected:
		return s.Identity == cache.IdentityMatched
	case cache.SourceStored:
		return s.Identity == "" || s.Identity == cache.IdentityMatched
	case cache.SourceReused, cache.SourceFallback, cache.SourceUnavailable:
		return false
	}
	return false
}

func (s Source) matchesReceipt(r cache.Receipt, at time.Time) bool {
	if r.Source != s.Origin || r.Identity != s.Identity || !configurationReceiptAt(r, s.CapturedAt, at) {
		return false
	}
	d := r.Dimensions[0]
	c := d.Commands[0]
	return c.Digest == s.Digest && d.Identity == s.Identity && c.Identity == s.Identity && (s.Identity != cache.IdentityMatched || c.CollectionID != "")
}

// ConfigurationReceipt verifies a single persisted running configuration.
// Callers must also verify the command bytes against the capture.
func ConfigurationReceipt(r cache.Receipt, at time.Time) bool {
	return configurationReceiptAt(r, at, time.Now())
}

func configurationReceiptAt(r cache.Receipt, at, decision time.Time) bool {
	if len(r.Dimensions) != 1 || !r.Stored || r.IdentityConflict() || r.Failure != "" || r.StorageFailure != "" || r.CloseFailure != "" || r.Source == cache.SourceFallback || at.IsZero() || at.After(decision) {
		return false
	}
	d := r.Dimensions[0]
	return d.Dimension == "configuration" && d.Status.Complete() && d.Source == r.Source && d.ObservedAt.Equal(at) &&
		d.MatchesCommand("running-config") && d.Commands[0].Failure == ""
}
