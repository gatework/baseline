package report_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"
)

func TestOnlyObservedTimesCanClose(t *testing.T) {
	t.Parallel()
	for _, basis := range []string{"file_mtime", "batch_generated", "unknown", "", "observation"} {
		s := report.Source{Origin: cache.SourceStored, Status: backup.StatusAvailable, Snapshot: evidence.DigestString("snap"), Digest: evidence.DigestString("cfg"), CapturedAt: time.Unix(42, 0)}
		if err := json.Unmarshal([]byte(`{"time_basis":"`+basis+`"}`), &s); err != nil {
			t.Fatal(err)
		}
		if s.Incomplete() || s.VerifiedForClosure() != (basis == "observation") {
			t.Errorf("time basis %q closure %v", basis, s.VerifiedForClosure())
		}
	}
}

func TestReceiptCannotUpgradeReusedObservation(t *testing.T) {
	t.Parallel()
	at := time.Unix(42, 0)
	digest := evidence.DigestString("original")
	for name, change := range map[string]func(*cache.Receipt){
		"valid":                func(*cache.Receipt) {},
		"missing_session":      func(r *cache.Receipt) { r.Dimensions[0].Commands[0].CollectionID = "" },
		"unverified_command":   func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Identity = cache.IdentityUnavailable },
		"unverified_dimension": func(r *cache.Receipt) { r.Dimensions[0].Identity = cache.IdentityUnavailable },
		"receipt":              func(r *cache.Receipt) { r.Source = cache.SourceReused },
		"dimension":            func(r *cache.Receipt) { r.Dimensions[0].Source = cache.SourceReused },
		"command":              func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Source = cache.SourceReused },
		"digest":               func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Digest = evidence.DigestString("other") },
		"time":                 func(r *cache.Receipt) { r.Dimensions[0].ObservedAt = at.Add(time.Second) },
	} {
		cmd := cache.CommandReceipt{CollectionID: "synthetic-session", Command: "running-config", Source: cache.SourceCollected, Digest: digest, ObservedAt: at, Identity: cache.IdentityMatched}
		dim := cache.DimensionReceipt{Dimension: "configuration", Status: evidence.StatusComplete, Source: cmd.Source, ObservedAt: at, Identity: cmd.Identity, Commands: []cache.CommandReceipt{cmd}}
		r := cache.Receipt{Source: cmd.Source, Identity: cmd.Identity, Stored: true, Dimensions: []cache.DimensionReceipt{dim}}
		s := report.Source{TimeBasis: report.TimeObservation, Origin: cmd.Source, Identity: cmd.Identity, Status: backup.StatusAvailable, Digest: digest, CapturedAt: at, Attempt: &cache.Status{Receipt: &r}}
		change(&r)
		if s.VerifiedForClosureAt(at) != (name == "valid") || s.RecommendationEligible(at) != (name == "valid") {
			t.Errorf("%s: inconsistent evidence decision", name)
		}
	}
}
