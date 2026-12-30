package operator

import (
	"errors"
	"strings"
	"testing"
	"time"

	app "github.com/gatework/baseline/internal/bootstrap"
	op "github.com/gatework/netops/v2/operator"
)

func TestLatestObservationRequiresUniqueVerifiedTime(t *testing.T) {
	t.Parallel()
	now := time.Now()
	rows := []app.SourceCandidate{{ObservedAt: now}, {GeneratedAt: now.Add(time.Hour)}}
	if _, code := latestSource(rows); code != "no_verified_observation" {
		t.Fatal(code)
	}
	older := app.SourceCandidate{Eligible: true, ObservedAt: now.Add(-time.Hour)}
	rows = append(rows, older)
	if i, code := latestSource(rows); i != 2 || code != "" {
		t.Fatal(i, code)
	}
	rows = append(rows, older)
	if _, code := latestSource(rows); code != "ambiguous_observation" {
		t.Fatal(code)
	}
}

func TestDiscoveryContracts(t *testing.T) {
	t.Parallel()
	catalog := AtomicOperationsForEnvironment("lab", t.TempDir())
	registry, err := op.NewRegistry(catalog)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("a", 64)
	for _, item := range catalog {
		if item.ID != "baseline.device.resolve" && item.ID != "baseline.sources" {
			continue
		}
		if p, s := item.ManagedAccess(); item.Effect != "read" || p != "sensitive_read" || s != "environment" {
			t.Fatal(item.ID, p, s)
		}
		for _, in := range []fields{{"environment": "lab", "device_key": key}, {"target": "A", "device_key": key}, {"all": true}} {
			if registry.ValidateArguments(item.ID, in) == nil {
				t.Fatal("accepted broad input", item.ID)
			}
		}
	}
	for _, in := range []fields{{"device_key": key, "report_ref": key}, {"device_key": key, "finding_id": key}} {
		if _, err := registry.Call(t.Context(), "baseline.sources", in, nil); !errors.Is(err, op.ErrArguments) {
			t.Fatal(err)
		}
	}
}
