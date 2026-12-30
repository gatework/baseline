package operator

import (
	"context"
	"errors"
	"os"
	"testing"

	app "github.com/gatework/baseline/internal/bootstrap"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestSnapshotSelectionKeepsRequiredPeers(t *testing.T) {
	t.Parallel()
	r, _ := atomicSnapshot(t, 3)
	ctx := t.Context()
	d, err := r.readers.member(ctx, r.members, r.Device)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		rule assess.RuleID
		size int
	}{
		{"clock.timezone", 1}, {"ntp.servers", 1}, {"iface.edge", 3}, {"iface.vlan1", 3},
		{"nac.ports", 3}, {"nac.dot1x", 3}, {"", 3},
	} {
		var ids []assess.RuleID
		if tc.rule != "" {
			ids = []assess.RuleID{tc.rule}
		}
		var all []device.Device
		err := r.withEngine(ctx, d, ids, func(ctx context.Context, engine *app.App) error {
			var e error
			all, e = engine.Runner.Devices(ctx, device.Selector{})
			return e
		})
		if err != nil || len(all) != tc.size || deviceKey(all[len(all)-1]) != r.Device {
			t.Fatalf("rule %q returned %d devices, want %d: %v", tc.rule, len(all), tc.size, err)
		}
	}
}

func TestSnapshotSelectionRevalidatesEveryQuery(t *testing.T) {
	t.Parallel()
	template, path := atomicSnapshot(t, 3)
	ctx := t.Context()
	first := template
	if err := first.evaluate(ctx); err != nil || first.posture == nil {
		t.Fatalf("warm-up %v", err)
	}
	// Binding is still verified for the entire inventory, including unselected devices.
	members := template.members.All()
	members[0].Platform = "cisco_ios"
	changed := template
	changed.members, _ = device.New(members)
	if err := changed.evaluate(ctx); !errors.Is(err, errMissingEvidence) {
		t.Fatalf("inventory drift: %v", err)
	}
	if err := os.WriteFile(path, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	again := template
	if err := again.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	row := again.current.Devices[0]
	if again.posture != nil || row.Source.VerifiedForClosure() || row.Source.Reason != "integrity_mismatch" {
		t.Fatalf("changed body was trusted: %q", row.Source.Reason)
	}
}

func TestSnapshotMembershipDoesNotUpgradeEvidence(t *testing.T) {
	t.Parallel()
	r, _ := atomicSnapshot(t, 3)
	set, err := r.pinned(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r.Offset = 2
	for _, origin := range []cache.Source{cache.SourceCollected, cache.SourceReused, cache.SourceFallback} {
		set.Manifest.Members[2].Source = origin
		got, _, err := r.snapshotMembers(t.Context(), set)
		if err != nil || len(got.Members) != 1 {
			t.Fatal("missing member", err)
		}
		want := origin
		if origin == cache.SourceCollected {
			want = cache.SourceStored
		}
		if got.Members[0].Source != want || got.Members[0].Observations != 1 {
			t.Fatal("unexpected provenance", got.Members[0])
		}
	}
	set.Manifest.Kind = "runtime"
	set.Manifest.Members[2].Source = ""
	for _, status := range []string{"available", "partial", "missing"} {
		set.Manifest.Members[2].Status = status
		checkRuntimeRoster(t, r, set)
	}
	r.Offset = 4
	if _, _, err := r.snapshotMembers(t.Context(), set); !errors.Is(err, op.ErrArguments) {
		t.Fatal("offset beyond roster accepted")
	}
}

func checkRuntimeRoster(t *testing.T, r assessmentRun, set *snapshot.Set) {
	t.Helper()
	out, issues, err := r.snapshotMembers(t.Context(), set)
	if err != nil || len(issues) != 1 || issues[0]["code"] != "configuration_not_checked" {
		t.Fatal(issues, err)
	}
	if len(out.Members) != 1 || out.Members[0].Observations != 0 {
		t.Fatal("runtime manifest claimed a verified configuration")
	}
}
