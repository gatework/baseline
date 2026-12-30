package bootstrap

import (
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
)

func TestRuntimePairWindows(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	for _, tc := range []struct {
		name                       string
		dim                        evidence.Dimension
		configuration, first, last time.Duration
		reason                     string
	}{
		{"same instant", "ntp", 0, 0, 0, ""},
		{"five minute boundary", "interfaces", 5 * time.Minute, 0, 0, ""},
		{"last command increases skew", "interfaces", 6 * time.Minute, time.Minute, 0, "observation_time_skew"},
		{"stale session", "access_sessions", 31 * time.Minute, 31 * time.Minute, 31 * time.Minute, "stale_evidence"},
		{"longer regular ttl", "ntp", 31 * time.Minute, 31 * time.Minute, 31 * time.Minute, ""},
		{"stale configuration", "ntp", 61 * time.Minute, 60 * time.Minute, 60 * time.Minute, "stale_evidence"},
		{"stale runtime", "ntp", 51 * time.Minute, 51 * time.Minute, 49 * time.Minute, "stale_evidence"},
		{"before fix", "interfaces", time.Second, 2 * time.Second, time.Second, "before_recheck"},
		{"future", "ntp", time.Second, time.Second, -time.Second, "time_unverified"},
		{"wrong dimension", "version", 0, 0, 0, "dimension_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := nboot.Environment{ConfigTTL: time.Hour, RuntimeTTL: 50 * time.Minute}
			target := RuntimeTarget{Key: "test", Dimension: tc.dim, ObservedAt: now.Add(-tc.configuration)}
			w := RuntimeWindow{First: now.Add(-tc.first), Last: now.Add(-tc.last)}
			if got := target.windowReason(&p, now, w); got != tc.reason {
				t.Errorf("reason=%q, want %q", got, tc.reason)
			}
		})
	}
}

func TestRuntimePairVerifiesEachCommand(t *testing.T) {
	t.Parallel()
	var r replay.Request
	r.Ref.ID = "runtime"
	r.Member.Device = device.Device{ID: "synthetic"}
	receipt := &r.Member.Receipt
	receipt.Device = r.Member.Device
	r.DeviceKey = receipt.DeviceKey()
	now := time.Now().UTC().Add(-time.Minute)
	var commands []cache.CommandReceipt
	for i, cmd := range []string{"first", "second"} {
		out := capture.Output{Command: cmd, CollectionID: "lab", Identity: cache.IdentityMatched, Raw: "sample", RecordedAt: now.Add(time.Duration(i) * time.Second)}
		r.Member.Capture.Outputs = append(r.Member.Capture.Outputs, out)
		commands = append(commands, cache.CommandReceipt{Command: cmd, Identity: out.Identity, CollectionID: out.CollectionID, Source: cache.SourceCollected, ObservedAt: out.RecordedAt, Digest: out.Digest()})
	}
	d := cache.SummarizeCommands("ntp", commands)
	receipt.Dimensions = []cache.DimensionReceipt{d}
	if got := inspectWindow(r, "ntp"); got.Reason != "" || len(got.Evidence) != 2 || !got.First.Equal(now) || !got.Last.Equal(now.Add(time.Second)) {
		t.Fatalf("two commands did not both contribute: %+v", got)
	}
	for _, source := range []cache.Source{cache.SourceReused, cache.SourceFallback, cache.SourceStored} {
		commands[1].Source = source
		if got := inspectWindow(r, "ntp"); got.Reason != "independent_observation_required" || len(got.Evidence) > 0 {
			t.Fatalf("accepted %s: %+v", source, got)
		}
	}
	commands[1].Source = cache.SourceCollected
	commands[1].CollectionID = "another-session"
	if got := inspectWindow(r, "ntp"); got.Reason != "independent_observation_required" {
		t.Fatalf("mixed sessions accepted: %+v", got)
	}
	commands[1].CollectionID = "lab"
	receipt.Dimensions = append(receipt.Dimensions, d)
	if got := inspectWindow(r, "ntp"); got.Reason != "dimension_incomplete" {
		t.Fatalf("duplicate dimension accepted: %+v", got)
	}
}
