package workflow_test

import (
	"context"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

type aaaVendor struct {
	fakeExtractor
	servers []baseline.Server
}

func (v aaaVendor) For(device.Device, string) (baseline.Extractor, bool) { return v, true }

func (aaaVendor) Facets() []evidence.Dimension {
	return []evidence.Dimension{baseline.FacetAAA, baseline.FacetManagementPaths}
}

func (v aaaVendor) Extract(_ context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	p := &baseline.Posture{Device: d, Config: doc}
	p.AAA = baseline.AAA{
		Default: "ops", Sets: []baseline.MethodSet{{Name: "ops", Login: baseline.MethodList{{Kind: baseline.MethodGroup, Protocol: "radius", Group: "auth"}}}},
		Groups: []baseline.ServerGroup{{Protocol: "radius", Name: "auth", Servers: v.servers}},
	}
	return baseline.NewTally(d.ID, v.Vendor(), v.Facets()...).Result(p), nil
}

func aaaObservation(t *testing.T, at int64, servers ...baseline.Server) (report.Report, *baseline.Posture) {
	t.Helper()
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte("layers: [{name: site}]"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(fakeSource{"sw": "sysname sw"}, aaaVendor{servers: servers}, pol, cat, workflow.Options{SensitiveParam: check.SensitiveParam})
	if err != nil {
		t.Fatal(err)
	}
	selection, err := r.Select(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	rep, models, err := r.ReviewInputs(t.Context(), selection, []assess.RuleID{"aaa.server_rank", "aaa.server_key"})
	if err != nil {
		t.Fatal(err)
	}
	src := &rep.Devices[0].Source
	src.TimeBasis, src.Origin, src.Identity, src.CapturedAt = report.TimeObservation, cache.SourceCollected, cache.IdentityMatched, time.Unix(at, 0)
	return rep, models["sw"]
}

func TestAAAMemberClosureAndHistory(t *testing.T) {
	t.Parallel()
	oldServer := baseline.Server{Host: "192.0.2.1", Function: "authentication", Rank: baseline.RankSecondary, Line: 1}
	corrected := oldServer
	corrected.Rank, corrected.Keyed, corrected.Line = baseline.RankPrimary, true, 42
	replacement := corrected
	replacement.Host = "192.0.2.2"
	changedVRF, changedPort := corrected, corrected
	changedVRF.VRF, changedPort.Port = "other", 1812
	old, _ := aaaObservation(t, 10, oldServer)
	before, err := old.Outcomes("before")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, rank, key string
		servers         []baseline.Server
	}{
		{"removed", "object_missing", "insufficient_evidence", nil},
		{"replacement", "config_resolved", "object_missing", []baseline.Server{replacement}},
		{"different_vrf", "config_resolved", "object_missing", []baseline.Server{changedVRF}},
		{"different_port", "config_resolved", "object_missing", []baseline.Server{changedPort}},
		{"corrected", "config_resolved", "config_resolved", []baseline.Server{corrected}},
		{"unchanged", "still_open", "still_open", []baseline.Server{oldServer}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now, p := aaaObservation(t, 20, tc.servers...)
			rows := remediate.Recheck(old.Devices[0], now.Devices[0], p, old.Checks, now.Checks)
			if len(rows) != 2 || rows[0].State != tc.rank || rows[1].State != tc.key {
				t.Fatalf("closure %+v", rows)
			}
			after, err := now.Outcomes("after")
			if err != nil {
				t.Fatal(err)
			}
			states := map[string]string{}
			for _, d := range assess.Compare(before, after) {
				if d.Before != nil {
					states[d.Before.Rule] = d.State
				}
			}
			want := map[string]string{"config_resolved": "resolved", "object_missing": "incomparable", "insufficient_evidence": "incomparable", "still_open": "persistent"}
			if states["aaa.server_rank"] != want[tc.rank] || states["aaa.server_key"] != want[tc.key] {
				t.Fatalf("history %v", states)
			}
		})
	}
}
