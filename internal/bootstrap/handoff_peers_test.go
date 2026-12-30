package bootstrap

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestBoundAssessmentPeerScope(t *testing.T) {
	t.Parallel()
	devices := []device.Device{
		{ID: "a", Name: "LAB1-10-SW01", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"},
		{ID: "b", Name: "LAB1-10-SW02", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "h3c"},
	}
	ctx := t.Context()
	at := time.Unix(1773000000, 0).UTC()
	cfg, err := Load(ctx, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		include, drift bool
	}{{"same", true, false}, {"missing", false, false}, {"peer_scope_changed", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			archived := devices
			if !tc.include {
				archived = devices[:1]
			}
			if err := backup.Begin(ctx, st, archived); err != nil {
				t.Fatal(err)
			}
			var receipts []backup.FileReceipt
			for i, d := range archived {
				body := fmt.Sprintf("#\n version 7.1.070, Release 6351P06\n#\n sysname %s\n#\n dot1x\n#\ninterface GigabitEthernet1/0/1\n description to %s GE1/0/1\n port link-type access\n port access vlan 1\n dot1x\n#\nreturn\n", d.Name, devices[i^1].Name)
				r, err := backup.Save(ctx, st, d, []byte(body), at, cache.SourceCollected)
				if err != nil {
					t.Fatal(err)
				}
				r.SessionIdentity, r.CollectionID = cache.IdentityMatched, "synthetic"
				receipts = append(receipts, r)
			}
			if err := backup.Finish(ctx, st, receipts); err != nil {
				t.Fatal(err)
			}
			h := History{Environment: "lab", DatabaseRoot: t.TempDir()}
			batch, err := environment.PublishBackup(ctx, h.DatabaseRoot, h.Environment, Name, st.Root(), at.Add(-time.Second), at)
			if err != nil {
				t.Fatal(err)
			}
			inv, _ := device.New(archived)
			_, pinned, err := snapshot.ImportSet(ctx, t.TempDir(), h.Environment, inv, st.Root(), false)
			if err != nil {
				t.Fatal(err)
			}
			// Explicit labels equivalent to those inferred by naming must not
			// invalidate raw historical members.
			current := []device.Device{cfg.Classify(devices[0]), cfg.Classify(devices[1])}
			if tc.drift {
				current[1].Site = "elsewhere"
			}
			h.Members, _ = device.New(current)
			for _, useBatch := range []bool{true, false} {
				run := cfg
				req := AssessmentRequest{Device: current[0], Rules: []assess.RuleID{"iface.edge", "iface.vlan1", "nac.ports", "nac.dot1x"}, At: at.Add(time.Second)}
				if useBatch {
					req.Batch = batch
				} else {
					run.Pinned = pinned
				}
				err := h.WithAssessment(ctx, run, req, func(ctx context.Context, e *App) error {
					sel, err := device.ParseSelector("192.0.2.1")
					if err != nil {
						return err
					}
					selected, err := e.Runner.Select(ctx, sel)
					if err != nil {
						return err
					}
					rep, models, err := e.Runner.ReviewInputs(ctx, selected, req.Rules)
					if err != nil {
						return err
					}
					if len(rep.Devices) != 1 || len(models) != 1 || models["a"] == nil || len(models["a"].Interfaces) != 1 {
						t.Fatalf("selection leaked a peer or lost local device: %d %d", len(rep.Devices), len(models))
					}
					d := rep.Devices[0]
					link := models["a"].Interfaces[0].Link
					confirmed := tc.include && !tc.drift
					if link.Confirmed() != confirmed || !confirmed && link.Kind != baseline.LinkHint ||
						confirmed && useBatch && link.PeerBatchID != batch {
						t.Errorf("batch=%v unexpected link %+v", useBatch, link)
					}
					for _, rule := range []assess.RuleID{"iface.edge", "iface.vlan1", "nac.ports"} {
						objects, _ := d.ObjectsFor(rule)
						expected := report.StatusIncomplete
						if confirmed {
							expected = report.StatusNotApplicable
						}
						if len(objects) != 1 || objects[0].Status != expected || !confirmed && objects[0].Reason != "peer_unverified" {
							t.Errorf("batch=%v %s: %v (expected %s)", useBatch, rule, objects, expected)
						}
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
