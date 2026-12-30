package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/vendors"
)

// Each synthetic backup has its own digest. The fake adapter supplies the
// vendor-neutral facts needed for checking the cross-device evidence.
type topologyDevice struct {
	name, hostname string
	role           baseline.WiredRole
	ports          []baseline.Interface
	missing        bool
	partial        bool
	customize      func(*report.Source)
	reads          atomic.Int32
	live           atomic.Int32
}

type topologySource struct {
	rows  []*topologyDevice
	scans atomic.Int32
}

func (s *topologySource) Scan(context.Context) (workflow.Scan, error) {
	s.scans.Add(1)
	var targets []workflow.Target
	for i, row := range s.rows {
		d := device.Device{Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), Name: row.name}.Normalize()
		src := report.Source{Status: backup.StatusAvailable, TimeBasis: report.TimeObservation, CapturedAt: time.Unix(1000, 0).UTC(), Origin: cache.SourceStored, Identity: cache.IdentityMatched}
		if row.customize != nil {
			row.customize(&src)
		}
		if row.missing {
			src.Status = backup.StatusMissing
		}
		archive := func(context.Context) (string, report.Source, error) {
			row.reads.Add(1)
			return "#\n sysname " + row.name + "\n#\ninterface Ethernet1/1\n description synthetic\n#", src, nil
		}
		targets = append(targets, workflow.Target{Device: d, Source: src, ReadArchived: archive, Read: func(ctx context.Context) (string, report.Source, error) {
			row.live.Add(1)
			return archive(ctx)
		}})
	}
	return workflow.Scan{Targets: targets}, nil
}

func (s *topologySource) For(d device.Device, _ string) (baseline.Extractor, bool) {
	return topologyExtractor{row: s.rows[int(d.Mgmt.As4()[3])-1]}, true
}

type topologyExtractor struct {
	fakeExtractor
	row *topologyDevice
}

func (e topologyExtractor) Facets() []evidence.Dimension {
	return append(e.fakeExtractor.Facets(), baseline.FacetInterface)
}

func (e topologyExtractor) Extract(_ context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	p := &baseline.Posture{Device: d, Config: doc, Hostname: e.row.hostname, NAC: baseline.NAC{Wired: e.row.role}, Interfaces: slices.Clone(e.row.ports)}
	x := baseline.NewTally(d.ID, "fake", e.Facets()...).Result(p)
	if e.row.partial {
		x.Coverage = x.Coverage.With(baseline.FacetInterface, evidence.StatusPartial)
	}
	return x, nil
}

func TestGuardChecksFinalSelectionBeforeReading(t *testing.T) {
	t.Parallel()
	src := &topologySource{rows: []*topologyDevice{{name: "A-SW01"}, {name: "A-SW02"}}}
	catalog, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte("layers: [{name: default}]"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(src, src, pol, catalog, workflow.Options{})
	if err != nil {
		t.Fatal(err)
	}
	sel, err := device.ParseSelector("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	denied := errors.New("target identity changed")
	ctx := collection.WithTargetGuard(t.Context(), func(ds []device.Device) error {
		if len(ds) != 1 || ds[0].Name != "A-SW01" {
			t.Fatalf("guard saw unfiltered inventory: %+v", ds)
		}
		return denied
	})
	if _, err := r.Extract(ctx, sel); !errors.Is(err, denied) {
		t.Fatalf("extract: %v", err)
	}
	if _, err := r.Check(ctx, sel); !errors.Is(err, denied) {
		t.Fatalf("check: %v", err)
	}
	if _, err := r.CheckDevice(ctx, device.Selector{}, "A-SW01"); !errors.Is(err, denied) {
		t.Fatalf("single device: %v", err)
	}
	selection, err := r.Select(ctx, sel)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ReviewEach(ctx, selection, nil, func(report.Device, *baseline.Posture, []report.Check) error {
		return errors.New("unexpected review")
	}); !errors.Is(err, denied) {
		t.Fatalf("review: %v", err)
	}
	for _, row := range src.rows {
		if row.reads.Load() != 0 || row.live.Load() != 0 {
			t.Fatalf("read %s despite rejection", row.name)
		}
	}
}

func TestCheckReciprocalSwitchLinks(t *testing.T) {
	t.Parallel()
	port := func(name, desc string) baseline.Interface {
		return baseline.Interface{Name: name, Description: desc, Kind: baseline.InterfacePhysical, Mode: baseline.PortTrunk, Line: 4, DescriptionLine: 5}
	}
	g := port("Port-channel1", "uplink")
	g.Kind, g.Link = baseline.InterfaceAggregate, baseline.PortLink{Kind: baseline.LinkVPC, Line: 5}
	member := port("Ethernet1/5", "")
	member.Aggregate, member.Member = "Po1", true
	st := &topologySource{rows: []*topologyDevice{
		{name: "LAB-SW01", role: baseline.WiredSwitch, ports: []baseline.Interface{
			port("Ethernet1/1", "To_LAB-SW02_Gi1/0/1"), port("Ethernet1/2", "LAB-SW02"), port("Ethernet1/3", "LAB-SW03 GE1/0/1"),
			port("Ethernet1/4", "LAB-SW04 GE1/0/1"), member, g, port("Ethernet1/6", "LAB-AP01 Gi1/0/7"),
			port("Ethernet1/7", "LAB-SW02 Gi1/0/1 Gi1/0/2"), port("Ethernet1/8", "LAB-SW05 GE1/0/1"),
			port("Ethernet1/9", "LAB-SW06 GE1/0/1"), port("Ethernet1/10", "TO_LAB-SW02_EXTRA_LAB-SW05_Gi1/0/1"),
			port("Ethernet1/11", "LAB-SW07 GE1/0/1"), port("Ethernet1/12", "prefixLAB-SW02 Gi1/0/1"),
		}},
		{name: "LAB-SW02", role: baseline.WiredSwitch, ports: []baseline.Interface{port("GigabitEthernet1/0/1", "to:LAB-sw01_Eth1/1")}},
		{name: "LAB-SW03", role: baseline.WiredSwitch, missing: true},
		{name: "LAB-SW04", role: baseline.WiredSwitch, ports: []baseline.Interface{port("GigabitEthernet1/0/1", "LAB-SW01 Eth 1/99")}},
		{name: "LAB-AP01", role: baseline.WiredOther, ports: []baseline.Interface{port("GigabitEthernet1/0/7", "LAB-SW01 Eth1/6")}},
		{name: "LAB-SW05", hostname: "different-device", role: baseline.WiredSwitch, ports: []baseline.Interface{port("GE1/0/1", "LAB-SW01 Eth1/8")}},
		{name: "LAB-SW06", role: baseline.WiredSwitch, ports: []baseline.Interface{port("GE1/0/1", "LAB-SW01 Eth1/9"), port("Gi1/0/1", "LAB-SW01 Eth1/9")}},
		{name: "LAB-SW07", role: baseline.WiredSwitch, ports: []baseline.Interface{port("GE1/0/1", "LAB-SW01 Eth1/11")}},
		{name: "lab-sw07", role: baseline.WiredSwitch},
		{name: "Unrelated", role: baseline.WiredSwitch},
	}}
	st.rows[1].ports[0].Shutdown = true
	catalog, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte("layers: [{name: default}]"))
	if err != nil {
		t.Fatal(err)
	}
	var observations map[string][]baseline.Interface
	var mu sync.Mutex
	r, err := workflow.New(st, st, pol, catalog, workflow.Options{ObservedRules: func(p *baseline.Posture, _ evidence.Coverage, _ []assess.RuleOutcome) map[assess.RuleID][]string {
		mu.Lock()
		observations[p.Device.Name] = p.Interfaces
		mu.Unlock()
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	sel, err := device.ParseSelector("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	observations = make(map[string][]baseline.Interface)
	var observed []report.Device
	rep, err := r.CheckWithEvents(t.Context(), sel, batch.Events[report.Device]{Finished: func(result batch.Result[report.Device]) {
		mu.Lock()
		observed = append(observed, result.Value)
		mu.Unlock()
	}})
	if len(observed) != len(rep.Devices) || slices.ContainsFunc(observed, func(d report.Device) bool { return d.Device.ID == "" }) {
		t.Fatal("progress received an incomplete device result")
	}
	if err != nil || rep.Source.Selected != 1 || st.scans.Load() != 1 {
		t.Fatalf("select: selected %d scans %d err %v", rep.Source.Selected, st.scans.Load(), err)
	}
	first := observations["LAB-SW01"]
	for i, want := range []string{baseline.LinkReciprocal, baseline.LinkHint, baseline.LinkHint, baseline.LinkHint,
		baseline.LinkVPC, baseline.LinkVPC, baseline.LinkHint, baseline.LinkHint, baseline.LinkHint,
		baseline.LinkHint, baseline.LinkHint, baseline.LinkHint, ""} {
		if got := first[i].Link.Kind; got != want {
			t.Errorf("%s: link kind %q, want %q", first[i].Name, got, want)
		}
	}
	ref := first[0].Link.PeerEvidence
	if ref == nil || ref.Device != "192.0.2.2" || ref.Line != 5 || first[0].Link.RemotePort != "GigabitEthernet1/0/1" {
		t.Fatalf("reciprocal evidence: %+v", first[0].Link)
	}
	for i, want := range []int32{1, 1, 0, 1, 1, 1, 1, 0, 0, 0} {
		if i != 0 && st.rows[i].live.Load() != 0 {
			t.Fatalf("unselected device %d was accessed live", i)
		}
		if got := st.rows[i].reads.Load(); got != want {
			t.Errorf("selected run read row %d %d times, want %d", i, got, want)
		}
	}
	observations = make(map[string][]baseline.Interface)
	full, err := r.Check(t.Context(), device.Selector{})
	if err != nil || full.Source.Selected != len(st.rows) || st.scans.Load() != 2 || !reflect.DeepEqual(first, observations["LAB-SW01"]) {
		t.Fatalf("selector changed interconnect evidence or count: selected %d err %v", full.Source.Selected, err)
	}
	if full.Devices[1].Source.Digest != ref.Digest || full.Devices[0].Source.Digest == ref.Digest {
		t.Fatal("peer evidence does not reference the remote backup")
	}
	// Interface rules require the same archived peer even when NAC is filtered out.
	observations = make(map[string][]baseline.Interface)
	if _, err := r.CheckRules(t.Context(), sel, []assess.RuleID{"iface.edge", "iface.vlan1"}, batch.Events[report.Device]{}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, observations["LAB-SW01"]) || st.rows[1].live.Load() != 1 {
		t.Fatal("scoped interface check changed archived peer evidence or dialed outside selection")
	}
	// A named device and an explicit selection must agree before any acquisition.
	before := make([]int32, len(st.rows))
	for i, row := range st.rows {
		before[i] = row.reads.Load()
	}
	for _, name := range []string{"LAB-SW02", "LAB-SW0"} {
		if _, err := r.CheckDevice(t.Context(), sel, name); !errors.Is(err, workflow.ErrNoTargets) {
			t.Fatalf("selected %q outside exact target: %v", name, err)
		}
	}
	for i, row := range st.rows {
		if row.reads.Load() != before[i] {
			t.Fatalf("unexpected acquisition for %s", row.name)
		}
	}

}

func TestPeerEvidenceRequiresProvenanceAndCompatibleSamples(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		change    func(*report.Source)
		confirmed bool
	}{
		{"five minutes", func(s *report.Source) { s.CapturedAt = s.CapturedAt.Add(-5 * time.Minute) }, true},
		{"older", func(s *report.Source) { s.CapturedAt = s.CapturedAt.Add(-5*time.Minute - time.Nanosecond) }, false},
		{"cached", func(s *report.Source) { s.Cached = true }, false},
		{"reused", func(s *report.Source) { s.Origin = cache.SourceReused }, false},
		{"stale", func(s *report.Source) { s.Stale = true }, false},
		{"future", func(s *report.Source) { s.CapturedAt = time.Unix(1300, 0) }, false},
		{"legacy", func(s *report.Source) { s.TimeBasis = "" }, false},
		{"file timestamp", func(s *report.Source) { s.TimeBasis = report.TimeFile }, false},
		{"batch timestamp", func(s *report.Source) { s.TimeBasis = report.TimeBatch }, false},
		{"undated", func(s *report.Source) { s.CapturedAt = time.Time{} }, false},
		{"fallback", func(s *report.Source) { s.Origin = cache.SourceFallback }, false},
		{"wrong device", func(s *report.Source) { s.Identity = cache.IdentityMismatch }, false},
		{"other collection", func(s *report.Source) { s.BatchID = "other" }, false},
		{"other snapshot", func(s *report.Source) { s.Snapshot = evidence.DigestString("prior") }, false},
		{"other environment", func(s *report.Source) { s.Environment = "another" }, false},
		{"failed latest attempt", func(s *report.Source) { s.Reason = "failed" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			port := func(desc string) []baseline.Interface {
				return []baseline.Interface{{Name: "Ethernet1/1", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Description: desc, DescriptionLine: 5}}
			}
			src := &topologySource{rows: []*topologyDevice{
				{name: "A-SW01", role: baseline.WiredSwitch, ports: port("to A-SW02 Eth1/1"), customize: func(s *report.Source) { s.BatchID = "peer" }},
				{name: "A-SW02", role: baseline.WiredSwitch, ports: port("to A-SW01 Eth1/1"), customize: func(s *report.Source) { s.BatchID = "peer"; tc.change(s) }},
			}}
			cat, err := check.New()
			if err != nil {
				t.Fatal(err)
			}
			pol, err := policy.Decode([]byte("layers: [{name: default}]"))
			if err != nil {
				t.Fatal(err)
			}
			var link baseline.PortLink
			r, err := workflow.New(src, src, pol, cat, workflow.Options{Now: func() time.Time { return time.Unix(1001, 0) }, ObservedRules: func(p *baseline.Posture, _ evidence.Coverage, _ []assess.RuleOutcome) map[assess.RuleID][]string {
				link = p.Interfaces[0].Link
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			sel, err := device.ParseSelector("192.0.2.1")
			if err != nil {
				t.Fatal(err)
			}
			rep, err := r.CheckRules(t.Context(), sel, []assess.RuleID{"iface.edge"}, batch.Events[report.Device]{})
			if err != nil || len(rep.Devices) != 1 || link.Confirmed() != tc.confirmed || src.rows[1].live.Load() != 0 || src.rows[1].reads.Load() != 1 {
				t.Fatalf("peer %+v, %v", link, err)
			}
			if tc.confirmed {
				if link.PeerCapturedAt.IsZero() || !slices.Equal(rep.Devices[0].PeerCollections, []string{"peer"}) {
					t.Fatal("peer provenance not retained")
				}
			} else if link.Kind != baseline.LinkHint || len(rep.Devices[0].PeerCollections) != 0 || link.PeerEvidence != nil {
				t.Fatalf("invalid corroboration %+v", link)
			}
			if _, err := r.CheckRules(t.Context(), sel, []assess.RuleID{"ntp.servers"}, batch.Events[report.Device]{}); err != nil || src.rows[1].reads.Load() != 1 {
				t.Fatalf("unrelated rule consulted peer %v", err)
			}
		})
	}
}

func TestTopologyReleasesCompletedPairsDuringScan(t *testing.T) {
	t.Parallel()
	fleet := newOfflineFleet(130)
	var reads, started, finished atomic.Int32
	var firstFinished atomic.Int32
	for i := range fleet {
		read := fleet[i].Read
		fleet[i].Read = func(ctx context.Context) (string, report.Source, error) { reads.Add(1); return read(ctx) }
	}
	r := lifecycleRunner(t, fleet, vendors.New(nil), workflow.Options{Workers: 1})
	rep, err := r.CheckRules(t.Context(), device.Selector{}, []assess.RuleID{"iface.edge"}, batch.Events[report.Device]{
		Started: func(device.Device) { started.Add(1) },
		Finished: func(res batch.Result[report.Device]) {
			if res.Value.Device.ID == fleet[0].Device.ID {
				firstFinished.Store(reads.Load())
			}
			if res.State != batch.StateSucceeded || len(res.Value.PeerCollections) != 1 || res.Device.ID != res.Value.Device.ID {
				t.Errorf("device %s missing peer or final result", res.Device.ID)
			}
			finished.Add(1)
		},
	})
	n := int32(len(fleet))
	if err != nil || len(rep.Devices) != len(fleet) || firstFinished.Load() < 2 || firstFinished.Load() >= n || started.Load() != n || finished.Load() != n || reads.Load() != n {
		t.Fatalf("err %v reads %d started %d finished %d first pair ready after %d", err, reads.Load(), started.Load(), finished.Load(), firstFinished.Load())
	}
}

func TestTopologyNeverRetriesFailedSelectedPeerAsArchive(t *testing.T) {
	t.Parallel()
	fleet := newOfflineFleet(2)
	var archiveReads atomic.Int32
	read := fleet[1].Read
	fleet[1].Read = func(context.Context) (string, report.Source, error) { panic("failed selected read") }
	fleet[1].ReadArchived = func(ctx context.Context) (string, report.Source, error) { archiveReads.Add(1); return read(ctx) }
	r := lifecycleRunner(t, fleet, vendors.New(nil), workflow.Options{Workers: 1})
	rep, err := r.CheckRules(t.Context(), device.Selector{}, []assess.RuleID{"iface.edge"}, batch.Events[report.Device]{})
	if err != nil || archiveReads.Load() != 0 || len(rep.Devices) != 2 || len(rep.Devices[0].PeerCollections) > 0 || rep.Devices[1].Error != workflow.CodeInternal {
		t.Fatalf("selected peer retried: %d reads, %v", archiveReads.Load(), err)
	}
}

func TestTopologyRequiresCompleteInterfaceEvidenceOnBothEnds(t *testing.T) {
	t.Parallel()
	snapshot := func(s *report.Source) {
		s.Identity = ""
		s.Snapshot = evidence.DigestString("pinned")
		s.BatchID = "peer"
	}
	for _, tc := range []struct {
		name                      string
		partialLocal, partialPeer bool
	}{
		{"complete snapshot", false, false}, {"local partial", true, false}, {"peer partial", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			port := func(desc string) []baseline.Interface {
				return []baseline.Interface{{Name: "Ethernet1/1", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Description: desc, DescriptionLine: 5}}
			}
			src := &topologySource{rows: []*topologyDevice{
				{name: "A-SW01", role: baseline.WiredSwitch, ports: port("to A-SW02 Eth1/1"), customize: snapshot, partial: tc.partialLocal},
				{name: "A-SW02", role: baseline.WiredSwitch, ports: port("to A-SW01 Eth1/1"), customize: snapshot, partial: tc.partialPeer},
			}}
			var link baseline.PortLink
			r := lifecycleRunner(t, src, src, workflow.Options{ObservedRules: func(p *baseline.Posture, _ evidence.Coverage, _ []assess.RuleOutcome) map[assess.RuleID][]string {
				link = p.Interfaces[0].Link
				return nil
			}})
			sel, err := device.ParseSelector("192.0.2.1")
			if err != nil {
				t.Fatal(err)
			}
			_, err = r.CheckRules(t.Context(), sel, []assess.RuleID{"iface.edge"}, batch.Events[report.Device]{})
			want := baseline.LinkReciprocal
			if tc.partialLocal || tc.partialPeer {
				want = baseline.LinkHint
			}
			if err != nil || link.Kind != want || src.rows[1].live.Load() != 0 {
				t.Fatalf("link %+v want %s, err %v", link, want, err)
			}
		})
	}
}

func TestTopologyValidatesWholeFleetBeforeReading(t *testing.T) {
	t.Parallel()
	fleet := newOfflineFleet(66)
	fleet[len(fleet)-1].Device.ID = fleet[0].Device.ID
	var reads atomic.Int32
	read := fleet[0].Read
	fleet[0].Read = func(ctx context.Context) (string, report.Source, error) { reads.Add(1); return read(ctx) }
	r := lifecycleRunner(t, fleet, vendors.New(nil), workflow.Options{Workers: 1})
	_, err := r.CheckRules(t.Context(), device.Selector{}, []assess.RuleID{"iface.edge"}, batch.Events[report.Device]{})
	if !errors.Is(err, batch.ErrInvalid) || reads.Load() != 0 {
		t.Fatalf("duplicate identity accepted, reads=%d, err=%v", reads.Load(), err)
	}
}

func TestTopologyCancellationDuringDeferredEvaluation(t *testing.T) {
	t.Parallel()
	fleet := newOfflineFleet(130)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var reads atomic.Int32
	for i := range fleet {
		read := fleet[i].Read
		fleet[i].Read = func(ctx context.Context) (string, report.Source, error) { reads.Add(1); return read(ctx) }
	}
	r := lifecycleRunner(t, fleet, vendors.New(nil), workflow.Options{Workers: 1, ObservedRules: func(p *baseline.Posture, _ evidence.Coverage, _ []assess.RuleOutcome) map[assess.RuleID][]string {
		if p.Device.ID == fleet[0].Device.ID {
			cancel()
		}
		return nil
	}})
	finished := make(map[string]int)
	rep, err := r.CheckRules(ctx, device.Selector{}, []assess.RuleID{"iface.edge"}, batch.Events[report.Device]{
		Finished: func(res batch.Result[report.Device]) {
			finished[res.Device.ID]++
			if res.Device.ID != res.Value.Device.ID {
				t.Errorf("unfinished result for %s", res.Device.ID)
			}
		},
	})
	if !errors.Is(err, context.Canceled) || len(rep.Devices) != len(fleet) || int(reads.Load()) >= len(fleet) {
		t.Fatalf("cancel: err %v rows %d reads %d", err, len(rep.Devices), reads.Load())
	}
	for _, d := range rep.Devices {
		if finished[d.Device.ID] != 1 {
			t.Fatalf("%s finished %d times", d.Device.ID, finished[d.Device.ID])
		}
	}
}
