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

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
)

// Each synthetic backup has its own digest. The fake adapter supplies the
// vendor-neutral facts needed for checking the cross-device evidence.
type topologyDevice struct {
	name, hostname string
	role           baseline.WiredRole
	ports          []baseline.Interface
	missing        bool
	reads          atomic.Int32
	live           atomic.Int32
}

type topologySource struct {
	rows  []*topologyDevice
	scans atomic.Int32
}

func (s *topologySource) Scan(context.Context) ([]workflow.Target, error) {
	s.scans.Add(1)
	var targets []workflow.Target
	for i, row := range s.rows {
		d := device.Device{Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), Name: row.name}.Normalize()
		src := report.Source{Status: backup.StatusAvailable}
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
	return targets, nil
}

func (s *topologySource) For(d device.Device, _ string) (baseline.Extractor, bool) {
	return topologyExtractor{row: s.rows[int(d.Mgmt.As4()[3])-1]}, true
}

type topologyExtractor struct {
	fakeExtractor
	row *topologyDevice
}

func (e topologyExtractor) Extract(_ context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	p := &baseline.Posture{Device: d, Config: doc, Hostname: e.row.hostname, NAC: baseline.NAC{Wired: e.row.role}, Interfaces: slices.Clone(e.row.ports)}
	return baseline.NewTally(d.ID, "fake", e.Facets()...).Result(p), nil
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
	r, err := workflow.New(st, st, pol, catalog, workflow.Options{Observed: func(p *baseline.Posture, _ evidence.Coverage) map[assess.RuleID][]string {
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
