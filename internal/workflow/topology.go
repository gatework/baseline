package workflow

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

type topologyScan struct {
	index        linkIndex
	mu           sync.Mutex
	seen, needed map[string]bool
	pending      []*Extracted
}

// Compute interface claims outside the lock. Only the shared endpoint
// map and peer readiness depend on the order in which devices finish.
func (s *topologyScan) record(x Extracted, i int) {
	local := linkIndex{names: s.index.names, ends: make(map[endpoint]description)}
	var peers map[string]bool
	if i >= 0 {
		peers = make(map[string]bool)
	}
	local.observe(x, peers)
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, desc := range local.ends {
		if _, duplicate := s.index.ends[key]; duplicate {
			desc = description{}
		}
		s.index.ends[key] = desc
	}
	if i < 0 {
		return
	}
	s.seen[x.Device.ID] = true
	for id := range peers {
		if !s.seen[id] {
			s.needed[id] = true
			s.pending[i] = &x
		}
	}
	if s.pending[i] == nil {
		s.index.resolve(x.Extraction.Posture)
	}
}

func (s *topologyScan) archivedPeers(all []Target) []Target {
	var peers []Target
	for _, t := range all {
		if s.needed[t.Device.ID] && !s.seen[t.Device.ID] && t.Source.Status == backup.StatusAvailable && t.ReadArchived != nil {
			t.Read = t.ReadArchived
			peers = append(peers, t)
		}
	}
	return peers
}

// checkTargets evaluates a configuration as soon as its named peers are known.
// Only devices still awaiting reciprocal evidence retain their parsed configuration.
func (r *Runner) checkTargets(ctx context.Context, all, selected []Target, events batch.Events[report.Device], evaluate func(context.Context, int, Extracted) report.Device) ([]report.Device, error) {
	scan := topologyScan{index: newLinkIndex(all), seen: make(map[string]bool), needed: make(map[string]bool), pending: make([]*Extracted, len(selected))}
	readEvents, deferred := pendingEvents(events)
	results, err := runTargets(ctx, selected, r.o, readEvents, func(ctx context.Context, i int) report.Device {
		x := r.extract(ctx, selected[i])
		scan.record(x, i)
		if scan.pending[i] != nil {
			return report.Device{}
		}
		return evaluate(ctx, i, x)
	}, func(i int, code string) report.Device {
		scan.pending[i] = nil
		return evaluate(ctx, i, r.unavailable(selected[i], code))
	})
	if peers := scan.archivedPeers(all); err == nil && len(peers) > 0 {
		_, err = runTargets(ctx, peers, r.o, batch.Events[struct{}]{}, func(ctx context.Context, i int) struct{} {
			scan.record(r.extract(ctx, peers[i]), -1)
			return struct{}{}
		}, func(int, string) struct{} { return struct{}{} })
	}
	var waiting []Target
	var positions []int
	for i, x := range scan.pending {
		if x != nil {
			waiting = append(waiting, selected[i])
			positions = append(positions, i)
		}
	}
	if len(waiting) == 0 {
		return results, err
	}
	// The index is immutable now. Resolve independent pending devices under
	// the same cancellation and panic boundary as the first wave.
	var finish batch.Events[report.Device]
	if events.Finished != nil {
		finish.Finished = func(res batch.Result[report.Device]) {
			first := deferred[res.Device.ID]
			res.Started = first.Started
			res.Duration += first.Duration
			events.Finished(res)
		}
	}
	rows, finishErr := runTargets(ctx, waiting, r.o, finish, func(ctx context.Context, j int) report.Device {
		i := positions[j]
		x := scan.pending[i]
		scan.pending[i] = nil
		scan.index.resolve(x.Extraction.Posture)
		return evaluate(ctx, i, *x)
	}, func(j int, code string) report.Device {
		i := positions[j]
		return evaluate(ctx, i, r.unavailable(selected[i], code))
	})
	for j, i := range positions {
		results[i] = rows[j]
	}
	return results, errors.Join(err, finishErr)
}

// pendingEvents holds finish events for devices awaiting peer evidence until
// evaluation produces the report delivered to both progress and the caller.
func pendingEvents(events batch.Events[report.Device]) (batch.Events[report.Device], map[string]batch.Result[report.Device]) {
	if events.Finished == nil {
		return events, nil
	}
	deferred := make(map[string]batch.Result[report.Device])
	notify := events.Finished
	events.Finished = func(result batch.Result[report.Device]) {
		if result.State == batch.StateSucceeded && result.Value.Device.ID == "" {
			deferred[result.Device.ID] = result
			return
		}
		notify(result)
	}
	return events, deferred
}

// endpoint uses the immutable inventory ID and the shared interface comparison key.
type endpoint struct{ device, port string }

type description struct {
	batchID     string
	observed    time.Time
	environment string
	snapshot    evidence.Digest
	to          endpoint
	name        string // local interface spelling from its backup
	ref         evidence.SourceRef
}

type linkIndex struct {
	names map[string]device.Device // an empty ID marks an ambiguous inventory alias
	ends  map[endpoint]description // an empty description marks a duplicate interface
}

func newLinkIndex(all []Target) linkIndex {
	idx := linkIndex{names: make(map[string]device.Device), ends: make(map[endpoint]description)}
	for _, t := range all {
		name := strings.ToLower(t.Device.Name)
		short, _, fqdn := strings.Cut(name, ".")
		idx.addName(name, t.Device)
		if _, err := netip.ParseAddr(name); fqdn && err != nil {
			idx.addName(short, t.Device)
		}
	}
	return idx
}

func (idx linkIndex) addName(name string, d device.Device) {
	if name == "" {
		return
	}
	if _, exists := idx.names[name]; exists {
		idx.names[name] = device.Device{}
		return
	}
	idx.names[name] = d
}

func (idx linkIndex) observe(x Extracted, needed map[string]bool) {
	p := x.Extraction.Posture
	if p == nil || p.NAC.Wired != baseline.WiredSwitch {
		return
	}
	for i := range p.Interfaces {
		port := &p.Interfaces[i]
		if port.Kind != baseline.InterfacePhysical && port.Kind != baseline.InterfaceAggregate {
			continue
		}
		local := endpoint{p.Device.ID, profiles.Interfaces().Key(port.Name)}
		if _, duplicate := idx.ends[local]; duplicate {
			idx.ends[local] = description{}
			continue
		}
		link, to := idx.claim(p.Device, *port)
		if port.Link.Kind == "" {
			port.Link = link
		}
		// A differently named configuration cannot corroborate the inventory endpoint.
		if !corroborates(x.Source) || p.Hostname != "" && idx.names[strings.ToLower(p.Hostname)].ID != x.Device.ID {
			to = endpoint{}
		}
		ref := evidence.SourceRef{Device: x.Device.ID, Command: "configuration", Digest: x.Source.Digest, Line: port.DescriptionLine}
		idx.ends[local] = description{batchID: x.Source.BatchID, observed: x.Source.CapturedAt, environment: x.Source.Environment, snapshot: x.Source.Snapshot, to: to, name: port.Name, ref: ref}
		if needed != nil && to.device != "" && to.port != "" {
			needed[to.device] = true
		}
	}
}

// An undated or failed sample may supply a hint, never an exemption. A
// pinned import only corroborates a peer from that same historical snapshot.
func corroborates(s report.Source) bool {
	if s.Status != backup.StatusAvailable || s.Incomplete() || s.CapturedAt.IsZero() || !s.Digest.Valid() {
		return false
	}
	if !s.Origin.Available() {
		return false
	}
	return s.Identity == cache.IdentityMatched || s.Snapshot.Valid() && s.Identity == "" && s.Origin == cache.SourceStored
}

// A description must identify exactly one inventory peer and one port. Keep
// hostnames and interface names intact, including their hyphens, dots and slashes.
// Underscores are common separators in "TO_device_port" cabling labels.
var descriptionWords = regexp.MustCompile(`[[:alnum:]./-]+`)
var portSpelling = regexp.MustCompile(`(?i)^[a-z0-9-]*[a-z][a-z-]*\s*[0-9]+(?:[/:-][0-9]+)*$`)

func (idx linkIndex) claim(local device.Device, p baseline.Interface) (baseline.PortLink, endpoint) {
	if p.Description == "" {
		return baseline.PortLink{}, endpoint{}
	}
	var peer device.Device
	var remote string
	ambiguous, hint := false, false
	words := descriptionWords.FindAllString(p.Description, -1)
	for i := 0; i < len(words); i++ {
		w := words[i]
		if d, known := idx.names[strings.ToLower(w)]; known {
			if d.ID == local.ID {
				continue
			}
			hint = true
			ambiguous = ambiguous || d.ID == "" || peer.ID != "" && peer.ID != d.ID
			peer = d
			continue
		}
		hint = hint || strings.EqualFold(w, "uplink") || strings.EqualFold(w, "isl") || strings.EqualFold(w, "interconnect")
		if i+1 < len(words) && !profiles.Interfaces().Known(w) && words[i+1][0] >= '0' && words[i+1][0] <= '9' && profiles.Interfaces().Known(w+" "+words[i+1]) {
			i++
			w += " " + words[i]
		}
		if portSpelling.MatchString(w) && profiles.Interfaces().Known(w) {
			ambiguous = ambiguous || remote != "" && !profiles.Interfaces().Equal(remote, w)
			remote = w
		}
	}
	if !hint && !strings.Contains(p.Description, "上联") && !strings.Contains(p.Description, "互联") {
		return baseline.PortLink{}, endpoint{}
	}
	link := baseline.PortLink{Kind: baseline.LinkHint, Line: cmp.Or(p.DescriptionLine, p.Line)}
	if ambiguous || peer.ID == "" {
		return link, endpoint{}
	}
	link.Peer, link.RemotePort = peer.Name, remote
	return link, endpoint{peer.ID, profiles.Interfaces().Key(remote)}
}

func (idx linkIndex) resolve(p *baseline.Posture) {
	if p == nil {
		return
	}
	groups := make(map[string]baseline.PortLink)
	for i := range p.Interfaces {
		port := &p.Interfaces[i]
		local := endpoint{p.Device.ID, profiles.Interfaces().Key(port.Name)}
		a := idx.ends[local]
		b := idx.ends[a.to]
		if !port.Link.Confirmed() && a.ref.Line > 0 && b.ref.Line > 0 && b.to == local && a.environment == b.environment && a.snapshot == b.snapshot && a.observed.Sub(b.observed).Abs() <= 5*time.Minute {
			port.Link = baseline.PortLink{Kind: baseline.LinkReciprocal, Peer: port.Link.Peer, RemotePort: b.name,
				Line: a.ref.Line, PeerEvidence: &b.ref, PeerCapturedAt: b.observed, PeerBatchID: b.batchID}
		}
		if port.Kind == baseline.InterfaceAggregate {
			if _, duplicate := groups[local.port]; duplicate {
				groups[local.port] = baseline.PortLink{}
			} else {
				groups[local.port] = port.Link
			}
		}
	}
	for i := range p.Interfaces {
		port := &p.Interfaces[i]
		if port.Aggregate == "" || port.Link.Confirmed() {
			continue
		}
		if group := groups[profiles.Interfaces().Key(port.Aggregate)]; group.Confirmed() || port.Link.Kind == "" {
			port.Link = group
		}
	}
}
