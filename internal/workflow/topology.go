package workflow

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

type pendingDevice struct {
	sample    *Extracted
	remaining int
}

type topologyScan struct {
	index   linkIndex
	mu      sync.Mutex
	seen    map[string]bool
	waiting map[string][]int // unresolved peer ID -> selected positions
	pending []pendingDevice
	ready   []int
}

// Compute claims outside the lock. The last peer to arrive schedules a
// waiting device exactly once. No worker consumes another worker's sample.
func (s *topologyScan) record(x Extracted, i int) bool {
	local := linkIndex{names: s.index.names, ends: make(map[endpoint]description)}
	local.observe(x)
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, desc := range local.ends {
		if _, dup := s.index.ends[key]; dup {
			desc = description{}
		}
		s.index.ends[key] = desc
	}
	if i < 0 {
		return false
	}
	id := x.Device.ID
	s.seen[id] = true
	for _, j := range s.waiting[id] {
		s.pending[j].remaining--
		if s.pending[j].remaining == 0 {
			s.ready = append(s.ready, j)
		}
	}
	delete(s.waiting, id)
	for _, desc := range local.ends {
		peer := desc.to.device
		if peer != "" && !s.seen[peer] {
			s.waiting[peer] = append(s.waiting[peer], i)
			s.pending[i].remaining++
		}
	}
	if s.pending[i].remaining != 0 {
		// Only a deferred sample needs to outlive this call.
		s.pending[i].sample = new(x)
		return true
	}
	s.index.resolve(x.Extraction.Posture)
	return false
}

func (s *topologyScan) archivedPeers(all []Target, selected map[string]bool) []Target {
	var peers []Target
	for _, t := range all {
		if len(s.waiting[t.Device.ID]) != 0 && !selected[t.Device.ID] && t.Source.Status == backup.StatusAvailable && t.ReadArchived != nil {
			t.Read = t.ReadArchived
			peers = append(peers, t)
		}
	}
	return peers
}

// Keep batch's validation over the entire selection before splitting it.
// A failed selected read must never trigger a second archive read.
func readableIDs(selected []Target, width int) (map[string]bool, error) {
	selectedIDs := make(map[string]bool, len(selected))
	for _, t := range selected {
		if t.Source.Status != backup.StatusAvailable {
			continue
		}
		if len(selected) > width {
			if err := t.Device.Validate(); err != nil {
				return nil, fmt.Errorf("%w: %w", batch.ErrInvalid, err)
			}
			if selectedIDs[t.Device.ID] {
				return nil, fmt.Errorf("%w: duplicate device %s", batch.ErrInvalid, t.Device.ID)
			}
		}
		selectedIDs[t.Device.ID] = true
	}
	return selectedIDs, nil
}

// checkTargets drains completed peer dependencies between bounded read
// batches. A distant peer can still delay its own dependants, but unrelated
// pairs release their postures while the rest of the fleet is being read.
func (r *Runner) checkTargets(ctx context.Context, all, selected []Target, events batch.Events[report.Device], evaluate func(context.Context, int, Extracted) report.Device) ([]report.Device, error) {
	width := max(32, 4*cmp.Or(r.o.Workers, batch.DefaultWorkers))
	selectedIDs, err := readableIDs(selected, width)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	scan := topologyScan{index: newLinkIndex(all), seen: make(map[string]bool), waiting: make(map[string][]int), pending: make([]pendingDevice, len(selected))}
	readEvents, finish := pendingEvents(events)
	results := make([]report.Device, len(selected))
	// No worker is mutating the endpoint index during a drain.
	drain := func(positions []int) error {
		var waiting []Target
		active := positions[:0]
		for _, i := range positions {
			if scan.pending[i].sample != nil {
				waiting = append(waiting, selected[i])
				active = append(active, i)
			}
		}
		if len(active) == 0 {
			return nil
		}
		rows, err := runTargets(ctx, waiting, r.o, finish, func(ctx context.Context, j int) report.Device {
			i := active[j]
			x := scan.pending[i].sample
			scan.index.resolve(x.Extraction.Posture)
			return evaluate(ctx, i, *x)
		}, func(j int, code string) report.Device {
			i := active[j]
			return evaluate(ctx, i, r.unavailable(selected[i], code))
		})
		for j, i := range active {
			results[i] = rows[j]
			scan.pending[i].sample = nil
		}
		return err
	}
	for start := 0; start < len(selected); start += width {
		group := selected[start:min(start+width, len(selected))]
		rows, readErr := runTargets(ctx, group, r.o, readEvents, func(ctx context.Context, j int) report.Device {
			i := start + j
			x := r.extract(ctx, selected[i])
			if scan.record(x, i) {
				return report.Device{}
			}
			return evaluate(ctx, i, x)
		}, func(j int, code string) report.Device {
			i := start + j
			scan.pending[i].sample = nil
			return evaluate(ctx, i, r.unavailable(selected[i], code))
		})
		copy(results[start:], rows)
		if readErr != nil {
			cancel()
		}
		drainErr := drain(scan.ready)
		err = cmp.Or(err, readErr, drainErr)
		scan.ready = scan.ready[:0]
		if err != nil {
			cancel()
		}
	}
	if peers := scan.archivedPeers(all, selectedIDs); err == nil && len(peers) > 0 {
		_, err = runTargets(ctx, peers, r.o, batch.Events[struct{}]{}, func(ctx context.Context, i int) struct{} {
			scan.record(r.extract(ctx, peers[i]), -1)
			return struct{}{}
		}, func(int, string) struct{} { return struct{}{} })
	}
	for i, x := range scan.pending {
		if x.sample != nil {
			scan.ready = append(scan.ready, i)
		}
	}
	return results, errors.Join(err, drain(scan.ready))
}

// pendingEvents holds finish events for devices awaiting peer evidence until
// evaluation produces the report delivered to both progress and the caller.
func pendingEvents(events batch.Events[report.Device]) (batch.Events[report.Device], batch.Events[report.Device]) {
	var finish batch.Events[report.Device]
	if events.Finished == nil {
		return events, finish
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
	finish.Finished = func(res batch.Result[report.Device]) {
		first := deferred[res.Device.ID]
		delete(deferred, res.Device.ID)
		res.Started = first.Started
		res.Duration += first.Duration
		notify(res)
	}
	return events, finish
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

type peerName struct {
	id, name string
}

type linkIndex struct {
	names map[string]peerName      // an empty ID marks an ambiguous inventory alias
	ends  map[endpoint]description // an empty description marks a duplicate interface
}

func newLinkIndex(all []Target) linkIndex {
	idx := linkIndex{names: make(map[string]peerName, len(all)), ends: make(map[endpoint]description)}
	for i := range all {
		d := &all[i].Device
		peer := peerName{id: d.ID, name: d.Name}
		name := strings.ToLower(d.Name)
		idx.addName(name, peer)
		short, _, fqdn := strings.Cut(name, ".")
		if !fqdn {
			continue
		}
		if _, err := netip.ParseAddr(name); err != nil {
			idx.addName(short, peer)
		}
	}
	return idx
}

func (idx linkIndex) addName(name string, d peerName) {
	if name == "" {
		return
	}
	if _, exists := idx.names[name]; exists {
		idx.names[name] = peerName{}
		return
	}
	idx.names[name] = d
}

func (idx linkIndex) observe(x Extracted) {
	p := x.Extraction.Posture
	if p == nil || p.NAC.Wired != baseline.WiredSwitch {
		return
	}
	trusted := corroborates(x.Source, x.AssessedAt) && x.Extraction.Coverage.Complete(baseline.FacetInterface) &&
		(p.Hostname == "" || idx.names[strings.ToLower(p.Hostname)].id == x.Device.ID)
	for i := range p.Interfaces {
		port := &p.Interfaces[i]
		if port.Description == "" || port.Kind != baseline.InterfacePhysical && port.Kind != baseline.InterfaceAggregate {
			continue
		}
		link, to := idx.claim(p.Device.ID, *port)
		if port.Link.Kind == "" {
			port.Link = link
		}
		if !trusted || to.device == "" || to.port == "" || port.DescriptionLine <= 0 {
			continue
		}
		local := endpoint{p.Device.ID, profiles.Interfaces().Key(port.Name)}
		ref := evidence.SourceRef{Device: x.Device.ID, Command: "configuration", Digest: x.Source.Digest, Line: port.DescriptionLine}
		idx.ends[local] = description{batchID: x.Source.BatchID, observed: x.Source.CapturedAt, environment: x.Source.Environment, snapshot: x.Source.Snapshot, to: to, name: strings.Clone(port.Name), ref: ref}
	}
	if len(idx.ends) == 0 {
		return
	}
	// A second spelling, even without a description, invalidates a claim.
	// Count only endpoints with a claim instead of retaining every port.
	seen := make(map[string]bool, len(idx.ends))
	for i := range p.Interfaces {
		port := &p.Interfaces[i]
		if port.Kind != baseline.InterfacePhysical && port.Kind != baseline.InterfaceAggregate {
			continue
		}
		local := endpoint{p.Device.ID, profiles.Interfaces().Key(port.Name)}
		if _, ok := idx.ends[local]; !ok {
			continue
		}
		if seen[local.port] {
			delete(idx.ends, local)
		}
		seen[local.port] = true
	}
}

// A pinned import only corroborates a peer from that same historical snapshot.
// Reuse and weak times can still yield hints but cannot exempt an interface.
func corroborates(s report.Source, at time.Time) bool {
	return s.RecommendationEligible(at) && (s.Identity == cache.IdentityMatched || s.Snapshot.Valid() && s.Identity == "" && s.Origin == cache.SourceStored)
}

// A description must identify exactly one inventory peer and one port. Keep
// hostnames and interface names intact, including their hyphens, dots and slashes.
// Underscores are common separators in "TO_device_port" cabling labels.
var descriptionWords = regexp.MustCompile(`[[:alnum:]./-]+`)
var portSpelling = regexp.MustCompile(`(?i)^[a-z0-9-]*[a-z][a-z-]*\s*[0-9]+(?:[/:-][0-9]+)*$`)

func (idx linkIndex) claim(localID string, p baseline.Interface) (baseline.PortLink, endpoint) {
	if p.Description == "" {
		return baseline.PortLink{}, endpoint{}
	}
	var peer peerName
	var remote string
	ambiguous, hint := false, false
	words := descriptionWords.FindAllString(p.Description, -1)
	for i := 0; i < len(words); i++ {
		w := words[i]
		if d, known := idx.names[strings.ToLower(w)]; known {
			if d.id == localID {
				continue
			}
			hint = true
			ambiguous = ambiguous || d.id == "" || peer.id != "" && peer.id != d.id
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
	if ambiguous || peer.id == "" {
		return link, endpoint{}
	}
	link.Peer, link.RemotePort = peer.name, remote
	return link, endpoint{peer.id, profiles.Interfaces().Key(remote)}
}

func (idx linkIndex) resolve(p *baseline.Posture) {
	if p == nil {
		return
	}
	groups := make(map[string]baseline.PortLink)
	for i := range p.Interfaces {
		port := &p.Interfaces[i]
		if port.DescriptionLine <= 0 && port.Kind != baseline.InterfaceAggregate {
			continue
		}
		local := endpoint{p.Device.ID, profiles.Interfaces().Key(port.Name)}
		a := idx.ends[local]
		b := idx.ends[a.to]
		if !port.Link.Confirmed() && a.ref.Line > 0 && b.ref.Line > 0 && b.to == local && a.environment == b.environment && a.snapshot == b.snapshot && a.batchID == b.batchID && a.observed.Sub(b.observed).Abs() <= 5*time.Minute {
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
