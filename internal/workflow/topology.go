package workflow

import (
	"cmp"
	"context"
	"net/netip"
	"regexp"
	"strings"
	"sync"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/iface"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

// checkTargets evaluates a configuration as soon as its named peers are known.
// Only devices still awaiting reciprocal evidence retain their parsed configuration.
func (r *Runner) checkTargets(ctx context.Context, all, selected []Target, policies []applied, checks []report.Check, scope ruleScope, events batch.Events[report.Device], models map[string]*baseline.Posture) ([]report.Device, error) {
	index := newLinkIndex(all)
	var mu sync.Mutex
	seen := make(map[string]bool)
	needed := make(map[string]bool)
	pending := make([]*Extracted, len(selected))
	readEvents, deferred := pendingEvents(events)
	results, err := runTargets(ctx, selected, r.o, readEvents, func(ctx context.Context, i int) report.Device {
		x := r.extract(ctx, selected[i])
		peers := make(map[string]bool)
		mu.Lock()
		if models != nil && x.Extraction.Posture != nil {
			models[x.Device.ID] = x.Extraction.Posture
		}
		index.observe(x, peers)
		seen[x.Device.ID] = true
		for id := range peers {
			if !seen[id] {
				needed[id] = true
				pending[i] = &x
			}
		}
		if pending[i] == nil {
			index.resolve(x.Extraction.Posture)
		}
		mu.Unlock()
		if pending[i] != nil {
			return report.Device{}
		}
		return r.evaluate(ctx, x, policies[i], checks, scope)
	}, func(i int, code string) report.Device {
		return r.evaluate(ctx, r.unavailable(selected[i], code), policies[i], checks, scope)
	})
	if err == nil {
		var peers []Target
		for _, t := range all {
			if needed[t.Device.ID] && !seen[t.Device.ID] && t.Source.Status == backup.StatusAvailable && t.ReadArchived != nil {
				t.Read = t.ReadArchived
				peers = append(peers, t)
			}
		}
		if len(peers) != 0 {
			_, err = runTargets(ctx, peers, r.o, batch.Events[struct{}]{}, func(ctx context.Context, i int) struct{} {
				x := r.extract(ctx, peers[i])
				mu.Lock()
				index.observe(x, nil)
				mu.Unlock()
				return struct{}{}
			}, func(int, string) struct{} { return struct{}{} })
		}
	}
	for i, x := range pending {
		if x == nil {
			continue
		}
		if ctx.Err() != nil {
			results[i] = r.evaluate(ctx, r.unavailable(selected[i], CodeCancelled), policies[i], checks, scope)
		} else {
			index.resolve(x.Extraction.Posture)
			results[i] = r.evaluate(ctx, *x, policies[i], checks, scope)
		}
		if res, ok := deferred[x.Device.ID]; ok {
			res.Value = results[i]
			events.Finished(res)
		}
	}
	return results, err
}

// pendingEvents holds finish events for devices awaiting peer evidence until
// evaluation produces the report delivered to both progress and the caller.
func pendingEvents(events batch.Events[report.Device]) (batch.Events[report.Device], map[string]batch.Result[report.Device]) {
	if events.Finished == nil {
		return events, nil
	}
	deferred := make(map[string]batch.Result[report.Device])
	var mu sync.Mutex
	notify := events.Finished
	events.Finished = func(result batch.Result[report.Device]) {
		if result.State == batch.StateSucceeded && result.Value.Device.ID == "" {
			mu.Lock()
			deferred[result.Device.ID] = result
			mu.Unlock()
			return
		}
		notify(result)
	}
	return events, deferred
}

// endpoint uses the immutable inventory ID and the shared interface comparison key.
type endpoint struct{ device, port string }

type description struct {
	to   endpoint
	name string // local interface spelling from its backup
	ref  evidence.SourceRef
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
		local := endpoint{p.Device.ID, iface.Key(port.Name)}
		if _, duplicate := idx.ends[local]; duplicate {
			idx.ends[local] = description{}
			continue
		}
		link, to := idx.claim(p.Device, *port)
		if port.Link.Kind == "" {
			port.Link = link
		}
		// A differently named configuration cannot corroborate the inventory endpoint.
		if p.Hostname != "" && idx.names[strings.ToLower(p.Hostname)].ID != x.Device.ID {
			to = endpoint{}
		}
		ref := evidence.SourceRef{Device: x.Device.ID, Command: "configuration", Digest: x.Source.Digest, Line: port.DescriptionLine}
		idx.ends[local] = description{to: to, name: port.Name, ref: ref}
		if needed != nil && to.device != "" && to.port != "" {
			needed[to.device] = true
		}
	}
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
		if i+1 < len(words) && !iface.Known(w) && words[i+1][0] >= '0' && words[i+1][0] <= '9' && iface.Known(w+" "+words[i+1]) {
			i++
			w += " " + words[i]
		}
		if portSpelling.MatchString(w) && iface.Known(w) {
			ambiguous = ambiguous || remote != "" && !iface.Equal(remote, w)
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
	return link, endpoint{peer.ID, iface.Key(remote)}
}

func (idx linkIndex) resolve(p *baseline.Posture) {
	if p == nil {
		return
	}
	groups := make(map[string]baseline.PortLink)
	for i := range p.Interfaces {
		port := &p.Interfaces[i]
		local := endpoint{p.Device.ID, iface.Key(port.Name)}
		a := idx.ends[local]
		b := idx.ends[a.to]
		if !port.Link.Confirmed() && a.ref.Line > 0 && b.ref.Line > 0 && b.to == local {
			port.Link = baseline.PortLink{Kind: baseline.LinkReciprocal, Peer: port.Link.Peer, RemotePort: b.name,
				Line: a.ref.Line, PeerEvidence: &b.ref}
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
		if group := groups[iface.Key(port.Aggregate)]; group.Confirmed() || port.Link.Kind == "" {
			port.Link = group
		}
	}
}
