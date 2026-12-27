package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/baseline/report"
)

// Selection errors distinguish unknown names from valid filters that do not overlap.
var (
	ErrUnknownTopic = errors.New("unknown topic")
	ErrUnknownCheck = errors.New("unknown check")
	ErrNoChecks     = errors.New("no checks match both topic and check selections")
)

// SelectChecks resolves topic names and exact check IDs in catalog order.
// Multiple names in one filter are alternatives. When both filters are set,
// a check must match both. Empty filters select the whole catalog.
func SelectChecks(metas []assess.Meta, topics, checks []string) ([]assess.RuleID, error) {
	topicNames := make(map[string]bool)
	checkIDs := make(map[string]bool, len(metas))
	for _, m := range metas {
		topicNames[report.Topic(m.ID)] = false
		checkIDs[string(m.ID)] = false
	}
	for _, value := range topics {
		name := strings.ToLower(strings.TrimSpace(value))
		if _, known := topicNames[name]; !known {
			return nil, fmt.Errorf("%w %q", ErrUnknownTopic, value)
		}
		topicNames[name] = true
	}
	for _, value := range checks {
		id := strings.TrimSpace(value)
		if _, known := checkIDs[id]; !known {
			return nil, fmt.Errorf("%w %q", ErrUnknownCheck, value)
		}
		checkIDs[id] = true
	}
	ids := make([]assess.RuleID, 0, len(metas))
	for _, m := range metas {
		if (len(topics) == 0 || topicNames[report.Topic(m.ID)]) && (len(checks) == 0 || checkIDs[string(m.ID)]) {
			ids = append(ids, m.ID)
		}
	}
	if len(ids) == 0 && (len(topics) > 0 || len(checks) > 0) {
		return nil, ErrNoChecks
	}
	return ids, nil
}

// ruleScope keeps full-catalog policy validation separate from the rules
// and waivers requested for this run.
type ruleScope struct {
	known, selected []assess.RuleID
	excluded        map[assess.RuleID]bool
}

func (s ruleScope) wired() bool {
	return len(s.selected) == 0 || slices.Contains(s.selected, "nac.ports") || slices.Contains(s.selected, "nac.dot1x")
}

// EndHost consumes confirmed links in the edge and VLAN 1 rules.
func (s ruleScope) topology() bool {
	return s.wired() || !s.excluded["iface.edge"] || !s.excluded["iface.vlan1"]
}

func (r *Runner) ruleScope(ids []assess.RuleID) (ruleScope, error) {
	scope := ruleScope{known: r.catalog.IDs()}
	if len(ids) == 0 {
		return scope, nil
	}
	scope.excluded = make(map[assess.RuleID]bool, len(scope.known))
	for _, id := range scope.known {
		scope.excluded[id] = true
	}
	for _, id := range ids {
		if _, ok := r.catalog.Lookup(id); !ok {
			return ruleScope{}, fmt.Errorf("%w %q", ErrUnknownCheck, id)
		}
		delete(scope.excluded, id)
	}
	if len(scope.excluded) > 0 {
		scope.selected = slices.Clone(ids)
	}
	return scope, nil
}

// Selection binds the classified targets and the peer inventory to one source scan.
type Selection struct{ all, targets []Target }

// Devices lists the selected identities, including rows with unavailable configurations.
func (s Selection) Devices() []device.Device {
	out := make([]device.Device, len(s.targets))
	for i, t := range s.targets {
		out[i] = t.Device.Clone()
	}
	return out
}

// ForDevice narrows the captured selection while retaining its peer inventory.
func (s Selection) ForDevice(d device.Device) (Selection, error) {
	var match *Target
	for i := range s.targets {
		t := &s.targets[i]
		if device.Compare(t.Device, d) != 0 || t.Device.Name != d.Name {
			continue
		}
		if match != nil {
			return Selection{}, fmt.Errorf("workflow: ambiguous target %q", d.ID)
		}
		match = t
	}
	if match == nil {
		return Selection{}, ErrNoTargets
	}
	return Selection{all: s.all, targets: []Target{*match}}, nil
}

// Select captures the source once. Later checks use the read functions from that scan.
func (r *Runner) Select(ctx context.Context, sel device.Selector) (Selection, error) {
	all, err := r.allTargets(ctx)
	if err != nil {
		return Selection{}, err
	}
	ts, err := selectedTargets(all, sel)
	return Selection{all: all, targets: ts}, err
}

// Devices returns the matching, classified inventory identities.
func (r *Runner) Devices(ctx context.Context, sel device.Selector) ([]device.Device, error) {
	selected, err := r.Select(ctx, sel)
	return selected.Devices(), err
}

func (r *Runner) allTargets(ctx context.Context) ([]Target, error) {
	all, err := r.src.Scan(ctx)
	if err != nil || r.o.Classify == nil {
		return all, err
	}
	all = slices.Clone(all)
	for i := range all {
		all[i].Device = r.o.Classify(all[i].Device)
	}
	return all, nil
}

func selectedTargets(all []Target, sel device.Selector) ([]Target, error) {
	out := make([]Target, 0, len(all))
	for _, t := range all {
		if !t.PeerOnly && sel.Match(t.Device) {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoTargets
	}
	return out, nil
}
