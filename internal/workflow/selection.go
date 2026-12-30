package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/backup"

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

// NeedsPeers reports whether evaluating these rules can use archived peers.
// An empty selection means the complete catalog, including link corroboration.
func NeedsPeers(ids []assess.RuleID) bool {
	scope := ruleScope{selected: ids}
	return scope.wired() || slices.Contains(ids, "iface.edge") || slices.Contains(ids, "iface.vlan1")
}

func (s ruleScope) topology() bool {
	return NeedsPeers(s.selected)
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

// ReadView runs a bounded batch in one stable read-only generation.
type ReadView func(context.Context, []device.Device, func(context.Context) error) error

// Scan binds the target readers and their evidence to a single inventory.
// A later scan, even of the same directory, has a separate verification record.
type Scan struct {
	WithReadView ReadView
	Targets      []Target
	Observations func(context.Context, []device.Device, []report.Device) (backup.Observations, error)
}

// Selection binds the classified targets and the peer inventory to one source scan.
type Selection struct {
	scan    Scan
	targets []Target
}

// Observations returns the evidence from this selection's scan. Without
// checked rows it verifies just the requested devices for collection status.
func (s Selection) Observations(ctx context.Context, checked []report.Device) (backup.Observations, error) {
	if s.scan.Observations == nil {
		return backup.Observations{}, errors.New("workflow: no evidence reader")
	}
	devices := s.Devices()
	if checked != nil {
		return s.scan.Observations(ctx, devices, checked)
	}
	return withReadView(ctx, s.scan.WithReadView, devices, func(ctx context.Context) (backup.Observations, error) {
		return s.scan.Observations(ctx, devices, nil)
	})
}

// Preserve partial batch results on cancellation. A failed generation
// check invalidates the entire read, including otherwise successful rows.
func withReadView[T any](ctx context.Context, view ReadView, devices []device.Device, run func(context.Context) (T, error)) (T, error) {
	if view == nil {
		return run(ctx)
	}
	var result T
	var runErr error
	err := view(ctx, devices, func(ctx context.Context) error {
		result, runErr = run(ctx)
		return nil
	})
	if err != nil {
		var zero T
		return zero, errors.Join(runErr, err)
	}
	return result, runErr
}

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
	return Selection{scan: s.scan, targets: []Target{*match}}, nil
}

// Select captures the source once. Later checks use the read functions from that scan.
func (r *Runner) Select(ctx context.Context, sel device.Selector) (Selection, error) {
	scan, err := r.src.Scan(ctx)
	if err != nil {
		return Selection{}, err
	}
	if r.o.Classify != nil {
		scan.Targets = slices.Clone(scan.Targets)
		for i := range scan.Targets {
			scan.Targets[i].Device = r.o.Classify(scan.Targets[i].Device)
		}
	}
	ts, err := selectedTargets(scan.Targets, sel)
	return Selection{scan: scan, targets: ts}, err
}

// Devices returns the matching, classified inventory identities.
func (r *Runner) Devices(ctx context.Context, sel device.Selector) ([]device.Device, error) {
	selected, err := r.Select(ctx, sel)
	return selected.Devices(), err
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
