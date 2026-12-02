package workflow

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/assess"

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
