package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
)

// WaiverReview represents the possible reach of a declaration. It does not
// imply that the affected devices have actually violated the waived rule.
type WaiverReview struct {
	ID, Owner, Reason, Expires, State string
	Scope, Checks, Subject            string
	ScopeDevices                      int
}

// ReviewWaivers uses the same inclusive calendar date as ResolveFor. An
// unmatched active declaration is still visible to the local administrator.
func (p *Policy) ReviewWaivers(devices []device.Device, now time.Time, days int) []WaiverReview {
	rows := make([]WaiverReview, 0, len(p.waivers))
	today, end := now.Format(dateLayout), now.AddDate(0, 0, days).Format(dateLayout)
	for _, w := range p.waivers {
		v := WaiverReview{Scope: strings.Join(w.Scope, ", "), Checks: strings.Join(w.Checks, ", "), Subject: w.Subject, ID: w.ID, Owner: w.Owner, Reason: w.Reason, Expires: w.Expires, State: "active"}
		for _, d := range devices {
			if w.scope.Match(d) {
				v.ScopeDevices++
			}
		}
		switch {
		case w.Expires < today:
			v.State = "expired"
		case v.ScopeDevices == 0:
			v.State = "unmatched"
		case w.Expires <= end:
			v.State = "expiring"
		}
		rows = append(rows, v)
	}
	return rows
}

// RenewWaiver edits only the three reviewed fields. A shared alias must not
// change an unrelated layer or a second exception as a side effect.
func RenewWaiver(body []byte, id, owner, reason, expires, scope, check string, now time.Time) ([]byte, error) {
	p, err := Decode(body)
	if err != nil {
		return nil, err
	}
	idx := slices.IndexFunc(p.waivers, func(w Waiver) bool { return w.ID == id })
	if idx < 0 || strings.TrimSpace(owner) == "" || strings.TrimSpace(reason) == "" || strings.TrimSpace(scope) == "" || strings.TrimSpace(check) == "" {
		return nil, fmt.Errorf("%w: 请核对豁免编号、范围、检查项、责任人和理由", ErrInvalid)
	}
	w := p.waivers[idx]
	if !slices.Equal(w.Scope, []string{scope}) || !slices.Equal(w.Checks, []string{check}) ||
		!ExactScope(scope) || strings.ContainsAny(check, "*?[] ,\t\r\n") {
		return nil, fmt.Errorf("%w: 续期仅支持同一精确站点或设备的单项豁免", ErrInvalid)
	}
	if _, err = time.Parse(dateLayout, expires); err != nil || expires <= w.Expires || expires < now.Format(dateLayout) {
		return nil, fmt.Errorf("%w: 新到期日须晚于原到期日且不得早于今天", ErrInvalid)
	}
	var node yaml.Node
	if err = yaml.Unmarshal(body, &node); err != nil {
		return nil, err
	}
	if err = editRenewal(node.Content[0], idx, map[string]string{"owner": owner, "reason": reason, "expires": expires}); err != nil {
		return nil, err
	}
	data, err := yaml.Marshal(&node)
	if err != nil {
		return nil, err
	}
	if _, err = Decode(data); err != nil {
		return nil, err
	}
	return data, nil
}

func editRenewal(root *yaml.Node, index int, fields map[string]string) error {
	for i := 0; i+1 < len(root.Content); i += 2 {
		node := root.Content[i+1]
		if root.Content[i].Value != "waivers" || node.Kind != yaml.SequenceNode || index >= len(node.Content) || node.Anchor != "" {
			continue
		}
		row := node.Content[index]
		if row.Kind != yaml.MappingNode || row.Anchor != "" {
			break
		}
		for j := 0; j+1 < len(row.Content); j += 2 {
			key, value := row.Content[j].Value, row.Content[j+1]
			if v, ok := fields[key]; ok && value.Kind == yaml.ScalarNode && value.Anchor == "" {
				value.Tag, value.Value, value.Style = "!!str", v, yaml.DoubleQuotedStyle
				delete(fields, key)
			}
		}
		if len(fields) == 0 {
			return nil
		}
	}
	return fmt.Errorf("%w: 豁免必须包含显式且独立的字段", ErrInvalid)
}

// AddedExceptions counts new or extended potential exceptions, including
// rules passing on this evidence. A changed selector requires human review.
func (p *Policy) AddedExceptions(next *Policy, devices []device.Device, checks []assess.RuleID, now time.Time) int {
	prev := make(map[string]Waiver, len(p.waivers))
	for _, w := range p.waivers {
		prev[w.ID] = w
	}
	count := 0
	for _, w := range next.waivers {
		old, ok := prev[w.ID]
		if w.Expires < now.Format(dateLayout) || (len(checks) > 0 && !slices.ContainsFunc(checks, w.matchesCheck)) || !slices.ContainsFunc(devices, w.scope.Match) {
			continue
		}
		if !ok || old.Expires < w.Expires || !slices.Equal(old.Scope, w.Scope) || !slices.Equal(old.Checks, w.Checks) || old.Subject != w.Subject {
			count++
		}
	}
	return count
}
