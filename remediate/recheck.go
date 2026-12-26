package remediate

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/parse"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

// RecheckReceipt is the configuration evidence for one previously open object.
type RecheckReceipt struct {
	Device      string          `json:"device"`
	Rule        assess.RuleID   `json:"rule"`
	Subject     assess.Subject  `json:"subject"`
	Port        string          `json:"interface,omitempty"`
	Before      evidence.Digest `json:"before,omitempty"`
	After       evidence.Digest `json:"after,omitempty"`
	State       string          `json:"state"`
	Deviation   string          `json:"deviation,omitempty"`
	Endpoint    string          `json:"endpoint,omitempty"`
	Reason      string          `json:"reason,omitempty"`
	PriorCount  int             `json:"prior_count"`
	OpenCount   int             `json:"open_count,omitempty"`
	WaivedCount int             `json:"waived_count,omitempty"`
}

// Recheck compares old findings with a fresh assessment. A nil current catalog
// denotes unavailable evidence. A loaded catalog may have retired a rule.
func Recheck(old, now report.Device, p *baseline.Posture, before, after []report.Check) []RecheckReceipt {
	rows, _ := RecheckContext(context.Background(), old, now, p, before, after)
	return rows
}

// RecheckContext checks each distinct previously open deviation in report order.
func RecheckContext(ctx context.Context, old, now report.Device, p *baseline.Posture, before, after []report.Check) ([]RecheckReceipt, error) {
	current := make(map[assess.RuleID]report.Check, len(after))
	for _, c := range after {
		current[c.ID] = c
	}
	statuses := now.CheckStatuses(after)
	index, err := indexDeviations(ctx, old, now)
	if err != nil {
		return nil, err
	}
	canClose := p != nil && p.Config != nil && sameDevice(p.Device, now.Device) && p.Config.RawDigest() == now.Source.Digest && freshForClosure(old.Source, now.Source)
	var rows []RecheckReceipt
	for _, c := range before {
		if len(index.keys[c.ID]) == 0 {
			continue
		}
		fresh, found := current[c.ID]
		state := "insufficient_evidence"
		if after != nil && !found {
			state = "policy_changed"
		} else if found && p != nil {
			state = recheckState(old, now, c, fresh, statuses[c.ID])
		}
		for _, key := range index.keys[c.ID] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			counts := index.observed[key]
			receipt := RecheckReceipt{Device: old.Device.ID, Rule: c.ID, Subject: index.subjects[key.subject], Port: key.port, Deviation: key.deviation, Endpoint: key.endpoint, PriorCount: index.prior[key], Before: old.Source.Digest, After: now.Source.Digest, State: state}
			if after != nil && !found {
				receipt.Reason = "rule_retired"
			}
			if state == "evaluated" {
				receipt.OpenCount, receipt.WaivedCount = counts.open, counts.waived
				switch {
				case counts.open > 0:
					receipt.State = "still_open"
				case counts.waived > 0:
					receipt.State = "waived"
				case !canClose || missingIdentity(key, index.ambiguous) || now.RuleIncomplete(c.ID) || !objectPresent(receipt, now, p) || fresh.Definition.Valid() && !c.Definition.Valid():
					receipt.State = "insufficient_evidence"
				default:
					receipt.State = "config_resolved"
				}
			}
			rows = append(rows, receipt)
		}
	}
	return rows, nil
}

type deviationKey struct {
	rule                               assess.RuleID
	subject, port, deviation, endpoint string
}
type deviationCounts struct{ open, waived int }

func tallyFinding(index map[deviationKey]deviationCounts, key deviationKey, open bool) {
	count := index[key]
	if open {
		count.open++
	} else {
		count.waived++
	}
	index[key] = count
}

// The empty deviation key represents the whole object, including for historical
// findings that recorded individual deviations only in human-readable details.
func deviationKeys(f assess.Finding) []deviationKey {
	subject, _ := f.Subject.MarshalText()
	key := deviationKey{rule: f.Rule, subject: string(subject)}
	for _, field := range f.Fields {
		switch field.Key {
		case "problem", "function", "deviation":
			key.deviation = field.Key + "=" + field.Value
		default:
			continue
		}
		break
	}
	var keys []deviationKey
	switch {
	case key.deviation == "problem=missing" || key.deviation == "problem=unexpected":
		for _, endpoint := range findingEndpoints(f, key.deviation) {
			key.endpoint = endpoint
			keys = append(keys, key)
		}
	case f.Rule == "nac.ports" || strings.HasPrefix(string(f.Rule), "iface."):
		for _, field := range f.Fields {
			if field.Key == "interface" {
				key.port = field.Value
				keys = append(keys, key)
			}
		}
	}
	if len(keys) == 0 {
		return []deviationKey{key}
	}
	return keys
}

func objectPresent(r RecheckReceipt, d report.Device, p *baseline.Posture) bool {
	if r.Port != "" {
		if r.Rule == "nac.ports" {
			return d.PortAccess != nil && slices.ContainsFunc(d.PortAccess.Ports, func(x baseline.PortDecision) bool { return x.Name == r.Port && x.State == baseline.PortPass })
		}
		return slices.ContainsFunc(p.Interfaces, func(i baseline.Interface) bool { return i.Name == r.Port })
	}
	parts := r.Subject.Parts()
	if len(parts) == 0 || parts[0].Kind != "device" || parts[0].Key != d.Device.Label() {
		return false
	}
	obj := parts[len(parts)-1]
	switch obj.Kind {
	case "clock", "logging", "feature", "device":
		return true
	case "block":
		return blockPresent(p, parts[1:])
	case "ntp":
		return obj.Key != "auth" || p.Time.NTPState.Enabled()
	case "snmp", "snmp-trap":
		return p.SNMP.State.Enabled()
	case "nac":
		return obj.Key == "dot1x" || p.NAC.Dot1x
	case "peer":
		return slices.ContainsFunc(p.Time.NTP, func(s baseline.Server) bool { return s.Host == obj.Key })
	case "account":
		return slices.ContainsFunc(p.Accounts, func(s baseline.Account) bool { return s.Name == obj.Key })
	case "aaa":
		_, ok := activeMethod(p, obj.Key, r.Rule, r.Deviation)
		return ok
	case "aaa-group":
		_, ok := p.AAA.Group(obj.Key)
		return ok
	case "line":
		return slices.ContainsFunc(p.Lines, func(l baseline.Line) bool {
			return strings.TrimSpace(string(l.Kind)+" "+l.Range) == obj.Key && l.Usable()
		})
	case "snmp-user":
		return slices.ContainsFunc(p.SNMP.Users, func(s baseline.SNMPUser) bool { return s.Name == obj.Key })
	case "service":
		return r.Rule != "service.ssh_acl" || p.Services.SSH.State.Enabled()
	}
	return false
}

func usableSource(src report.Source) bool {
	return src.Status == backup.StatusAvailable && src.Digest.Valid() && src.Origin != cache.SourceFallback && src.Reason == "" && (src.Attempt == nil || !src.Attempt.Failed())
}

// Old observations can demonstrate a remaining deviation, never its resolution.
func freshForClosure(before, after report.Source) bool {
	return !before.CapturedAt.IsZero() && after.CapturedAt.After(before.CapturedAt) && usableSource(after)
}

func recheckState(old, now report.Device, c, current report.Check, status report.Status) string {
	if !old.Source.Digest.Valid() || now.Source.Status != backup.StatusAvailable || !now.Source.Digest.Valid() || now.Error != "" || !sameDevice(old.Device, now.Device) || old.Source.Environment != now.Source.Environment || now.Vendor != old.Vendor || (!now.Source.CapturedAt.IsZero() && now.Source.CapturedAt.Before(old.Source.CapturedAt)) {
		return "insufficient_evidence"
	}
	// An omitted endpoint policy in pre-endpoint reports has the same default.
	if _, exists := c.Params["endpoints"]; !exists && (c.ID == "ntp.servers" || c.ID == "logging.hosts") {
		if e, ok := current.Params["endpoints"]; ok {
			c.Params = maps.Clone(c.Params)
			if c.Params == nil {
				c.Params = map[string]report.Parameter{}
			}
			c.Params["endpoints"] = e
		}
	}
	// Older observations can still establish an open deviation. The caller
	// requires a reviewed definition before accepting its disappearance.
	if !c.Definition.Valid() {
		current.Definition = ""
	}
	a, err := PolicyFingerprint(old, []report.Check{c})
	if err != nil {
		return "insufficient_evidence"
	}
	b, err := PolicyFingerprint(now, []report.Check{current})
	if err != nil {
		return "insufficient_evidence"
	}
	if a != b {
		return "policy_changed"
	}
	if !now.Coverage.Complete(current.Requires...) {
		return "insufficient_evidence"
	}
	switch status {
	case report.StatusPass, report.StatusFail, report.StatusWaived:
		return "evaluated"
	case report.StatusDisabled, report.StatusIncomplete, report.StatusNotApplicable, report.StatusError, report.StatusUnsupported:
		return "insufficient_evidence"
	}
	return "insufficient_evidence"
}

func blockPresent(p *baseline.Posture, parts []assess.SubjectPart) bool {
	if p.Config == nil {
		return false
	}
	parent := p.Config.Root()
	for _, part := range parts {
		if part.Kind != "block" {
			return false
		}
		var match *parse.Node
		for _, node := range parent.Children {
			if node.Text == part.Key && p.Config.Dialect().Mask(node.Text) == node.Text {
				if match != nil {
					return false
				}
				match = node
			}
		}
		if match == nil {
			return false
		}
		parent = match
	}
	return true
}

func missingIdentity(key deviationKey, ambiguous map[deviationKey]bool) bool {
	if key.deviation == "" {
		return false
	}
	if key.endpoint != "" {
		key.endpoint = ""
		if ambiguous[key] {
			return true
		}
	}
	key.deviation = ""
	return ambiguous[key]
}

type deviationIndex struct {
	observed  map[deviationKey]deviationCounts
	ambiguous map[deviationKey]bool
	prior     map[deviationKey]int
	keys      map[assess.RuleID][]deviationKey
	subjects  map[string]assess.Subject
}

func indexDeviations(ctx context.Context, old, now report.Device) (deviationIndex, error) {
	observed := make(map[deviationKey]deviationCounts)
	ambiguous := make(map[deviationKey]bool)
	for _, r := range now.Results {
		if err := ctx.Err(); err != nil {
			return deviationIndex{}, err
		}
		for _, key := range deviationKeys(r.Finding) {
			tallyFinding(observed, key, r.Open())
			if key.endpoint != "" {
				key.endpoint = ""
				tallyFinding(observed, key, r.Open())
			} else if key.deviation == "problem=missing" || key.deviation == "problem=unexpected" {
				ambiguous[key] = true
			}
			if key.deviation != "" {
				key.deviation = ""
				tallyFinding(observed, key, r.Open())
			} else {
				ambiguous[key] = true
			}
		}
	}
	groups := make(map[deviationKey]int)
	keys := make(map[assess.RuleID][]deviationKey)
	subjects := make(map[string]assess.Subject)
	for _, r := range old.Results {
		if err := ctx.Err(); err != nil {
			return deviationIndex{}, err
		}
		if !r.Open() {
			continue
		}
		for _, key := range deviationKeys(r.Finding) {
			if groups[key] == 0 {
				keys[key.rule] = append(keys[key.rule], key)
				subjects[key.subject] = r.Finding.Subject
			}
			groups[key]++
		}
	}

	return deviationIndex{observed: observed, ambiguous: ambiguous, prior: groups, keys: keys, subjects: subjects}, nil
}

// Earlier reports store lists joined with " > ". Only recover an address
// difference when every token is an IP literal; other legacy forms keep one
// receipt for the problem with its remaining count.
func findingEndpoints(f assess.Finding, problem string) []string {
	var endpoints []string
	for _, field := range f.Fields {
		if field.Key == "endpoint" {
			endpoints = append(endpoints, field.Value)
		}
	}
	if len(endpoints) > 0 {
		return endpoints
	}
	want, have := f.Expected, f.Actual
	if problem == "problem=unexpected" {
		want, have = have, want
	}
	known := map[string]bool{}
	for item := range strings.SplitSeq(have, " > ") {
		if item == "" && have == "" {
			continue
		}
		if _, err := netip.ParseAddr(item); err != nil {
			return nil
		}
		known[item] = true
	}
	for item := range strings.SplitSeq(want, " > ") {
		if _, err := netip.ParseAddr(item); err != nil {
			return nil
		}
		if !known[item] {
			endpoints = append(endpoints, item)
			known[item] = true
		}
	}
	return endpoints
}
