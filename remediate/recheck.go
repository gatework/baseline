package remediate

import (
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/backup"
)

// RecheckReceipt is the configuration evidence for one previously open object.
type RecheckReceipt struct {
	Device  string          `json:"device"`
	Rule    assess.RuleID   `json:"rule"`
	Subject assess.Subject  `json:"subject"`
	Port    string          `json:"interface,omitempty"`
	Before  evidence.Digest `json:"before,omitempty"`
	After   evidence.Digest `json:"after,omitempty"`
	State   string          `json:"state"`
}

// Recheck compares previously open findings against a fresh assessment of the same device.
func Recheck(old, now report.Device, p *baseline.Posture, before, after []report.Check) []RecheckReceipt {
	var out []RecheckReceipt
	for _, c := range before {
		i := slices.IndexFunc(after, func(other report.Check) bool { return other.ID == c.ID })
		state := "insufficient_evidence"
		if i >= 0 && p != nil {
			state = recheckState(old, now, c, after[i])
		}
		for _, r := range old.Results {
			if !r.Open() || r.Finding.Rule != c.ID {
				continue
			}
			ports := findingPorts(r.Finding)
			for _, port := range ports {
				receipt := RecheckReceipt{Device: old.Device.ID, Rule: c.ID, Subject: r.Finding.Subject, Port: port, Before: old.Source.Digest, After: now.Source.Digest, State: state}
				if state == "evaluated" {
					receipt.State = recheckObject(receipt, now, p)
					if receipt.State == "config_resolved" && after[i].Definition.Valid() && !c.Definition.Valid() {
						receipt.State = "insufficient_evidence"
					}
				}
				out = append(out, receipt)
			}
		}
	}
	return out
}

func findingPorts(f assess.Finding) []string {
	var ports []string
	if f.Rule == "nac.ports" || strings.HasPrefix(string(f.Rule), "iface.") {
		for _, field := range f.Fields {
			if field.Key == "interface" {
				ports = append(ports, field.Value)
			}
		}
	}
	if len(ports) == 0 {
		return []string{""}
	}
	return ports
}

func recheckObject(r RecheckReceipt, d report.Device, p *baseline.Posture) string {
	waived := false
	for _, f := range d.Results {
		if f.Finding.Rule == r.Rule && slices.Equal(f.Finding.Subject.Parts(), r.Subject.Parts()) && slices.Contains(findingPorts(f.Finding), r.Port) {
			if f.Open() {
				return "still_open"
			}
			waived = true
		}
	}
	if waived {
		return "waived"
	}
	if d.Status(r.Rule) == report.StatusIncomplete || !objectPresent(r, d, p) {
		return "insufficient_evidence"
	}
	return "config_resolved"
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
	case "snmp":
		return p.SNMP.State.Enabled()
	case "nac":
		return obj.Key == "dot1x" || p.NAC.Dot1x
	case "peer":
		return slices.ContainsFunc(p.Time.NTP, func(s baseline.Server) bool { return s.Host == obj.Key })
	case "account":
		return slices.ContainsFunc(p.Accounts, func(s baseline.Account) bool { return s.Name == obj.Key })
	case "aaa":
		_, ok := p.AAA.Set(obj.Key)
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

func recheckState(old, now report.Device, c, current report.Check) string {
	if !old.Source.Digest.Valid() || now.Source.Status != backup.StatusAvailable || !now.Source.Digest.Valid() || now.Error != "" || now.Device.ID != old.Device.ID || now.Device.Label() != old.Device.Label() || now.Vendor != old.Vendor || (!now.Source.CapturedAt.IsZero() && now.Source.CapturedAt.Before(old.Source.CapturedAt)) {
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
	a, err := PolicyFingerprint(old, []report.Check{c})
	if err != nil {
		return "insufficient_evidence"
	}
	b, err := PolicyFingerprint(now, []report.Check{current})
	if err != nil {
		return "insufficient_evidence"
	}
	if a != b || c.Definition.Valid() && c.Definition != current.Definition {
		return "policy_changed"
	}
	if !now.Coverage.Complete(current.Requires...) {
		return "insufficient_evidence"
	}
	switch now.Status(c.ID) {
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
