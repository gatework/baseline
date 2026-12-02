package remediate

import (
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

// Satisfied verifies the resource against a fresh, complete check. Community line
// numbers can shift after a migration, so disappearance at an old line is insufficient.
func (a Action) Satisfied(d report.Device, models ...*baseline.Posture) bool {
	if d.Error != "" || d.Source.Status != backup.StatusAvailable || !d.Source.Digest.Valid() || !d.Coverage.Complete(a.Requires...) || len(a.Rules) == 0 {
		return false
	}
	for _, id := range a.Rules {
		if !slices.ContainsFunc(d.Rules, func(r assess.RuleOutcome) bool { return r.Rule == id && r.State == assess.RuleRan }) {
			return false
		}
		var model *baseline.Posture
		if len(models) == 1 {
			model = models[0]
		}
		if !a.satisfiedRule(d, model, id) {
			return false
		}

	}
	return true
}

func (a Action) satisfiedRule(d report.Device, p *baseline.Posture, id assess.RuleID) bool {
	target := a.Targets[id]
	switch {
	case id == "nac.ports" && a.Port != "":
		if !deployed(d) || d.PortAccess == nil || d.PortAccess.Status != baseline.PortsEvaluated {
			return false
		}
		if d.Vendor == "comware" && target.Domain == "" {
			return false
		}
		if target.Domain != "" && (p == nil || !slices.ContainsFunc(p.Interfaces, func(i baseline.Interface) bool { return i.Name == a.Port && i.Dot1xDomain == target.Domain })) {
			return false
		}
		return slices.ContainsFunc(d.PortAccess.Ports, func(port baseline.PortDecision) bool {
			return port.Name == a.Port && port.State == baseline.PortPass && port.Shutdown == a.PortShutdown && port.Dot1x && port.Mode == baseline.PortAccess && port.Aggregate == "" && port.Enforcement == "" && port.Link.Kind == ""
		})
	case communityRule(id):
		return a.VerifiedCommunityLine > 0 && !slices.ContainsFunc(d.Results, func(r report.Result) bool {
			return r.Finding.Rule == id && slices.Contains(localLines(r.Finding.Evidence, d), a.VerifiedCommunityLine)
		})
	case id == "line.vty_ssh_only" && p != nil:
		return slices.ContainsFunc(p.LinesOf(baseline.LineVTY), func(l baseline.Line) bool {
			key := strings.TrimSpace("vty " + l.Range)
			sub := assess.NewSubject("device", d.Device.Label()).Child("line", key)
			return sub.String() == a.Subject && sshLine(l) && !l.Allows("telnet")
		})
	case id == "service.ssh_acl" && target.ACL != "":
		return a.boundSSH(p, target.ACL)
	case (id == "aaa.login_fallback" || id == "aaa.login_remote" || id == "aaa.servers") && target.ServerGroup != "":
		if p == nil {
			return false
		}
		var sub assess.Subject
		if err := sub.UnmarshalText([]byte(a.Subject)); err != nil {
			return false
		}
		set, ok := p.AAA.Set(sub.Key())
		return ok && set.Login.Remote() && set.Login[0].Group == target.ServerGroup && set.Login.Has(baseline.MethodLocal) && d.Status(id) == report.StatusPass
	default:
		return d.Status(id) == report.StatusPass
	}
}

func sshLine(l baseline.Line) bool { return l.Usable() && !l.ProtocolUnknown && l.Allows("ssh") }

func (a Action) boundSSH(p *baseline.Posture, acl string) bool {
	if p == nil || !p.Services.SSH.State.Enabled() || !p.HasACL(acl) || len(a.Resources) == 0 {
		return false
	}
	for _, key := range a.Resources {
		if key == "ssh-service" && p.Services.SSH.ACL == acl {
			continue
		}
		name, ok := strings.CutPrefix(key, "line:")
		if !ok || !slices.ContainsFunc(p.LinesOf(baseline.LineVTY), func(l baseline.Line) bool {
			return strings.TrimSpace("vty "+l.Range) == name && l.ACL == acl && sshLine(l)
		}) {
			return false
		}
	}
	return true
}

// Actionable checks that every reviewed violation is still open on the unchanged
// source. A different violating resource does not authorize work on a waived one.
func (a Action) Actionable(d report.Device, models ...*baseline.Posture) bool {
	if len(a.Rules) == 0 || !d.Coverage.Complete(a.Requires...) {
		return false
	}
	for _, id := range a.Rules {
		found := false
		for _, r := range d.Results {
			f := r.Finding
			if f.Rule != id {
				continue
			}
			if a.matches(f, d, models) {
				if !r.Open() {
					return false
				}
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (a Action) matches(f assess.Finding, d report.Device, models []*baseline.Posture) bool {
	matches := f.Subject.String() == a.Subject
	if communityRule(f.Rule) {
		lines := localLines(f.Evidence, d)
		matches = len(lines) > 0 && strings.HasSuffix(a.Subject, "/snmp-community-ref:line-"+strconv.Itoa(lines[0]))
		if a.CommunityIndex > 0 && len(models) == 1 && models[0] != nil {
			cs := models[0].SNMP.Communities
			matches = a.CommunityIndex <= len(cs) && len(lines) > 0 && cs[a.CommunityIndex-1].Line == lines[0]
		}
	}
	if a.Port != "" {
		matches = matches && slices.ContainsFunc(f.Fields, func(field evidence.Field) bool { return field.Key == "interface" && field.Value == a.Port })
	}
	return matches
}
