package remediate

import (
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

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
		if d.RuleIncomplete(id) || !slices.ContainsFunc(d.Rules, func(r assess.RuleOutcome) bool { return r.Rule == id && r.State == assess.RuleRan }) {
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
		return a.aaaSatisfied(d, p, id, target.ServerGroup)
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

// An unused list left in the configuration cannot prove a management path.
func activeMethod(p *baseline.Posture, name string, rule assess.RuleID, deviation string) (baseline.MethodSet, bool) {
	var paths []baseline.ManagementPath
	switch {
	case rule == "aaa.command_authorization" || deviation == "deviation=method_none.command":
		paths = p.CommandAuthorizationPaths()
	case deviation == "function=command accounting":
		paths = p.CommandAccountingPaths()
	default:
		paths = p.ManagementPaths()
	}
	for _, path := range paths {
		if path.Name == name && path.Found {
			return path.Set, true
		}
	}
	return baseline.MethodSet{}, false
}

func (a Action) aaaSatisfied(d report.Device, p *baseline.Posture, id assess.RuleID, group string) bool {
	if p == nil {
		return false
	}
	var sub assess.Subject
	if err := sub.UnmarshalText([]byte(a.Subject)); err != nil {
		return false
	}
	if assess.NewSubject("device", d.Device.Label()).Child("aaa", sub.Key()).String() != a.Subject {
		return false
	}
	set, ok := activeMethod(p, sub.Key(), id, "")
	if !ok || len(set.Login) != 2 || !set.Login.Remote() || set.Login[0].Group != group || set.Login[1].Kind != baseline.MethodLocal {
		return false
	}
	servers := p.AAA.Servers(set.Login, "authentication")
	if len(servers) == 0 || slices.ContainsFunc(servers, func(s baseline.Server) bool { return !s.Keyed }) {
		return false
	}
	return !slices.ContainsFunc(d.Results, func(r report.Result) bool { return r.Finding.Rule == id && r.Finding.Subject.String() == a.Subject })
}
