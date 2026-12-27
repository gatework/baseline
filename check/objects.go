package check

import (
	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline"
)

type visitObject = func(subject assess.Subject, line int, skip string)
type scopeFunc func(*baseline.Posture, assess.RulePolicy, visitObject)

type objectRule struct {
	Rule
	visit scopeFunc
}

func (r objectRule) VisitObjects(p *baseline.Posture, policy assess.RulePolicy, visit visitObject) {
	r.visit(p, policy, visit)
}

// The subject is relative to the device. It must match the corresponding
// finding even when no finding was emitted on the previous run.
func objectScope(id assess.RuleID) scopeFunc {
	switch id {
	case "service.telnet":
		return singleton("service", "telnet", nil)
	case "service.http":
		return singleton("service", "http", nil)
	case "service.sshv1":
		return singleton("service", "sshv1", nil)
	case "service.ssh":
		return singleton("feature", "SSH", nil)
	case "service.ssh_acl":
		return singleton("service", "ssh", func(p *baseline.Posture) bool {
			return p.Services.SSH.State.Enabled() && p.SSHAccess() != baseline.AccessUnavailable
		})
	case "logging.enabled":
		return singleton("feature", "info-center", nil)
	case "logging.hosts":
		return singleton("logging", "servers", nil)
	case "logging.source":
		return singleton("logging", "source", nil)
	case "ntp.enabled":
		return singleton("feature", "NTP", nil)
	case "ntp.servers":
		return singleton("ntp", "servers", nil)
	case "ntp.auth":
		return singleton("ntp", "auth", nil)
	case "ntp.source":
		return ntpSourceScope
	case "clock.timezone":
		return singleton("clock", "timezone", nil)
	case "snmp.trap_hosts":
		return singleton("snmp-trap", "servers", snmpEnabled)
	case "snmp.location":
		return singleton("snmp", "location", snmpEnabled)
	case "snmp.v3_only":
		return singleton("snmp", "version", snmpEnabled)
	case "nac.dot1x":
		return singleton("nac", "dot1x", func(p *baseline.Posture) bool {
			return p.NAC.Wired != baseline.WiredOther && (p.PortAccess == nil || p.PortAccess.Deployment.Status != baseline.PortsNotApplicable)
		})
	case "nac.method":
		return methodScope
	case "line.vty_aaa", "line.vty_ssh_only", "line.idle_timeout", "line.console_auth":
		return lineScope(id)
	case "account.forbidden", "account.allowed", "account.password_hash", "account.password_set", "account.services":
		return accountScope(id)
	default:
		return nil
	}
}

func snmpEnabled(p *baseline.Posture) bool { return p.SNMP.State.Enabled() }

func singleton(kind, name string, applies func(*baseline.Posture) bool) scopeFunc {
	return func(p *baseline.Posture, _ assess.RulePolicy, visit visitObject) {
		skip := ""
		if applies != nil && !applies(p) {
			skip = "outside_scope"
		}
		visit(assess.NewSubject(kind, name), 0, skip)
	}
}

func methodScope(p *baseline.Posture, rp assess.RulePolicy, visit visitObject) {
	skip := ""
	if !p.NAC.Dot1x {
		skip = "outside_scope"
	} else if rp.Params["method"] == "" {
		skip = "no_expectation"
	}
	visit(assess.NewSubject("nac", "method"), p.NAC.Line, skip)
}

func ntpSourceScope(p *baseline.Posture, _ assess.RulePolicy, visit visitObject) {
	for _, peer := range p.Time.Sources() {
		sub := assess.NewSubject("ntp", "source")
		if peer.Host != "" {
			sub = sub.Child("peer", peer.Host)
		}
		visit(sub, peer.Line, "")
	}
}

func lineScope(id assess.RuleID) scopeFunc {
	return func(p *baseline.Posture, _ assess.RulePolicy, visit visitObject) {
		for _, l := range p.Lines {
			applies := l.Usable()
			switch id {
			case "line.console_auth":
				applies = l.Kind != baseline.LineVTY
			case "line.vty_aaa", "line.vty_ssh_only":
				applies = applies && l.Kind == baseline.LineVTY
			}
			skip := ""
			if !applies {
				skip = "outside_scope"
			}
			visit(assess.NewSubject("line", lineName(l)), l.Line, skip)
		}
	}
}

func accountScope(id assess.RuleID) scopeFunc {
	return func(p *baseline.Posture, rp assess.RulePolicy, visit visitObject) {
		noNames := id == "account.allowed" && len(policyList(rp, "names")) == 0
		for _, a := range p.Accounts {
			skip := ""
			switch id {
			case "account.allowed":
				if noNames {
					skip = "no_expectation"
				}
			case "account.password_hash":
				if !a.PasswordSet {
					skip = "outside_scope"
				}
			case "account.password_set":
				if !a.CanLogin() {
					skip = "outside_scope"
				}
			}
			visit(assess.NewSubject("account", a.Name), a.Line, skip)
		}
	}
}
