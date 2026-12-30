package remediate

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

type groupKey struct{ kind, subject, port string }

type group struct {
	open, waived bool
	action       Action
	subject      assess.Subject
	port         *baseline.PortDecision
}

type groupBuilder struct {
	device  report.Device
	posture *baseline.Posture
	checks  map[assess.RuleID]report.Check
	targets map[assess.RuleID]Target
	groups  map[groupKey]*group
	order   []groupKey
	saved   map[string]bool
}

func (b *groupBuilder) collect(r report.Result) {
	f := r.Finding
	c, ok := b.checks[f.Rule]
	if !ok {
		return
	}
	lines := localLines(f.Evidence, b.device)
	sub := f.Subject
	kind := string(f.Rule)
	if communityRule(f.Rule) && len(lines) > 0 {
		sub = assess.NewSubject("device", b.posture.Device.Label()).Child("snmp-community-ref", "line-"+strconv.Itoa(lines[0]))
		kind = "snmp_migration"
	}
	status, reason := b.disposition(r, c, lines, sub.Key())
	bindings := bindingsFor(b.device, r)
	add := func(port *baseline.PortDecision) {
		key := groupKey{kind: kind, subject: sub.String()}
		portLines := lines
		if port != nil {
			key.port = port.Name
			portLines = localLines(port.Evidence, b.device)
		}
		g := b.groups[key]
		if g == nil {
			g = &group{subject: sub, port: port, action: Action{Subject: sub.String(), Port: key.port}}
			if communityRule(f.Rule) && len(lines) > 0 {
				g.action.CommunityIndex = 1 + slices.IndexFunc(b.posture.SNMP.Communities, func(c baseline.Community) bool { return c.Line == lines[0] })
			}
			b.groups[key] = g
			b.order = append(b.order, key)
		}
		if port != nil {
			g.action.PortShutdown = port.Shutdown
		}
		g.open = g.open || r.Open()
		g.waived = g.waived || !r.Open()
		a := &g.action
		bindFindings(a, bindings, port)
		a.Rules = append(a.Rules, f.Rule)
		a.Requires = append(a.Requires, c.Requires...)
		a.Lines = append(a.Lines, portLines...)
		if status != "" && (a.Status == "" || status == NotApplicable) {
			a.Status, a.Reason = status, reason
		}
		if f.Rule == "nac.ports" && (port == nil || !deployed(b.device)) && a.Status == "" {
			a.Status, a.Reason = Blocked, "wired_deployment_unconfirmed"
		}
	}
	for _, port := range affectedPorts(f, b.device.PortAccess) {
		add(port)
	}
}

func bindFindings(a *Action, bindings map[string][]FindingBinding, port *baseline.PortDecision) {
	if port != nil {
		a.Findings = append(a.Findings, bindings[port.Name]...)
		return
	}
	for _, set := range bindings {
		a.Findings = append(a.Findings, set...)
	}
}

// An aggregate NAC finding identifies every failing physical port by name.
func affectedPorts(f assess.Finding, assessment *baseline.PortAssessment) []*baseline.PortDecision {
	if f.Rule == "nac.ports" && assessment != nil {
		names := map[string]bool{}
		for _, field := range f.Fields {
			if field.Key == "interface" {
				names[field.Value] = true
			}
		}
		var ports []*baseline.PortDecision
		for i := range assessment.Ports {
			port := &assessment.Ports[i]
			if port.State == baseline.PortFail && names[port.Name] {
				ports = append(ports, port)
			}
		}
		if len(ports) > 0 {
			return ports
		}
	}
	return []*baseline.PortDecision{nil}
}

func (b *groupBuilder) disposition(r report.Result, c report.Check, lines []int, subject string) (Status, string) {
	id := r.Finding.Rule
	switch {
	case !r.Open():
		return NotApplicable, "waived"
	case b.saved != nil && !b.saved[findingKey(r.Finding)]:
		return Blocked, "finding_not_reproduced"
	case b.device.RuleIncomplete(id) || b.device.Status(id) != report.StatusFail || !b.device.Coverage.Complete(c.Requires...):
		return Blocked, "incomplete_evidence"
	case b.targets[id].Hold || b.targets[id].Subjects[subject].Hold:
		return Blocked, "operator_hold"
	case communityRule(id) && !b.communityEvidenceComplete():
		return Blocked, "incomplete_evidence"
	case communityRule(id) && len(lines) == 0:
		return Blocked, "community_identity_missing"
	case id == "ntp.servers" && (slices.Contains(b.device.SiteParameters[id], "servers") || slices.Contains(b.device.SiteParameters[id], "endpoints")) && !targetFor(b.targets[id], subject).Approved:
		return Blocked, "site_target_unconfirmed"
	}
	return "", ""
}

func deployed(d report.Device) bool {
	w := d.WiredDeployment
	return w != nil && w.Configuration == baseline.WiredConfigured && !w.Partial && w.Expectation != "off"
}

func (b *groupBuilder) actions(render Renderer) []Action {
	d := b.device
	for _, res := range d.Results {
		b.collect(res)
	}
	var out []Action
	for _, k := range b.order {
		g := b.groups[k]
		a := g.action
		if g.open && g.waived {
			a.Status, a.Reason = Blocked, "related_finding_waived"
		}
		a.Findings = normalizedBindings(a.Findings)
		slices.Sort(a.Lines)
		a.Lines = slices.Compact(a.Lines)
		slices.Sort(a.Rules)
		a.Rules = slices.Compact(a.Rules)
		slices.Sort(a.Requires)
		a.Requires = slices.Compact(a.Requires)
		if a.Status == "" {
			result := RenderResult{Status: Blocked, Reason: "no_native_repair"}
			if render != nil {
				params := map[assess.RuleID]map[string]any{}
				for _, id := range a.Rules {
					_, _, params[id] = b.checks[id].Effective(d)
				}
				a.Targets = scopeTargets(b.targets, a.Rules, cmp.Or(a.Port, g.subject.Key()))
				result = render(RenderInput{Device: d, Posture: b.posture, Rules: a.Rules, Subject: g.subject, Port: g.port, Params: params, Lines: a.Lines, Targets: a.Targets})
				if result.WiredDomain != "" && slices.Contains(a.Rules, "nac.ports") {
					t := a.Targets["nac.ports"]
					t.Domain = result.WiredDomain
					a.Targets["nac.ports"] = t
				}
			}
			a.InputRequired, a.ManualDesign = result.InputRequired, result.ManualDesign
			a.Qualification = result.Qualification
			a.SourceACL = result.SourceACL
			a.Status, a.Reason, a.Stages, a.Resources = result.Status, result.Reason, result.Stages, result.Resources
		}
		out = append(out, a)
	}
	for _, r := range d.Rules {
		if _, ok := b.checks[r.Rule]; !ok || r.Findings > 0 {
			continue
		}
		switch status := d.Status(r.Rule); status {
		case report.StatusIncomplete, report.StatusError:
			out = append(out, Action{Rules: []assess.RuleID{r.Rule}, Subject: d.Device.ID, Status: Blocked, Reason: string(status)})
		case report.StatusDisabled, report.StatusNotApplicable, report.StatusUnsupported:
			out = append(out, Action{Rules: []assess.RuleID{r.Rule}, Subject: d.Device.ID, Status: NotApplicable, Reason: string(status)})
		case report.StatusPass, report.StatusFail, report.StatusWaived:
		}
	}
	blockConflicts(out)
	return out
}

func (b *groupBuilder) subjects(rule assess.RuleID) map[string]bool {
	found := map[string]bool{}
	for _, g := range b.groups {
		if slices.Contains(g.action.Rules, rule) {
			found[cmp.Or(g.action.Port, g.subject.Key())] = true
		}
	}
	return found
}

func targetFor(t Target, subject string) Target {
	if sub, ok := t.Subjects[subject]; ok {
		sub.Hold = sub.Hold || t.Hold
		t = sub
	}
	t.Subjects = nil
	return t
}

func scopeTargets(targets map[assess.RuleID]Target, rules []assess.RuleID, subject string) map[assess.RuleID]Target {
	out := map[assess.RuleID]Target{}
	for _, id := range rules {
		t, ok := targets[id]
		if !ok {
			continue
		}
		out[id] = targetFor(t, subject)
	}
	return out
}

// Distinct findings may still change the same native group or credential.
func blockConflicts(actions []Action) {
	owners := map[string]int{}
	for i := range actions {
		a := &actions[i]
		if a.Status != Ready && a.Status != Manual {
			continue
		}
		for _, id := range a.Rules {
			t := a.Targets[id]
			if t.Hold {
				a.Stages = nil
				a.Status, a.Reason = Blocked, "operator_hold"
			}
			if communityRule(id) {
				for _, ref := range []string{t.PreviousCredentialRef, t.CredentialRef} {
					if ref != "" {
						a.Resources = append(a.Resources, "snmp-credential:"+ref)
					}
				}
			}
		}
		slices.Sort(a.Resources)
		a.Resources = slices.Compact(a.Resources)
		for _, key := range a.Resources {
			if prev, ok := owners[key]; ok {
				actions[prev].Stages = nil
				actions[prev].Status, actions[prev].Reason = Blocked, "conflicting_repairs"
				a.Stages = nil
				a.Status, a.Reason = Blocked, "conflicting_repairs"
			} else {
				owners[key] = i
			}
		}
	}
}

// CommunityChecks lists the checks sharing one native community declaration.
// Migrating a declaration can change all of them, even if only one failed.
func CommunityChecks() []assess.RuleID {
	return []assess.RuleID{"snmp.community_acl", "snmp.default_community", "snmp.write_community"}
}

func communityRule(id assess.RuleID) bool {
	return slices.Contains(CommunityChecks(), id)
}

func (b *groupBuilder) communityEvidenceComplete() bool {
	for _, id := range CommunityChecks() {
		c, ok := b.checks[id]
		if !ok || b.device.RuleIncomplete(id) || !b.device.Coverage.Complete(c.Requires...) {
			return false
		}
		status := b.device.Status(id)
		if status != report.StatusPass && status != report.StatusFail && status != report.StatusWaived {
			return false
		}
	}
	return true
}

func localLines(refs []evidence.SourceRef, d report.Device) []int {
	var lines []int
	for _, r := range refs {
		if r.Device == d.Device.ID && r.Digest == d.Source.Digest && r.Line > 0 {
			lines = append(lines, r.Line)
		}
	}
	return lines
}

// findingKey deliberately omits display strings, which can change with localization.
func findingKey(f assess.Finding) string {
	b, _ := json.Marshal(struct {
		Rule     assess.RuleID
		Subject  assess.Subject
		Evidence []evidence.SourceRef
		Fields   []evidence.Field
	}{f.Rule, f.Subject, f.Evidence, f.Fields})
	return string(evidence.DigestOf(b))
}
