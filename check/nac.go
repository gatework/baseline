package check

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
)

func nacRules() []Rule {
	f := facets(baseline.FacetNAC)
	return []Rule{
		assess.Check(meta("nac.dot1x", titleNACDot1x, assess.SeverityMedium, assess.CategorySecurity,
			facets(baseline.FacetWiredPorts), assess.Text("deployment", deploymentConsistent)),
			globalDot1x),
		portRule{assess.Check(meta("nac.ports", titleNACPorts, assess.SeverityMedium, assess.CategorySecurity,
			facets(baseline.FacetWiredPorts), assess.List("exempt_interfaces"), assess.List("exempt_descriptions"),
			assess.List("exempt_vlans")), nacPorts)},
		domainRule{assess.Check(meta("nac.domain", titleNACDomain, assess.SeverityMedium, assess.CategoryConfiguration, f,
			assess.Text("domain", "")), nacDomain)},
		assess.Check(meta("nac.method", titleNACMethod, assess.SeverityLow, assess.CategorySecurity, f,
			assess.Text("method", "eap")), nacMethod),
	}
}

func nacMethod(in Input) []assess.Finding {
	p := in.Model
	want := in.Params.Text("method")
	got := p.NAC.Method
	if !p.NAC.Dot1x || want == "" || strings.EqualFold(got, want) {
		return nil
	}
	f := found(p, device(p).Child("nac", "method"), p.NAC.Line, fixNAC, detailMethod, got, want)
	f.Expected, f.Actual = want, got
	reason := "mismatched"
	if got == "" {
		reason = "missing"
	}
	return []assess.Finding{withReason(f, reason)}
}

// interfaceRule enumerates the same scope for assessment and later comparison.
// A port outside the scope is not a successful check.
type interfaceRule struct {
	portRule

	applies func(baseline.Interface) bool
}

func interfaceRules() []Rule {
	rule := func(kind, title string, severity assess.Severity, category assess.Category, applies, fails func(baseline.Interface) bool) interfaceRule {
		m := meta(assess.RuleID("iface."+kind), title, severity, category, facets(baseline.FacetInterface),
			assess.List("exempt_descriptions"))
		return interfaceRule{portRule: portRule{assess.Check(m, func(in Input) []assess.Finding {
			return ports(in, kind, applies, fails)
		})}, applies: applies}
	}
	return []Rule{
		rule("edge", titleIfaceEdge, assess.SeverityLow, assess.CategoryConfiguration, baseline.Interface.EndHost,
			func(i baseline.Interface) bool { return !i.Edge }),
		rule("description", titleIfaceDescription, assess.SeverityInfo, assess.CategoryConfiguration, func(i baseline.Interface) bool {
			uplink := i.Kind == baseline.InterfacePhysical || i.Kind == baseline.InterfaceAggregate
			return uplink && !i.Shutdown && (i.Mode == baseline.PortTrunk || i.Mode == baseline.PortRouted)
		}, func(i baseline.Interface) bool { return i.Description == "" }),
		rule("vlan1", titleIfaceVLAN1, assess.SeverityLow, assess.CategorySecurity,
			func(i baseline.Interface) bool { return i.EndHost() && i.Mode == baseline.PortAccess },
			func(i baseline.Interface) bool { return i.AccessVLAN == 1 }),
	}
}

// A named peer with a concrete remote port needs independent corroboration.
// A generic description alone does not turn a local check into a peer check.
func requiresPeer(i baseline.Interface) bool {
	return i.Link.Kind == baseline.LinkHint && i.Link.Peer != "" && i.Link.RemotePort != ""
}

func exclusion(i baseline.Interface, applies func(baseline.Interface) bool, exempt []string) string {
	if requiresPeer(i) && !applies(i) {
		i.Link = baseline.PortLink{}
		if applies(i) && !anyGlob(exempt, i.Description) {
			return "peer_unverified"
		}
	}
	switch {
	case !applies(i):
		return "outside_scope"
	case i.Description != "" && anyGlob(exempt, i.Description):
		return "exempt_description"
	default:
		return ""
	}
}

// VisitObjects is called only after the engine has validated these overrides.
func (r interfaceRule) VisitObjects(p *baseline.Posture, policy assess.RulePolicy, visit func(subject assess.Subject, line int, skip string)) {
	exempt := policyList(policy, "exempt_descriptions")
	for _, i := range p.Interfaces {
		visit(assess.NewSubject("interface", i.Name), i.Line, exclusion(i, r.applies, exempt))
	}
}

type domainRule struct{ Rule }

func bindingKey(b baseline.NACDomain) string {
	return strings.TrimSpace(b.Method + " " + b.Binding)
}

// VisitObjects identifies the binding by path and authentication method.
// The observed domain is a mutable attribute, never the identity.
func (domainRule) VisitObjects(p *baseline.Posture, policy assess.RulePolicy, visit func(subject assess.Subject, line int, skip string)) {
	want, _ := policy.Params["domain"].(string)
	skip := ""
	if want == "" {
		skip = "no_expectation"
	}
	for _, b := range p.NAC.DomainBindings() {
		visit(assess.NewSubject("binding", bindingKey(b)), b.Line, skip)
	}
}

const (
	deploymentConsistent = "consistent"
	deploymentRequired   = "required"
	deploymentOff        = "off"
)

func globalDot1x(in Input) []assess.Finding {
	p := in.Model
	a := p.PortAccess
	if a == nil {
		a = assessPorts(p, portExceptions{}, nil, false)
	}
	d, want := a.Deployment, in.Params.Text("deployment")
	reason, detail := deploymentMismatch(d, want)
	if reason == "" {
		return nil
	}
	f := found(p, device(p).Child("nac", "dot1x"), d.GlobalLine, fixDeployment, "%s", detail)
	f.Expected, f.Actual = want, string(d.Configuration)
	f.Fields = append(f.Fields, evidence.Field{Key: "reason", Value: reason})
	f.Evidence = appendLines(f.Evidence, p, d.InventoryLine)
	for _, i := range d.Interfaces {
		f.Fields = append(f.Fields, evidence.Field{Key: "interface", Value: i.Name})
		f.Evidence = appendLines(f.Evidence, p, i.Line)
		if reason == "no_ready_ports" {
			f.Evidence = appendLines(f.Evidence, p, i.ShutdownLine, i.ControlLine)
		}
	}
	return []assess.Finding{f}
}

func deploymentMismatch(d baseline.WiredDeployment, want string) (reason, detail string) {
	if want == deploymentOff {
		if len(d.Interfaces) > 0 || (d.GlobalEnabled != nil && *d.GlobalEnabled) {
			return "unexpected_dot1x", detailUnexpectedDot1x
		}
		return "", ""
	}
	if d.GlobalEnabled == nil {
		return "", ""
	}
	global := *d.GlobalEnabled
	switch {
	case d.Configuration == baseline.WiredInterfacesOnly:
		return "global_disabled", fmt.Sprintf(detailStagedPorts, len(d.Interfaces))
	case want == deploymentRequired && !global && (d.Configuration != baseline.WiredIndeterminate || d.GlobalLine > 0):
		return "deployment_required", detailRequireDot1x
	case d.Configuration == baseline.WiredGlobalOnly:
		return "no_dot1x_interface", fmt.Sprintf(detailGlobalOnly, d.VisiblePorts)
	case d.Configuration == baseline.WiredConfigured && d.LocalReadyPorts == 0 && !d.Partial:
		return "no_ready_ports", detailNoReadyPorts
	}
	return "", ""
}

func nacPorts(in Input) []assess.Finding {
	p := in.Model
	a := p.PortAccess
	if a == nil {
		a = assessPorts(p, exceptions(in.Params.List), nil, true)
	}
	f := assess.Finding{Subject: device(p).Child("ports", "nac"), Remediation: &assess.Remediation{Summary: fixWired}}
	for _, port := range a.Ports {
		if port.State == baseline.PortFail {
			f.Fields = append(f.Fields, evidence.Field{Key: "interface", Value: port.Name})
			if len(port.Evidence) > 0 {
				f.Evidence = append(f.Evidence, port.Evidence[0])
			}
		}
	}
	return portFinding(f)
}

// ports aggregates the interfaces that bad selects, minus those whose
// description matches exempt_descriptions, into one finding per device.
func ports(in Input, kind string, applies, bad func(baseline.Interface) bool) []assess.Finding {
	p := in.Model
	exempt := in.Params.List("exempt_descriptions")
	f := assess.Finding{Subject: device(p).Child("ports", kind), Remediation: &assess.Remediation{Summary: fixInterface}}
	for _, i := range p.Interfaces {
		if bad(i) && exclusion(i, applies, exempt) == "" {
			f.Fields = append(f.Fields, evidence.Field{Key: "interface", Value: i.Name})
			f.Evidence = append(f.Evidence, sourceRef(p, i.Line))
		}
	}
	return portFinding(f)
}

func portFinding(f assess.Finding) []assess.Finding {
	if len(f.Fields) == 0 {
		return nil
	}
	f.Expected, f.Actual = "0", strconv.Itoa(len(f.Fields))
	f.Detail = fmt.Sprintf(detailPorts, len(f.Fields))
	return []assess.Finding{f}
}

type portRule struct{ Rule }

// SplitMembers keeps the original aggregate for unselected ports and
// gives each selected member its own identity and evidence.
func (portRule) SplitMembers(p *baseline.Posture, f assess.Finding, selected func(assess.Subject) bool) []assess.Finding {
	var parts []assess.Finding
	group := f
	group.Fields, group.Evidence = nil, nil
	root := device(p)
	for i, field := range f.Fields {
		sub := root.Child("interface", field.Value)
		var ref []evidence.SourceRef
		// Some imported observations have no source lines. Never attach
		// the evidence from a different port if the positions are unknown.
		if len(f.Evidence) == len(f.Fields) {
			ref = f.Evidence[i : i+1 : i+1]
		}
		if selected(sub) {
			member := f
			member.Subject, member.Fields, member.Evidence = sub, f.Fields[i:i+1:i+1], ref
			parts = append(parts, portFinding(member)...)
		} else {
			group.Fields = append(group.Fields, field)
			group.Evidence = append(group.Evidence, ref...)
		}
	}
	if len(parts) == 0 {
		return []assess.Finding{f}
	}
	return append(parts, portFinding(group)...)
}

func nacDomain(in Input) []assess.Finding {
	p := in.Model
	want := in.Params.Text("domain")
	if want == "" {
		return nil
	}
	// Keep one finding per unexpected domain, with all of its affected
	// bindings. This also covers an enabled authenticator with no domain.
	byDomain := make(map[string]int)
	var out []assess.Finding
	for _, b := range p.NAC.DomainBindings() {
		if strings.EqualFold(b.Domain, want) {
			continue
		}
		key := strings.ToLower(b.Domain)
		i, ok := byDomain[key]
		if !ok {
			sub := device(p).Child("nac", "domain")
			if b.Domain != "" {
				sub = device(p).Child("nac-domain", b.Domain)
			}
			f := found(p, sub, 0, fixNAC, detailDomain, b.Domain, want)
			reason := "mismatched"
			if b.Domain == "" {
				f.Detail = fmt.Sprintf(detailDomainUnset, want)
				reason = "missing"
			}
			f = withReason(f, reason)
			f.Expected, f.Actual = want, cmp.Or(b.Domain, valueUnset)
			i = len(out)
			byDomain[key] = i
			out = append(out, f)
		}
		out[i].Fields = append(out[i].Fields, evidence.Field{Key: "binding", Value: bindingKey(b)})
		out[i].Evidence = append(out[i].Evidence, sourceRef(p, b.Line))
		for _, line := range []int{b.EnableLine, b.BindingLine} {
			if line > 0 && line != b.Line {
				out[i].Evidence = append(out[i].Evidence, sourceRef(p, line))
			}
		}
	}
	return out
}

func policyList(policy assess.RulePolicy, name string) []string {
	var list []string
	switch values := policy.Params[name].(type) {
	case []string:
		list = values
	case []any:
		for _, v := range values {
			if text, ok := v.(string); ok {
				list = append(list, text)
			}
		}
	}
	return list
}
