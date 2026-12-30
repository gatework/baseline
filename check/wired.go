package check

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
)

// WiredAccess combines device intent, extraction coverage and interface policy.
// An intended shutdown retains device evidence and suppresses rollout findings.
func WiredAccess(p *baseline.Posture, cov evidence.Coverage, policy assess.Policy, layers map[assess.RuleID]map[string]string) *baseline.PortAssessment {
	if !cov.Complete(baseline.FacetWiredPorts) {
		return nil
	}
	rp := policy.Rules["nac.ports"]
	expectation, _ := policy.Rules["nac.dot1x"].Params["deployment"].(string)
	off := expectation == deploymentOff
	if off {
		rp.Enabled = new(false)
	}
	a := WiredPorts(p, rp, layers["nac.ports"])
	a.Deployment.Expectation = cmp.Or(expectation, deploymentConsistent)
	a.Deployment.PolicyLayer = layers["nac.dot1x"]["deployment"]
	if p.NAC.Wired == baseline.WiredSwitch {
		if cov.Status(baseline.FacetInterface) == evidence.StatusPartial || cov.Status(baseline.FacetNAC) == evidence.StatusPartial {
			a.MarkPartial()
		}
		if off {
			a.Status, a.Reason = baseline.PortsNotApplicable, "deployment_expected_off"
		}
	}
	return a
}

// WiredPorts evaluates unconditional interface observations and the supplied port
// exclusions. WiredAccess also applies the device's deployment expectation.
func WiredPorts(p *baseline.Posture, rp assess.RulePolicy, layers map[string]string) *baseline.PortAssessment {
	list := func(key string) []string {
		switch v := rp.Params[key].(type) {
		case []string:
			return v
		case []any:
			values := make([]string, 0, len(v))
			for _, item := range v {
				if s, ok := item.(string); ok {
					values = append(values, s)
				}
			}
			return values
		default:
			return nil
		}
	}
	return assessPorts(p, exceptions(list), layers, rp.Enabled == nil || *rp.Enabled)
}

type portExceptions struct {
	names        []string
	descriptions []string
	vlans        []string
}

func exceptions(list func(string) []string) portExceptions {
	return portExceptions{names: list("exempt_interfaces"), descriptions: list("exempt_descriptions"), vlans: list("exempt_vlans")}
}

func (e portExceptions) match(i baseline.Interface) (key, value string) {
	for _, pattern := range e.names {
		if portMatches(pattern, i.Name) || (i.Aggregate != "" && portMatches(pattern, i.Aggregate)) {
			return "exempt_interfaces", pattern
		}
	}
	for _, pattern := range e.descriptions {
		if i.Description != "" && globMatch(pattern, i.Description) {
			return "exempt_descriptions", pattern
		}
	}
	if vlan := strconv.Itoa(i.AccessVLAN); i.Mode == baseline.PortAccess && i.AccessVLAN > 0 && slices.Contains(e.vlans, vlan) {
		return "exempt_vlans", vlan
	}
	return "", ""
}

func portMatches(pattern, name string) bool {
	return globMatch(profiles.Interfaces().Key(pattern), profiles.Interfaces().Key(name)) || globMatch(pattern, profiles.Interfaces().Short(name)) || globMatch(pattern, name)
}

// assessPorts uses interface order from the configuration. Logical bundles
// supply context; the physical port is always the unit counted and explained.
func assessPorts(p *baseline.Posture, policy portExceptions, layers map[string]string, enabled bool) *baseline.PortAssessment {
	index := indexInterfaces(p.Interfaces)
	deployment := index.deployment(p)
	a := &baseline.PortAssessment{Deployment: deployment, Status: deployment.Status, Reason: deployment.Reason}
	if p.NAC.Wired != baseline.WiredSwitch {
		return a
	}
	triggered := len(deployment.Interfaces) > 0
	seen := make(map[string]bool)
	for _, i := range p.Interfaces {
		if i.Kind != baseline.InterfacePhysical {
			continue
		}
		key, aggregate := profiles.Interfaces().Key(i.Name), profiles.Interfaces().Key(i.Aggregate)
		i, g := index.effective(i)
		if i.Mode == baseline.PortRouted || seen[key] {
			continue
		}
		seen[key] = true
		duplicate, duplicateGroup := len(index.repeated[key]) > 0, len(index.repeated[aggregate]) > 0
		if i.Mode != baseline.PortUnknown && !duplicate {
			a.Deployment.VisiblePorts++
			a.Deployment.InventoryLine = cmp.Or(a.Deployment.InventoryLine, i.Line)
		}
		if !triggered {
			continue
		}
		d := localPort(p, i, g)
		recordReadiness(&a.Deployment, d.State, i.Shutdown || g.Shutdown, duplicate || duplicateGroup || requiresPeer(i))
		if !enabled {
			continue
		}
		d = applyPortPolicy(d, p, i, g, policy, layers)
		index.applyDuplicates(&d, p, key, aggregate)
		a.Ports = append(a.Ports, d)
	}
	finishPortScope(a, enabled, index.hasPhysical)
	return a
}

func finishPortScope(a *baseline.PortAssessment, enabled, hasPhysical bool) {
	d := &a.Deployment
	switch {
	case len(d.Interfaces) == 0 && d.Status == baseline.PortsEvaluated:
		a.Status, a.Reason = baseline.PortsNotApplicable, "no_dot1x_interface"
	case len(d.Interfaces) > 0 && enabled && len(a.Ports) == 0:
		a.Status, a.Reason = baseline.PortsNotApplicable, "no_l2_ports"
	case len(a.Ports) > 0 && !slices.ContainsFunc(a.Ports, func(p baseline.PortDecision) bool {
		return p.State != baseline.PortExcluded && p.State != baseline.PortInterconnect
	}):
		a.Status, a.Reason = baseline.PortsNotApplicable, "no_required_ports"
	}
	if d.Partial && d.LocalReadyPorts == 0 && d.GlobalEnabled != nil && *d.GlobalEnabled {
		d.Status, d.Reason = baseline.PortsUnknown, "partial_config"
	}
	if !hasPhysical {
		a.MarkPartial()
	}
}

func recordReadiness(d *baseline.WiredDeployment, state string, down, ambiguous bool) {
	if down {
		return
	}
	switch {
	case ambiguous || state == baseline.PortUncertain:
		d.Partial = true
	case state == baseline.PortPass:
		d.LocalReadyPorts++
	}
}

type interfaceIndex struct {
	groups      map[string]baseline.Interface
	repeated    map[string][]int
	hasPhysical bool
}

// applyDuplicates marks conflicting definitions unless a confirmed interconnect
// already establishes why a duplicated aggregate is outside port enforcement.
func (x interfaceIndex) applyDuplicates(d *baseline.PortDecision, p *baseline.Posture, key, aggregate string) {
	if d.Reason == "exempt_interfaces" {
		return
	}
	switch {
	case len(x.repeated[key]) != 0:
		d.State, d.Reason = baseline.PortUncertain, "duplicate_interface"
		d.Evidence = appendLines(d.Evidence, p, x.repeated[key]...)
	case len(x.repeated[aggregate]) != 0 && !d.Link.Confirmed():
		d.State, d.Reason = baseline.PortUncertain, "duplicate_aggregate"
		d.Evidence = appendLines(d.Evidence, p, x.repeated[aggregate]...)
	}
}

// indexInterfaces retains every conflicting header for an ambiguous interface.
func indexInterfaces(ports []baseline.Interface) interfaceIndex {
	groups, repeated := make(map[string]baseline.Interface), make(map[string][]int)
	headers := make(map[string]int)
	hasPhysical := false
	for _, port := range ports {
		if port.Kind != baseline.InterfacePhysical && port.Kind != baseline.InterfaceAggregate {
			continue
		}
		hasPhysical = hasPhysical || port.Kind == baseline.InterfacePhysical
		key := profiles.Interfaces().Key(port.Name)
		if first, ok := headers[key]; ok {
			if len(repeated[key]) == 0 {
				repeated[key] = []int{first}
			}
			repeated[key] = append(repeated[key], port.Line)
			continue
		}
		headers[key] = port.Line
		if port.Kind == baseline.InterfaceAggregate {
			groups[key] = port
		}
	}
	return interfaceIndex{groups: groups, repeated: repeated, hasPhysical: hasPhysical}
}

func (x interfaceIndex) effective(i baseline.Interface) (baseline.Interface, baseline.Interface) {
	aggregate := profiles.Interfaces().Key(i.Aggregate)
	g := x.groups[aggregate]
	if len(x.repeated[aggregate]) > 0 {
		i.Mode, i.AccessVLAN, i.AccessVLANLine = baseline.PortUnknown, 0, 0
	} else if g.Mode != baseline.PortUnknown {
		i.Mode, i.AccessVLAN, i.AccessVLANLine = g.Mode, g.AccessVLAN, g.AccessVLANLine
	}
	return i, g
}

func (x interfaceIndex) deployment(p *baseline.Posture) baseline.WiredDeployment {
	d := baseline.WiredDeployment{}
	if p.NAC.Wired != baseline.WiredSwitch {
		d.Configuration, d.Status, d.Reason = baseline.WiredIndeterminate, baseline.PortsUnknown, "platform_unknown"
		if p.NAC.Wired == baseline.WiredOther {
			d.Configuration, d.Status, d.Reason = baseline.WiredNotApplicable, baseline.PortsNotApplicable, "not_switch"
		}
		return d
	}
	d.GlobalLine = p.NAC.Dot1xLine
	d.Partial = p.NAC.Dot1xUnknown
	if !p.NAC.Dot1xUnknown {
		d.GlobalEnabled = new(p.NAC.Dot1x)
	}
	d.Status = baseline.PortsEvaluated
	for _, i := range p.Interfaces {
		if i.Kind != baseline.InterfacePhysical && i.Kind != baseline.InterfaceAggregate {
			continue
		}
		if !i.Dot1x && i.Control != baseline.ControlUnknown {
			continue
		}
		i, _ = x.effective(i)
		duplicate := len(x.repeated[profiles.Interfaces().Key(i.Name)]) > 0
		if i.Mode == baseline.PortRouted && !duplicate {
			continue
		}
		if duplicate || !i.Dot1x || i.Mode == baseline.PortUnknown {
			d.Partial = true
			continue
		}
		d.Interfaces = append(d.Interfaces, baseline.WiredAuthenticator{Name: i.Name, Line: cmp.Or(i.Dot1xLine, i.Line),
			Control: i.Control, ControlLine: i.ControlLine, Shutdown: i.Shutdown, ShutdownLine: i.ShutdownLine})
	}
	switch {
	case d.GlobalEnabled == nil || (len(d.Interfaces) == 0 && d.Partial):
		d.Configuration, d.Status, d.Reason = baseline.WiredIndeterminate, baseline.PortsUnknown, "partial_config"
	case p.NAC.Dot1x && len(d.Interfaces) > 0:
		d.Configuration = baseline.WiredConfigured
	case p.NAC.Dot1x:
		d.Configuration = baseline.WiredGlobalOnly
	case len(d.Interfaces) > 0:
		d.Configuration = baseline.WiredInterfacesOnly
	default:
		d.Configuration = baseline.WiredOff
	}
	return d
}

func localPort(p *baseline.Posture, i, group baseline.Interface) baseline.PortDecision {
	d := baseline.PortDecision{Name: i.Name, Mode: i.Mode, Shutdown: i.Shutdown, Dot1x: i.Dot1x, MACAuth: i.MACAuth,
		Control: i.Control, Aggregate: i.Aggregate, Link: i.Link}
	switch {
	case i.Mode == baseline.PortUnknown:
		d.State, d.Reason = baseline.PortUncertain, "unknown_mode"
	case i.Member || i.Aggregate != "":
		assessMember(&d, p, i, group)
	default:
		d.State, d.Reason = authorization(i)
	}
	return d
}

func applyPortPolicy(d baseline.PortDecision, p *baseline.Posture, i, group baseline.Interface, e portExceptions, layers map[string]string) baseline.PortDecision {
	d.Evidence = appendLines(nil, p, i.Line, p.NAC.Dot1xLine, i.Dot1xLine, i.MACAuthLine, i.ControlLine, i.ShutdownLine, i.MemberLine, i.Link.Line)
	if i.Link.PeerEvidence != nil {
		d.Evidence = append(d.Evidence, *i.Link.PeerEvidence)
	}
	k, match := e.match(i)
	if k != "" || i.Link.Confirmed() {
		// Excluded ports report their own declarations. Aggregate enforcement
		// is only relevant to a port evaluated for authentication.
		d.Dot1x, d.MACAuth, d.Control, d.Enforcement = i.Dot1x, i.MACAuth, i.Control, ""
	} else if d.Enforcement != "" {
		d.Evidence = appendLines(d.Evidence, p, group.Line, group.Dot1xLine, group.MACAuthLine, group.ControlLine, group.ShutdownLine)
	}
	if k != "" {
		d.State, d.Reason, d.Match, d.Layer = baseline.PortExcluded, k, match, layers[k]
		switch k {
		case "exempt_descriptions":
			d.Evidence = appendLines(d.Evidence, p, i.DescriptionLine)
		case "exempt_vlans":
			d.Evidence = appendLines(d.Evidence, p, group.Line, i.AccessVLANLine)
			if i.AccessVLANLine == 0 {
				d.DefaultVLAN = true
			}
		}
		return d
	}
	if i.Link.Confirmed() {
		d.State, d.Reason = baseline.PortInterconnect, i.Link.Kind
	} else if requiresPeer(i) {
		d.State, d.Reason = baseline.PortUncertain, "peer_unverified"
	} else if d.State == baseline.PortPass && !p.NAC.Dot1x {
		d.State, d.Reason = baseline.PortFail, "global_disabled"
	}
	return d
}

func assessMember(d *baseline.PortDecision, p *baseline.Posture, i, group baseline.Interface) {
	support := cmp.Or(i.Aggregation, group.Aggregation, p.NAC.Aggregation)
	if group.Aggregation == baseline.AuthNotSupported {
		support = group.Aggregation
	}
	d.Enforcement = cmp.Or(support, baseline.AuthUnknown)
	switch d.Enforcement {
	case baseline.AuthOnMember:
		d.State, d.Reason = authorization(i)
	case baseline.AuthOnGroup:
		if group.Name == "" {
			d.State, d.Reason = baseline.PortUncertain, "aggregate_missing"
			return
		}
		d.Dot1x, d.MACAuth, d.Control = group.Dot1x, group.MACAuth, group.Control
		d.State, d.Reason = authorization(group)
	case baseline.AuthNotSupported:
		d.State, d.Reason = baseline.PortFail, "aggregate_unsupported"
	case baseline.AuthUnknown:
		d.State, d.Reason = baseline.PortUncertain, "aggregate_unknown"
		// With both configuration blocks available, absence at every possible
		// enforcement point is a known policy violation even without a model.
		if group.Name != "" && !i.Dot1x && !group.Dot1x && i.Control != baseline.ControlUnknown && group.Control != baseline.ControlUnknown {
			d.State, d.Reason = baseline.PortFail, "aggregate_unconfigured"
		}
	default:
		d.State, d.Reason = baseline.PortUncertain, "aggregate_unknown"
	}
}

func authorization(i baseline.Interface) (state, reason string) {
	switch {
	case i.Control == baseline.ControlUnknown:
		return baseline.PortUncertain, "unknown_control"
	case i.Control == baseline.ControlBypass || i.Control == baseline.ControlBlocked:
		return baseline.PortFail, string(i.Control)
	case i.Dot1x:
		return baseline.PortPass, "dot1x_enabled"
	case i.MACAuth:
		return baseline.PortFail, "mac_only"
	default:
		return baseline.PortFail, "dot1x_missing"
	}
}

// appendLines retains actual citing statements once and never creates a reference for a vendor default.
func appendLines(refs []evidence.SourceRef, p *baseline.Posture, lines ...int) []evidence.SourceRef {
	for _, line := range lines {
		if line > 0 {
			ref := sourceRef(p, line)
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
	}
	return refs
}
