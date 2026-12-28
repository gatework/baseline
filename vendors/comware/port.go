package comware

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/mgmt"
	"github.com/gatework/baseline/internal/token"
)

// nac decodes global dot1x and mac-authentication statements. Timers,
// retries and user-name formats are not part of the model.
func (x *extraction) nac(n *parse.Node, w token.Words, undo bool) {
	nac := &x.p.NAC
	switch {
	case len(w) == 1 && w.At(0) == "dot1x":
		nac.Dot1x, nac.Dot1xLine, nac.Line = !undo, n.Line().Number, n.Line().Number
		if nac.Method == "" {
			nac.Method = "chap"
		}
	case len(w) == 1 && w.At(0) == "mac-authentication":
		nac.MACAuth, nac.MACAuthLine, nac.Line = !undo, n.Line().Number, n.Line().Number
	case w.Prefix("dot1x", "mandatory-domain"), w.Prefix("mac-authentication", "domain"):
		method := nacMethod(w)
		if undo {
			delete(x.globalDomains, method)
		} else if domain := w.At(2); domain != "" {
			x.globalDomains[method] = baseline.NACDomain{Method: method, Binding: "global", Domain: domain, Line: n.Line().Number}
		} else {
			x.unknown(n, baseline.FacetNAC)
		}
	case undo:
	case w.Prefix("dot1x", "authentication-method"):
		nac.Method = w.At(2)
	}
}

// nacMethod normalizes the authenticator named by a domain statement.
func nacMethod(w token.Words) string {
	if w.At(0) == "dot1x" {
		return "dot1x"
	}
	return "mac"
}

// iface decodes one declared interface. A subinterface has independent L3 semantics.
func (x *extraction) iface(n *parse.Node, w token.Words) {
	name := strings.Join(w.From(1), "")
	i := baseline.Interface{Name: name, Kind: interfaceKind(name), Line: n.Line().Number, Control: baseline.ControlAuto}
	switch i.Kind {
	case baseline.InterfacePhysical, baseline.InterfaceAggregate:
		i.Mode = baseline.PortAccess
		if strings.HasPrefix(name, "Route-Aggregation") || x.p.Device.Role == "router" {
			i.Mode = baseline.PortRouted
		}
	case baseline.InterfaceVLAN, baseline.InterfaceLoopback, baseline.InterfaceMgmt:
		i.Mode = baseline.PortRouted
	case baseline.InterfaceOther:
	}
	var domains [2]baseline.NACDomain
	var securityMode *parse.Node
	for c := range n.Children() {
		cw := token.Split(c.Text())
		undo := cw.At(0) == "undo"
		if undo {
			cw = cw.From(1)
		}
		if cw.Prefix("port-security", "port-mode") {
			securityMode = c
		} else if !x.portAuth(&i, &domains, c, cw, undo) {
			x.portSetting(&i, c, cw, undo)
		}
	}
	if x.securityLine != 0 {
		x.securityMode(&i, securityMode)
	}
	if i.Mode == baseline.PortAccess && i.AccessVLAN == 0 {
		i.AccessVLAN = 1
	}
	if i.Member && i.Mode == baseline.PortRouted {
		i.Aggregate = strings.Replace(i.Aggregate, "Bridge-", "Route-", 1)
	}
	if !i.Shutdown {
		if i.Dot1x && i.Control == baseline.ControlAuto {
			domains[0].Method, domains[0].Binding, domains[0].Line = "dot1x", i.Name, cmp.Or(domains[0].Line, i.Dot1xLine)
			x.portDomains = append(x.portDomains, domains[0])
		}
		if i.MACAuth {
			domains[1].Method, domains[1].Binding, domains[1].Line = "mac", i.Name, cmp.Or(domains[1].Line, i.MACAuthLine)
			x.portDomains = append(x.portDomains, domains[1])
		}
	}
	x.p.Interfaces = append(x.p.Interfaces, i)
}

func (x *extraction) portAuth(i *baseline.Interface, domains *[2]baseline.NACDomain, c *parse.Node, w token.Words, undo bool) bool {
	line := c.Line().Number
	switch {
	case len(w) == 1 && w.At(0) == "dot1x":
		i.Dot1x, i.Dot1xLine = !undo, line
	case len(w) == 1 && w.At(0) == "mac-authentication":
		i.MACAuth, i.MACAuthLine = !undo, line
	case w.Prefix("dot1x", "port-control"):
		i.ControlLine = line
		switch {
		case undo, w.At(2) == "auto":
			i.Control = baseline.ControlAuto
		case w.At(2) == "authorized-force":
			i.Control = baseline.ControlBypass
		case w.At(2) == "unauthorized-force":
			i.Control = baseline.ControlBlocked
		default:
			i.Control = baseline.ControlUnknown
			x.unknown(c, baseline.FacetNAC)
		}
	case w.Prefix("dot1x", "mandatory-domain"), w.Prefix("mac-authentication", "domain"):
		i.Domain = w.At(2)
		if undo {
			i.Domain = ""
		} else if i.Domain == "" {
			x.unknown(c, baseline.FacetNAC)
		}
		idx := 0
		if w.At(0) == "mac-authentication" {
			idx = 1
		} else {
			i.Dot1xDomain = i.Domain
		}
		domains[idx] = baseline.NACDomain{Domain: i.Domain, Line: line}
	default:
		return false
	}
	return true
}

// Port-security controls the two authenticators through one port mode.
func (x *extraction) securityMode(i *baseline.Interface, c *parse.Node) {
	i.Dot1x, i.MACAuth, i.Control = false, false, baseline.ControlAuto
	i.Dot1xLine, i.MACAuthLine, i.ControlLine = 0, 0, 0
	if c == nil {
		return
	}
	w := token.Split(c.Text())
	i.Dot1xLine, i.MACAuthLine, i.ControlLine = c.Line().Number, c.Line().Number, c.Line().Number
	if w.At(0) == "undo" {
		return
	}
	switch w.At(2) {
	case "userlogin", "userlogin-secure", "userlogin-secure-ext", "userlogin-withoui":
		i.Dot1x = true
	case "userlogin-secure-or-mac", "userlogin-secure-or-mac-ext", "mac-else-userlogin-secure", "mac-else-userlogin-secure-ext",
		"mac-and-userlogin-secure-ext":
		i.Dot1x, i.MACAuth = true, true
	case "mac-authentication":
		i.MACAuth = true
	case "no-restrictions", "autolearn", "secure":
	default:
		i.Control = baseline.ControlUnknown
		x.unknown(c, baseline.FacetNAC)
	}
	if (i.Kind == baseline.InterfacePhysical || i.Kind == baseline.InterfaceAggregate) && i.Mode != baseline.PortRouted {
		x.securityDot1x = x.securityDot1x || i.Dot1x
		x.securityMAC = x.securityMAC || i.MACAuth
		x.securityUnknown = x.securityUnknown || i.Control == baseline.ControlUnknown
	}
}

func (x *extraction) portSetting(i *baseline.Interface, c *parse.Node, w token.Words, undo bool) {
	switch {
	case w.Prefix("shutdown"):
		i.Shutdown, i.ShutdownLine = !undo, c.Line().Number
	case w.Prefix("description"):
		i.Description, i.DescriptionLine = strings.Join(w.From(1), " "), c.Line().Number
		if undo {
			i.Description = ""
		}
	case w.Prefix("port", "link-mode", "route"), w.Prefix("ip", "address") && !undo:
		i.Mode = baseline.PortRouted
	case w.Prefix("port", "link-mode", "bridge"):
		i.Mode = baseline.PortAccess
	case w.Prefix("port", "link-type"):
		i.Mode = portMode(w.At(2))
		if undo {
			i.Mode = baseline.PortAccess
		} else if i.Mode == baseline.PortUnknown {
			x.unknown(c, baseline.FacetInterface)
		}
	case w.Prefix("port", "access", "vlan"):
		i.AccessVLAN, i.AccessVLANLine = w.Int("vlan"), c.Line().Number
		if undo {
			i.AccessVLAN = 0
		}
	case w.Prefix("port", "link-aggregation", "group"):
		i.MemberLine, i.Member, i.Aggregate = c.Line().Number, !undo, ""
		if !undo {
			if w.Int("group") > 0 {
				i.Aggregate = "Bridge-Aggregation" + w.At(3)
			} else {
				x.unknown(c, baseline.FacetInterface)
			}
		}
	case w.Prefix("stp", "edged-port"):
		i.Edge = !undo && w.At(2) != "disable"
	case w.Prefix("loopback-detection") && w.At(1) != "action":
		i.LoopDetect = !undo
	}
}

func (x *extraction) irfPort(n *parse.Node) {
	for c := range n.Children() {
		w := token.Split(c.Text())
		undo := w.At(0) == "undo"
		if undo {
			w = w.From(1)
		}
		if !w.Prefix("port", "group", "interface") {
			continue
		}
		name := w.At(3)
		if !profiles.Interfaces().Known(name) && len(w) > 4 {
			name += w.At(4)
		}
		if !profiles.Interfaces().Known(name) {
			x.unknown(c, baseline.FacetInterface)
			continue
		}
		if undo {
			delete(x.irfPorts, profiles.Interfaces().Key(name))
		} else {
			x.irfPorts[profiles.Interfaces().Key(name)] = c.Line().Number
		}
	}
}

var (
	s5130R63 = regexp.MustCompile(`^(S5130S-(?:[A-Z0-9]+-)*(?:EI|HI|SI)|S5120V2-(?:[A-Z0-9]+-)*SI)$`)
	s5560R63 = regexp.MustCompile(`^(S5560X|S5500V2)-(?:[A-Z0-9]+-)*EI$`)
)

func (x *extraction) finishWired() {
	p := x.p
	p.NAC.Wired = baseline.WiredOther
	wireless := p.Device.Vendor == "h3c_wireless" || p.Device.Platform == "h3c_wireless" || p.Device.Role == "wlc" ||
		len(p.Config.Sections("wlan ap")) > 0 || len(p.Config.Sections("wlan ap-group")) > 0
	hasPhysical := false
	for j := range p.Interfaces {
		i := &p.Interfaces[j]
		if i.Kind != baseline.InterfacePhysical {
			continue
		}
		hasPhysical = true
		if line := x.irfPorts[profiles.Interfaces().Key(i.Name)]; line != 0 {
			i.Link = baseline.PortLink{Kind: baseline.LinkIRF, Line: line}
		}
		if !wireless && i.Mode != baseline.PortRouted {
			p.NAC.Wired = baseline.WiredSwitch
		}
	}
	if !hasPhysical && !wireless && p.Device.Role != "router" {
		p.NAC.Wired = baseline.WiredUnknown
	}
	if x.securityLine != 0 {
		p.NAC.PortSecurity = true
		p.NAC.Dot1x, p.NAC.MACAuth = x.securityDot1x, x.securityMAC
		p.NAC.Dot1xUnknown = x.securityUnknown && !x.securityDot1x
		p.NAC.Dot1xLine, p.NAC.MACAuthLine, p.NAC.Line = x.securityLine, x.securityLine, x.securityLine
	}
	version := strings.ToLower(cmp.Or(p.Version, p.Device.Version))
	if strings.Contains(version, "release 63") || strings.HasPrefix(version, "r63") {
		model := strings.TrimPrefix(strings.ToUpper(p.Device.Model), "H3C ")
		switch {
		case s5130R63.MatchString(model):
			p.NAC.Aggregation = baseline.AuthNotSupported
		case s5560R63.MatchString(model), model == "MS4520V2-30F":
			p.NAC.Aggregation = baseline.AuthOnGroup
		}
	}
}

// acl decodes "acl number N [name X]", "acl basic|advanced|mac|ipv6 ...
// N|name X" and counts its rules.
func (x *extraction) acl(n *parse.Node, w token.Words) {
	rest := w.From(1)
	for rest.At(0) == "ipv6" || rest.At(0) == "basic" || rest.At(0) == "advanced" || rest.At(0) == "mac" ||
		rest.At(0) == "number" {
		rest = rest.From(1)
	}
	var keys []string
	if rest.At(0) == "name" {
		keys = append(keys, rest.At(1))
	} else if rest.At(0) != "" {
		keys = append(keys, rest.At(0))
		if name, ok := rest.After("name"); ok {
			keys = append(keys, name)
		}
	}
	rules := 0
	for c := range n.Children() {
		if strings.HasPrefix(c.Text(), "rule ") {
			rules++
		}
	}
	a := baseline.ACL{Line: n.Line().Number, Rules: rules}
	if basicIPv4ACL(w) {
		var bad *parse.Node
		a.Sources, bad = mgmt.SourceSet(n, true)
		if bad != nil {
			a.SourceUnknownLine = bad.Line().Number
			x.unknown(bad, baseline.FacetACLSources)
		}
	} else {
		a.SourceUnknownLine = n.Line().Number
	}
	// Multiple sections for one number or alias cannot be bound to a single reviewed definition.
	for _, k := range keys {
		if old, ok := x.p.ACLs[k]; ok {
			for alias, entry := range x.p.ACLs {
				if entry.Line == old.Line {
					x.p.ACLs[alias] = uncertainACL(entry, n.Line().Number)
				}
			}
			a = uncertainACL(a, n.Line().Number)
			x.unknown(n, baseline.FacetACLSources)
		}
	}
	for _, k := range keys {
		a.Name = k
		x.p.ACLs[k] = a
	}
}

func uncertainACL(a baseline.ACL, line int) baseline.ACL {
	a.Sources = nil
	a.SourceUnknownLine = line
	return a
}

func basicIPv4ACL(w token.Words) bool {
	if len(w) < 3 {
		return false
	}
	rest := w.From(2)
	if w.Prefix("acl", "basic") && len(rest) == 2 && rest[0] == "name" {
		return true
	}
	n, err := strconv.Atoi(rest[0])
	if err != nil || n < 2000 || n > 2999 || (w[1] != "basic" && w[1] != "number") {
		return false
	}
	return len(rest) == 1 || len(rest) == 3 && rest[1] == "name"
}

func (x *extraction) boundACLs() {
	seen := map[evidence.Dimension]map[int]bool{}
	record := func(name string, facet evidence.Dimension) {
		if line := x.p.ACLs[name].SourceUnknownLine; line > 0 && !seen[facet][line] {
			if seen[facet] == nil {
				seen[facet] = map[int]bool{}
			}
			seen[facet][line] = true
			x.tally.Unrecognized(facet, line, "acl")
		}
	}
	if x.p.Services.SSH.State.Enabled() && x.p.SSHAccess() != baseline.AccessUnavailable {
		record(x.p.Services.SSH.ACL, baseline.FacetSSHACLSources)
		for _, l := range x.p.LinesOf(baseline.LineVTY) {
			if l.Usable() && l.Allows("ssh") {
				record(l.ACL, baseline.FacetSSHACLSources)
			}
		}
	}
	for _, c := range x.p.SNMP.Communities {
		record(c.ACL, baseline.FacetSNMPACLSources)
	}
}

func interfaceKind(name string) baseline.InterfaceKind {
	switch {
	case strings.Contains(name, "."):
		return baseline.InterfaceOther
	case strings.HasPrefix(name, "M-"):
		return baseline.InterfaceMgmt
	case strings.HasPrefix(name, "Bridge-Aggregation"), strings.HasPrefix(name, "Route-Aggregation"):
		return baseline.InterfaceAggregate
	case strings.HasPrefix(name, "Vlan-interface"):
		return baseline.InterfaceVLAN
	case strings.HasPrefix(name, "LoopBack"):
		return baseline.InterfaceLoopback
	case strings.Contains(name, "Ethernet"), strings.HasPrefix(name, "FortyGigE"), strings.HasPrefix(name, "HundredGigE"),
		strings.HasPrefix(name, "TwentyFiveGigE"), strings.HasPrefix(name, "Smartrate"):
		return baseline.InterfacePhysical
	}
	return baseline.InterfaceOther
}

func portMode(word string) baseline.PortMode {
	switch word {
	case "access":
		return baseline.PortAccess
	case "trunk":
		return baseline.PortTrunk
	case "hybrid":
		return baseline.PortHybrid
	}
	return baseline.PortUnknown
}
