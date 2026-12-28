package ios

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
)

// wiredRole resolves switching defaults before interpreting ports in configuration order.
func (x *extraction) wiredRole(doc *config.Document) {
	p := x.p
	x.centec = strings.EqualFold(p.Device.Vendor, "centec") || strings.EqualFold(p.Device.Platform, "centec")
	model := strings.ToUpper(p.Device.Model)
	routed := false
	for n := range doc.Root().Children() {
		w := token.Split(n.Text())
		switch w.At(0) {
		case "switch":
			if w.At(2) == "provision" && w.At(3) != "" {
				x.switching = true
				if model == "" {
					model = strings.ToUpper(w.At(3))
				}
			}
		case "interface":
			x.switching = x.switching || slices.ContainsFunc(slices.Collect(n.Children()), func(c *parse.Node) bool {
				return c.Text() == "switchport" || strings.HasPrefix(c.Text(), "switchport ")
			})
			if interfaceKind(w.At(1)) == baseline.InterfacePhysical {
				routed = routed || slices.ContainsFunc(slices.Collect(n.Children()), func(c *parse.Node) bool {
					return c.Text() == "no switchport" || strings.HasPrefix(c.Text(), "ip address ")
				})
			}
		case "version":
			p.Version = w.At(1)
		}
	}
	catalyst := strings.HasPrefix(model, "C9300") || strings.HasPrefix(model, "C9500")
	x.switching = x.switching || catalyst
	switch {
	case x.centec:
		p.NAC.Wired = baseline.WiredUnknown
	case x.switching:
		p.NAC.Wired = baseline.WiredSwitch
	case routed || p.Device.Role == "router":
		p.NAC.Wired = baseline.WiredOther
	default:
		p.NAC.Wired = baseline.WiredUnknown
	}
	if strings.HasPrefix(model, "C9500") && (p.Version == "17.6" || strings.HasPrefix(p.Version, "17.6.")) {
		p.NAC.Aggregation = baseline.AuthNotSupported
	}
}

// iface decodes an individual interface. Admission control and the PAE role are
// independent; an automatic MAC-only authenticator has no wired 802.1X PAE.
func (x *extraction) iface(n *parse.Node, w token.Words) {
	name := strings.Join(w.From(1), "")
	i := baseline.Interface{Name: name, Kind: interfaceKind(name), Line: n.Line().Number, Control: baseline.ControlBypass}
	switch i.Kind {
	case baseline.InterfacePhysical, baseline.InterfaceAggregate:
		i.Mode = baseline.PortRouted
		if x.switching {
			i.Mode = baseline.PortAccess
		} else if x.p.NAC.Wired == baseline.WiredUnknown {
			i.Mode = baseline.PortUnknown
		}
	case baseline.InterfaceVLAN, baseline.InterfaceLoopback, baseline.InterfaceMgmt:
		i.Mode = baseline.PortRouted
	case baseline.InterfaceOther:
	}
	var auth portAuth
	for c := range n.Children() {
		cw := token.Split(c.Text())
		no := cw.At(0) == "no"
		if no {
			cw = cw.From(1)
		}
		if !x.portAuth(&i, &auth, c, cw, no) {
			x.portSetting(&i, c, cw, no)
		}
	}
	auth.resolve(&i)
	if i.Mode == baseline.PortAccess && i.AccessVLAN == 0 {
		i.AccessVLAN = 1
	}
	x.p.Interfaces = append(x.p.Interfaces, i)
}

type portAuth struct {
	pae                             string
	paeLine, legacyLine             int
	openLine, orderLine, policyLine int
	order                           token.Words
}

// A pinned configuration cannot disambiguate competing method lists. A
// valid order restricts already configured methods, never enables them.
func (a *portAuth) setOrder(methods token.Words, line int) bool {
	if len(methods) == 0 || a.orderLine != 0 && !slices.Equal(a.order, methods) {
		return false
	}
	for j, method := range methods {
		if (method != "dot1x" && method != "mab" && method != "webauth") || slices.Contains(methods[:j], method) {
			return false
		}
	}
	a.order, a.orderLine = methods, line
	return true
}

// resolve combines independently configured PAE, control, and authentication method selection.
func (a *portAuth) resolve(i *baseline.Interface) {
	i.Dot1xLine = a.paeLine
	switch a.pae {
	case "":
		i.Dot1x = a.legacyLine > 0
		i.Dot1xLine = cmp.Or(a.legacyLine, a.paeLine)
	case "both", "authenticator":
		i.Dot1x = true
	case "supplicant":
		i.Dot1x = false
	default:
		i.Dot1x = false
		if i.Control == baseline.ControlAuto {
			i.Control, i.ControlLine = baseline.ControlUnknown, a.paeLine
		}
	}
	if a.openLine > 0 {
		i.Control, i.ControlLine = baseline.ControlBypass, a.openLine
	}
	if a.orderLine > 0 {
		if !a.order.Has("dot1x") {
			i.Dot1x, i.Dot1xLine = false, a.orderLine
		}
		if !a.order.Has("mab") {
			i.MACAuth, i.MACAuthLine = false, a.orderLine
		}
	}
	if a.policyLine > 0 && i.Control != baseline.ControlBypass && i.Control != baseline.ControlBlocked {
		// An IBNS control subscriber policy determines which methods run.
		i.Control, i.ControlLine = baseline.ControlUnknown, a.policyLine
	}
}

func (x *extraction) portAuth(i *baseline.Interface, a *portAuth, c *parse.Node, w token.Words, no bool) bool {
	line := c.Line().Number
	switch {
	case w.Prefix("dot1x", "pae"):
		a.pae, a.paeLine = "", line
		if !no {
			a.pae = w.At(2)
			switch a.pae {
			case "authenticator", "both", "supplicant":
			default:
				a.pae = "unknown"
				x.tally.Unrecognized(baseline.FacetNAC, line, token.Keyword(c, x.p.Config.Dialect()))
			}
		}
	case w.At(1) == "port-control" && (w.At(0) == "dot1x" || w.At(0) == "authentication" || w.At(0) == "access-session"):
		i.ControlLine, a.legacyLine = line, 0
		switch {
		case no, w.At(2) == "force-authorized":
			i.Control = baseline.ControlBypass
		case w.At(2) == "auto":
			i.Control = baseline.ControlAuto
			if w.At(0) == "dot1x" {
				a.legacyLine = line
			}
		case w.At(2) == "force-unauthorized":
			i.Control = baseline.ControlBlocked
		default:
			i.Control = baseline.ControlUnknown
			x.tally.Unrecognized(baseline.FacetNAC, line, token.Keyword(c, x.p.Config.Dialect()))
		}
	case w.At(0) == "mab":
		i.MACAuth, i.MACAuthLine = !no, line
	case w.Prefix("authentication", "order"):
		if no && len(w) == 2 {
			a.order, a.orderLine = nil, 0
		} else if no || !a.setOrder(w.From(2), line) {
			x.tally.Unrecognized(baseline.FacetNAC, line, token.Keyword(c, x.p.Config.Dialect()))
		}
	case w.Prefix("authentication", "open"):
		a.openLine = 0
		if !no {
			a.openLine = line
		}
	case w.Prefix("access-session", "closed"):
		a.openLine = 0
		if no {
			a.openLine = line
		}
	case w.Prefix("service-policy", "type", "control", "subscriber"):
		a.policyLine = 0
		if !no {
			a.policyLine = line
		}
	default:
		return false
	}
	return true
}

func (x *extraction) portSetting(i *baseline.Interface, c *parse.Node, w token.Words, no bool) {
	switch {
	case w.At(0) == "shutdown":
		i.Shutdown, i.ShutdownLine = !no, c.Line().Number
	case w.At(0) == "description":
		i.Description, i.DescriptionLine = strings.Join(w.From(1), " "), c.Line().Number
		if no {
			i.Description = ""
		}
	case w.Prefix("ip", "address") && !no:
		i.Mode = baseline.PortRouted
	case len(w) == 1 && w.At(0) == "switchport":
		if no {
			i.Mode = baseline.PortRouted
		} else if i.Mode == baseline.PortRouted {
			i.Mode = baseline.PortAccess
		}
	case w.Prefix("switchport", "mode"):
		switch {
		case no, w.At(2) == "access":
			i.Mode = baseline.PortAccess
		case w.At(2) == "trunk":
			i.Mode = baseline.PortTrunk
		default:
			i.Mode = baseline.PortUnknown
			x.tally.Unrecognized(baseline.FacetInterface, c.Line().Number, token.Keyword(c, x.p.Config.Dialect()))
		}
	case w.Prefix("switchport", "access", "vlan"):
		i.AccessVLAN, i.AccessVLANLine = w.Int("vlan"), c.Line().Number
		if no {
			i.AccessVLAN = 0
		}
	case w.At(0) == "channel-group":
		i.Member, i.MemberLine, i.Aggregate = !no, c.Line().Number, ""
		if !no && w.Int("channel-group") > 0 {
			i.Aggregate = "Port-channel" + w.At(1)
		}
	case w.Prefix("spanning-tree", "portfast"):
		i.Edge = !no && !w.Has("disable")
	}
}

func interfaceKind(name string) baseline.InterfaceKind {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "."):
		return baseline.InterfaceOther
	case strings.HasPrefix(lower, "port-channel"):
		return baseline.InterfaceAggregate
	case strings.HasPrefix(lower, "vlan"):
		return baseline.InterfaceVLAN
	case strings.HasPrefix(lower, "loopback"):
		return baseline.InterfaceLoopback
	case strings.HasPrefix(lower, "mgmt"), strings.HasPrefix(lower, "gigabitethernet0/0") && !strings.Contains(lower, "/0/"):
		return baseline.InterfaceMgmt
	case strings.Contains(lower, "ethernet"), strings.HasPrefix(lower, "eth-"), strings.HasPrefix(lower, "twe"),
		strings.HasPrefix(lower, "hu"), strings.HasPrefix(lower, "fo"):
		return baseline.InterfacePhysical
	}
	return baseline.InterfaceOther
}
