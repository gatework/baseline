package nxos

import (
	"cmp"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
)

// decodeLine decodes "line console" and "line vty" blocks. NX-OS lines
// always authenticate through AAA; the console uses the "console" method
// set when one is configured.
func (x *extraction) decodeLine(n *parse.Node) baseline.Line {
	w := token.Split(n.Text())
	l := baseline.Line{Auth: baseline.LineAuthAAA, Line: n.Line().Number}
	switch w.At(1) {
	case "vty":
		l.Kind = baseline.LineVTY
		l.Range = strings.Join(w.From(2), " ")
		l.ProtocolLine = x.p.Services.Telnet.Line
		l.Protocols = []string{}
		if x.p.Services.SSH.State.Enabled() {
			l.Protocols = append(l.Protocols, "ssh")
		}
		if x.p.Services.Telnet.State.Enabled() {
			l.Protocols = append(l.Protocols, "telnet")
		}
	case "console":
		l.Kind = baseline.LineConsole
		if _, ok := x.p.AAA.Set("console"); ok {
			l.MethodSet = "console"
		}
	default:
		l.Kind = baseline.LineAux
	}
	for c := range n.Children() {
		cw := token.Split(c.Text())
		switch cw.At(0) {
		case "exec-timeout":
			m, err := strconv.Atoi(cw.At(1))
			if err != nil {
				x.unknown(c, baseline.FacetLine)
				continue
			}
			l.Idle, l.IdleSet = time.Duration(m)*time.Minute, true
		case "access-class":
			if !cw.Has("out") {
				l.ACL, l.ACLLine = cw.At(1), c.Line().Number
			}
		case "ipv6", "session-limit", "speed", "databits", "stopbits", "parity", "modem", "absolute-timeout":
		default:
			x.unknown(c, baseline.FacetLine)
		}
	}
	return l
}

// account decodes "username NAME [password 5 H] [role R] [passphrase ...]".
// One user may span several statements.
func (x *extraction) account(n *parse.Node, w token.Words) {
	name := w.At(1)
	i, ok := x.users[name]
	if !ok {
		i = len(x.p.Accounts)
		x.users[name] = i
		x.p.Accounts = append(x.p.Accounts, baseline.Account{Name: name, Line: n.Line().Number})
	}
	a := &x.p.Accounts[i]
	if pw, ok := w.After("password"); ok {
		hash, _ := w.After(pw)
		// "password 5 !" is a locked account with no usable password.
		a.PasswordSet = hash != "!" && hash != ""
		a.Hashed = pw == "5" || pw == "8" || pw == "9"
	}
	for j := range w {
		if w[j] == "role" && j+1 < len(w) {
			a.Roles = append(a.Roles, w[j+1])
			a.Admin = a.Admin || w[j+1] == "network-admin"
		}
	}
}

// acl decodes "ip access-list NAME" and counts its entries.
func (x *extraction) acl(n *parse.Node, w token.Words) {
	rules := 0
	for c := range n.Children() {
		if c.Text() != "" && c.Text()[0] >= '0' && c.Text()[0] <= '9' {
			rules++
		}
	}
	x.p.ACLs[w.At(2)] = baseline.ACL{Name: w.At(2), Rules: rules, Line: n.Line().Number}
}

// iface decodes Ethernet mode, bundle membership and physical authenticator settings.
func (x *extraction) iface(n *parse.Node, w token.Words) {
	name := strings.Join(w.From(1), "")
	i := baseline.Interface{Name: name, Kind: interfaceKind(name), Line: n.Line().Number, Control: baseline.ControlBypass}
	physical := i.Kind == baseline.InterfacePhysical
	switch i.Kind {
	case baseline.InterfacePhysical, baseline.InterfaceAggregate:
		i.Mode = baseline.PortRouted
		if x.defaultAccess {
			i.Mode = baseline.PortAccess
		}
	case baseline.InterfaceVLAN, baseline.InterfaceLoopback, baseline.InterfaceMgmt:
		i.Mode = baseline.PortRouted
	case baseline.InterfaceOther:
	}
	i.Shutdown = physical && x.defaultDown
	var auth portAuth
	var bundleMode string
	for c := range n.Children() {
		cw := token.Split(c.Text())
		no := cw.At(0) == "no"
		if no {
			cw = cw.From(1)
		}
		if cw.At(0) == "dot1x" {
			x.portAuth(&i, &auth, c, cw, no)
			continue
		}
		x.portSetting(&i, &bundleMode, c, cw, no)
	}
	// NX-OS creates an authenticator when port-control auto takes effect, unless explicitly supplicant-only.
	switch auth.pae {
	case "":
		i.Dot1x = i.Control == baseline.ControlAuto
		i.Dot1xLine = cmp.Or(i.ControlLine, auth.paeLine)
	case "both", "authenticator":
		i.Dot1x, i.Dot1xLine = true, auth.paeLine
	case "supplicant":
		i.Dot1xLine = auth.paeLine
	default:
		i.Dot1xLine = auth.paeLine
		if i.Control == baseline.ControlAuto {
			i.Control, i.ControlLine = baseline.ControlUnknown, auth.paeLine
		}
	}
	if i.Member && x.memberProfile() {
		i.Aggregation = baseline.AuthNotSupported
		if (bundleMode == "" || bundleMode == "on") && auth.multiHost {
			i.Aggregation = baseline.AuthOnMember
		}
	}
	if i.Mode == baseline.PortAccess && i.AccessVLAN == 0 {
		i.AccessVLAN = 1
	}
	x.p.Interfaces = append(x.p.Interfaces, i)
}

func (x *extraction) portSetting(i *baseline.Interface, bundleMode *string, c *parse.Node, cw token.Words, no bool) {
	switch {
	case cw.At(0) == "shutdown":
		i.Shutdown, i.ShutdownLine = !no, c.Line().Number
	case cw.At(0) == "description":
		i.Description, i.DescriptionLine = strings.Join(cw.From(1), " "), c.Line().Number
		if no {
			i.Description = ""
		}
	case cw.At(0) == "switchport":
		x.switchport(i, c, cw, no)
	case cw.At(0) == "channel-group":
		i.Member, i.MemberLine, i.Aggregate = !no, c.Line().Number, ""
		if !no && cw.Int("channel-group") > 0 {
			i.Aggregate = "port-channel" + cw.At(1)
			*bundleMode, _ = cw.After("mode")
		}
	case cw.Prefix("vpc", "peer-link") && i.Kind == baseline.InterfaceAggregate:
		i.Link = baseline.PortLink{}
		if !no {
			i.Link = baseline.PortLink{Kind: baseline.LinkVPC, Line: c.Line().Number}
		}
	case cw.At(0) == "vpc" && cw.Int("vpc") > 0 && !no && x.memberProfile():
		i.Aggregation = baseline.AuthNotSupported
	case cw.Prefix("spanning-tree", "port", "type"):
		i.Edge = !no && cw.At(3) == "edge"
	}
}

// The N9K 10.2 guide supports authentication on static multi-host members.
func (x *extraction) memberProfile() bool {
	return strings.HasPrefix(x.hardware, "N9K-") && strings.HasPrefix(x.version, "10.2(")
}

type portAuth struct {
	pae       string
	paeLine   int
	multiHost bool
}

func (x *extraction) portAuth(i *baseline.Interface, a *portAuth, c *parse.Node, w token.Words, no bool) {
	switch w.At(1) {
	case "port-control":
		i.ControlLine = c.Line().Number
		switch {
		case no, w.At(2) == "force-authorized":
			i.Control = baseline.ControlBypass
		case w.At(2) == "auto":
			i.Control = baseline.ControlAuto
		case w.At(2) == "force-unauthorized" || w.At(2) == "forced-unauthorized":
			i.Control = baseline.ControlBlocked
		default:
			i.Control = baseline.ControlUnknown
			x.unknown(c, baseline.FacetNAC)
		}
	case "pae":
		a.pae, a.paeLine = "", c.Line().Number
		if !no {
			a.pae = w.At(2)
			switch a.pae {
			case "authenticator", "both", "supplicant":
			default:
				a.pae = "unknown"
				x.unknown(c, baseline.FacetNAC)
			}
		}
	case "mac-auth-bypass":
		i.MACAuth, i.MACAuthLine = !no, c.Line().Number
	case "host-mode":
		a.multiHost = !no && w.At(2) == "multi-host"
	}
}

func (x *extraction) switchport(i *baseline.Interface, c *parse.Node, w token.Words, no bool) {
	switch {
	case len(w) == 1:
		if no {
			i.Mode = baseline.PortRouted
		} else if i.Mode == baseline.PortRouted {
			i.Mode = baseline.PortAccess
		}
	case w.At(1) == "mode":
		switch {
		case no, w.At(2) == "access":
			i.Mode = baseline.PortAccess
		case w.At(2) == "trunk":
			i.Mode = baseline.PortTrunk
		default:
			i.Mode = baseline.PortUnknown
			x.unknown(c, baseline.FacetInterface)
		}
	case w.Prefix("switchport", "access", "vlan"):
		i.AccessVLAN, i.AccessVLANLine = w.Int("vlan"), c.Line().Number
		if no {
			i.AccessVLAN = 0
		}
	}
}

func interfaceKind(name string) baseline.InterfaceKind {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "."):
		return baseline.InterfaceOther
	case strings.HasPrefix(lower, "mgmt"):
		return baseline.InterfaceMgmt
	case strings.HasPrefix(lower, "port-channel"):
		return baseline.InterfaceAggregate
	case strings.HasPrefix(lower, "vlan"):
		return baseline.InterfaceVLAN
	case strings.HasPrefix(lower, "loopback"):
		return baseline.InterfaceLoopback
	case strings.HasPrefix(lower, "ethernet"):
		return baseline.InterfacePhysical
	}
	return baseline.InterfaceOther
}
