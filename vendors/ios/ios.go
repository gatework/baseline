package ios

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/config"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/parse"
	"github.com/gatework/netops/secret"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/mgmt"
	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/baseline/internal/tz"
)

// echo is the command echo that starts a captured configuration.
var echo = regexp.MustCompile(`^show running-config`)

// Name is the vendor key of this extractor.
const Name = "ios"

var (
	// blockKey masks "key 7 X" inside tacacs/radius server blocks, which
	// the netops Cisco dialect does not cover.
	blockKey = regexp.MustCompile(`(?i)^\s*(?:key|pac key)\s+(?:\d\s+)?(\S+)`)
)

const defaultIdle = 10 * time.Minute

// Extractor decodes IOS configurations. It is stateless and safe for
// concurrent use.
type Extractor struct{}

// New returns an IOS extractor.
func New() *Extractor { return &Extractor{} }

// Vendor returns "ios".
func (*Extractor) Vendor() string { return Name }

// Facets returns the management dimensions this extractor supports.
func (*Extractor) Facets() []evidence.Dimension { return baseline.CoreFacets() }

// Dialect returns the Cisco dialect with block keys masked.
func (*Extractor) Dialect() config.Dialect {
	d := mgmt.CiscoDialect()
	d.Name = Name
	d.Sensitive = append(d.Sensitive, blockKey)
	d.Volatile = append(d.Volatile, echo)
	return d
}

// Extract builds the posture of d from doc.
func (e *Extractor) Extract(ctx context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	x := &extraction{
		p:     &baseline.Posture{Device: d, Config: doc, ACLs: map[string]baseline.ACL{}},
		tally: baseline.NewTally(d.ID, Name, e.Facets()...),
		hosts: map[string]baseline.Server{}, keyed: map[string]bool{}, users: map[string]int{},
	}
	p := x.p
	p.AAA.Default = "default"
	p.Logging.State = baseline.StateEnabled
	p.SNMP.State = baseline.StateDisabled
	p.Services.SSH.State = baseline.StateEnabled
	p.Services.SSHv1.State = baseline.StateEnabled
	for _, s := range []*baseline.Service{&p.Services.Telnet, &p.Services.HTTP, &p.Services.HTTPS, &p.Services.NETCONF} {
		s.State = baseline.StateDisabled
	}
	x.wiredRole(doc)
	for i, n := range doc.Root().Children {
		if i%256 == 0 && ctx.Err() != nil {
			return baseline.Extraction{}, ctx.Err()
		}
		x.statement(n)
	}
	x.finish()
	return x.tally.Result(p), nil
}

type extraction struct {
	p         *baseline.Posture
	tally     *baseline.Tally
	hosts     map[string]baseline.Server // server definitions by name or address
	keyed     map[string]bool            // global key per protocol
	users     map[string]int
	members   []member
	lines     []*parse.Node
	newModel  bool
	switching bool
	centec    bool
	sshV2     bool
}

type member struct {
	group, host string
	line        int
}

func (x *extraction) statement(n *parse.Node) {
	w := token.Split(n.Text)
	no := w.At(0) == "no"
	if no {
		w = w.From(1)
	}
	switch w.At(0) {
	case "hostname":
		x.p.Hostname = w.At(1)
	case "version":
		x.p.Version = w.At(1)
	case "aaa":
		x.aaa(n, w, no)
	case "tacacs", "radius":
		x.serverBlock(n, w)
	case "tacacs-server", "radius-server":
		x.legacyServer(n, w, no)
	case "username":
		x.account(n, w)
	case "line":
		x.lines = append(x.lines, n)
	case "logging":
		x.logging(n, w, no)
	case "ntp":
		x.ntp(n, w, no)
	case "clock":
		x.clock(n, w)
	case "snmp-server":
		x.snmp(n, w, no)
	case "ip":
		x.ip(n, w, no)
	case "access-list":
		key := w.At(1)
		acl := x.p.ACLs[key]
		acl.Name, acl.Rules = key, acl.Rules+1
		if acl.Line == 0 {
			acl.Line = n.Line.Number
		}
		x.p.ACLs[key] = acl
	case "interface":
		x.iface(n, w)
	case "dot1x":
		if w.Prefix("dot1x", "system-auth-control") {
			x.p.NAC.Dot1x, x.p.NAC.Dot1xLine, x.p.NAC.Line = !no, n.Line.Number, n.Line.Number
		}
	}
}

func (x *extraction) finish() {
	for _, m := range x.members {
		i := slices.IndexFunc(x.p.AAA.Groups, func(g baseline.ServerGroup) bool { return g.Name == m.group })
		if i < 0 {
			continue
		}
		g := &x.p.AAA.Groups[i]
		s, ok := x.hosts[m.host]
		if !ok {
			s = baseline.Server{Host: m.host}
		}
		s.Rank, s.Line = baseline.RankOrdered, m.line
		s.Keyed = s.Keyed || x.keyed[g.Protocol]
		g.Servers = append(g.Servers, s)
	}
	if !x.newModel {
		// Without aaa new-model, lines authenticate on their own and
		// there are no method lists.
		x.p.AAA.Sets = nil
	}
	if _, ok := x.p.AAA.Set("default"); !ok {
		x.p.AAA.Sets = append(x.p.AAA.Sets, baseline.MethodSet{Name: "default", Login: baseline.MethodList{{Kind: baseline.MethodLocal}}})
	}
	for i := range x.p.AAA.Sets {
		for _, l := range []baseline.MethodList{x.p.AAA.Sets[i].Login, x.p.AAA.Sets[i].Authorization,
			x.p.AAA.Sets[i].Commands, x.p.AAA.Sets[i].Accounting, x.p.AAA.Sets[i].CommandAccounting} {
			for j := range l {
				if g, ok := x.p.AAA.Group(l[j].Group); ok {
					l[j].Protocol = g.Protocol
				}
			}
		}
	}
	x.finishLines()
	if x.sshV2 {
		x.p.Services.SSHv1.State = baseline.StateDisabled
	}
	if len(x.p.Time.NTP) > 0 {
		x.p.Time.NTPState = baseline.StateEnabled
	} else {
		x.p.Time.NTPState = baseline.StateDisabled
	}
}

// aaa decodes aaa new-model, groups and method lists.
func (x *extraction) aaa(n *parse.Node, w token.Words, no bool) {
	switch {
	case w.Prefix("aaa", "new-model"):
		x.newModel = !no
	case no:
	case w.Prefix("aaa", "group", "server"):
		g := baseline.ServerGroup{Name: w.At(4), Protocol: protocol(w.At(3)), Line: n.Line.Number}
		for _, c := range n.Children {
			cw := token.Split(c.Text)
			switch {
			case cw.Prefix("server", "name"):
				x.members = append(x.members, member{group: g.Name, host: cw.At(2), line: c.Line.Number})
			case cw.Prefix("server-private"):
				s := baseline.Server{Host: cw.At(1), Keyed: cw.Has("key"), Line: c.Line.Number}
				x.hosts[s.Host] = s
				x.members = append(x.members, member{group: g.Name, host: s.Host, line: c.Line.Number})
			case cw.Prefix("server"):
				x.members = append(x.members, member{group: g.Name, host: cw.At(1), line: c.Line.Number})
			}
		}
		x.p.AAA.Groups = append(x.p.AAA.Groups, g)
	case w.Prefix("aaa", "authentication", "login"):
		x.set(w.At(3), n).Login = methods(w.From(4))
	case w.Prefix("aaa", "authorization", "exec"):
		x.set(w.At(3), n).Authorization = methods(w.From(4))
	case w.Prefix("aaa", "authorization", "commands"):
		if w.At(3) == "15" {
			x.set(w.At(4), n).Commands = methods(w.From(5))
		}
	case w.Prefix("aaa", "accounting", "exec"):
		x.set(w.At(3), n).Accounting = methods(w.From(4))
	case w.Prefix("aaa", "accounting", "commands"):
		if w.At(3) == "15" {
			x.set(w.At(4), n).CommandAccounting = methods(w.From(5))
		}
	}
}

func (x *extraction) set(name string, n *parse.Node) *baseline.MethodSet {
	for i := range x.p.AAA.Sets {
		if x.p.AAA.Sets[i].Name == name {
			return &x.p.AAA.Sets[i]
		}
	}
	x.p.AAA.Sets = append(x.p.AAA.Sets, baseline.MethodSet{Name: name, Line: n.Line.Number})
	return &x.p.AAA.Sets[len(x.p.AAA.Sets)-1]
}

// methods decodes "[start-stop] group G local none line enable".
func methods(w token.Words) baseline.MethodList {
	var out baseline.MethodList
	for i := 0; i < len(w); i++ {
		switch w[i] {
		case "group":
			if i+1 < len(w) {
				i++
				out = append(out, baseline.Method{Kind: baseline.MethodGroup, Protocol: protocol(w[i]), Group: w[i]})
			}
		case "local", "local-case":
			out = append(out, baseline.Method{Kind: baseline.MethodLocal})
		case "none":
			out = append(out, baseline.Method{Kind: baseline.MethodNone})
		}
	}
	return out
}

// serverBlock decodes "tacacs server NAME" and "radius server NAME"
// blocks, which define a server named NAME.
func (x *extraction) serverBlock(n *parse.Node, w token.Words) {
	if w.At(1) != "server" {
		return
	}
	s := baseline.Server{Host: w.At(2), Line: n.Line.Number}
	for _, c := range n.Children {
		cw := token.Split(c.Text)
		switch {
		case cw.Prefix("address"):
			s.Host = cw.At(2)
		case cw.Prefix("key"), cw.Prefix("pac", "key"):
			s.Keyed = true
		case cw.Prefix("port"):
			s.Port = cw.Int("port")
		}
	}
	x.hosts[w.At(2)] = s
}

// legacyServer decodes "tacacs-server host A [key K]" and global keys.
func (x *extraction) legacyServer(n *parse.Node, w token.Words, no bool) {
	proto := protocol(w.At(0))
	switch {
	case no:
	case w.At(1) == "host":
		x.hosts[w.At(2)] = baseline.Server{Host: w.At(2), Keyed: w.Has("key"), Port: w.Int("port"), Line: n.Line.Number}
	case w.At(1) == "key":
		x.keyed[proto] = true
	}
}

func protocol(word string) string {
	switch {
	case strings.HasPrefix(word, "tacacs"):
		return "tacacs"
	case strings.HasPrefix(word, "radius"):
		return "radius"
	}
	return word
}

// defaultLine establishes platform defaults before reading any line subcommands.
func (x *extraction) defaultLine(n *parse.Node) baseline.Line {
	w := token.Split(n.Text)
	l := baseline.Line{Range: strings.Join(w.From(2), " "), Idle: defaultIdle, IdleSet: true, Line: n.Line.Number}
	l.Kind = baseline.LineConsole
	switch w.At(1) {
	case "vty":
		l.Kind = baseline.LineVTY
		l.Protocols = x.defaultTransports()
		l.ProtocolUnknown = l.Protocols == nil
	case "aux":
		l.Kind = baseline.LineAux
	}
	return l
}

// decodeLine decodes "line con 0" and "line vty 0 4" blocks.
func (x *extraction) decodeLine(n *parse.Node) baseline.Line {
	l := x.defaultLine(n)
	login, local, password := false, false, false
	for _, c := range n.Children {
		cw := token.Split(c.Text)
		switch {
		case cw.Prefix("login", "authentication"):
			l.MethodSet = cw.At(2)
		case cw.Prefix("login", "local"):
			login, local = true, true
		case cw.Prefix("login"):
			login = true
		case cw.Prefix("password"), cw.Prefix("line-password"):
			password = true
		case cw.Prefix("transport", "input"):
			l.Protocols, l.ProtocolUnknown = transports(cw.From(2))
			l.ProtocolLine = c.Line.Number
		case cw.Prefix("no", "transport", "input"), cw.Prefix("default", "transport", "input"):
			l.Protocols, l.ProtocolLine = x.defaultTransports(), c.Line.Number
			l.ProtocolUnknown = l.Protocols == nil
		case cw.Prefix("exec-timeout"):
			m, err1 := strconv.Atoi(cw.At(1))
			s, err2 := strconv.Atoi(cmp.Or(cw.At(2), "0"))
			if err1 != nil || err2 != nil {
				x.tally.Unrecognized(baseline.FacetLine, c.Line.Number, token.Keyword(c, x.p.Config.Dialect()))
				continue
			}
			l.Idle = time.Duration(m)*time.Minute + time.Duration(s)*time.Second
		case cw.Prefix("access-class"):
			if !cw.Has("out") {
				l.ACL, l.ACLLine = cw.At(1), c.Line.Number
			}
		case cw.Prefix("authorization", "commands"):
			if set, ok := x.p.AAA.Set(cw.At(3)); ok {
				l.CommandAuthorization = set.Commands.Remote()
			}
		case cw.Prefix("accounting", "commands"):
			if set, ok := x.p.AAA.Set(cw.At(3)); ok {
				l.CommandAccounting = set.CommandAccounting.Remote()
			}
		}
	}
	switch {
	case x.newModel || local:
		// "login local" without new-model checks the local database.
		l.Auth = baseline.LineAuthAAA
	case login:
		l.Auth, l.PasswordSet = baseline.LineAuthPassword, password
	default:
		l.Auth = baseline.LineAuthNone
	}
	return l
}

func (x *extraction) defaultTransports() []string {
	if x.centec {
		return nil
	}
	return []string{"ssh", "telnet"}
}

func transports(w token.Words) ([]string, bool) {
	out := []string{}
	unknown := len(w) == 0
	for _, t := range w {
		switch t {
		case "all":
			return []string{"ssh", "telnet"}, false
		case "ssh", "telnet":
			out = append(out, t)
		case "none":
		default:
			unknown = true
		}
	}
	return out, unknown
}

// account decodes "username NAME [privilege N] [password|secret T X]".
func (x *extraction) account(n *parse.Node, w token.Words) {
	name := w.At(1)
	i, ok := x.users[name]
	if !ok {
		i = len(x.p.Accounts)
		x.users[name] = i
		x.p.Accounts = append(x.p.Accounts, baseline.Account{Name: name, Line: n.Line.Number})
	}
	a := &x.p.Accounts[i]
	if lvl, ok := w.After("privilege"); ok {
		a.Roles = append(a.Roles, "level-"+lvl)
		a.Admin = a.Admin || lvl == "15"
	}
	if w.Has("secret") {
		a.PasswordSet, a.Hashed = true, true
	} else if t, ok := w.After("password"); ok {
		a.PasswordSet = true
		a.Hashed = t == "5" || t == "8" || t == "9"
	}
	if w.Has("nopassword") {
		a.PasswordSet = false
	}
}

func (x *extraction) logging(n *parse.Node, w token.Words, no bool) {
	l := &x.p.Logging
	switch {
	case w.Prefix("logging", "on"):
		l.State = baseline.StateEnabled
		if no {
			l.State = baseline.StateDisabled
		}
	case no:
	case w.Prefix("logging", "host"), w.Prefix("logging", "server", "address"):
		rest := w.From(2)
		if w.At(1) == "server" {
			rest = w.From(3)
		}
		s := baseline.Server{Rank: baseline.RankOrdered, Port: rest.Int("port"), Line: n.Line.Number}
		s.VRF, _ = rest.After("vrf")
		for _, t := range rest {
			if t != "vrf" && t != "ipv6" && t != "mgmt-if" && t != "inband" && s.Host == "" {
				s.Host = t
			}
			if t == "vrf" {
				break
			}
		}
		if s.Host == "" {
			x.tally.Unrecognized(baseline.FacetLogging, n.Line.Number, token.Keyword(n, x.p.Config.Dialect()))
			return
		}
		l.Hosts = append(l.Hosts, s)
	case w.Prefix("logging", "source-interface"):
		l.Source = w.At(2)
	}
}

func (x *extraction) ntp(n *parse.Node, w token.Words, no bool) {
	t := &x.p.Time
	switch {
	case no:
	case w.Prefix("ntp", "server"), w.Prefix("ntp", "peer"):
		rest := w.From(2)
		s := baseline.Server{Rank: baseline.RankOrdered, Keyed: rest.Has("key"), Line: n.Line.Number}
		if rest.At(0) == "vrf" {
			s.VRF, rest = rest.At(1), rest.From(2)
		}
		if rest.At(0) == "mgmt-if" || rest.At(0) == "inband" || rest.At(0) == "ip" {
			rest = rest.From(1)
		}
		s.Host = rest.At(0)
		s.Source, _ = rest.After("source")
		if rest.Has("prefer") {
			s.Rank = baseline.RankPrimary
		}
		t.NTP = append(t.NTP, s)
	case w.Prefix("ntp", "source"):
		t.Source, t.SourceLine = w.At(2), n.Line.Number
	case w.Prefix("ntp", "authenticate"):
		t.Auth = true
	}
}

func (x *extraction) clock(n *parse.Node, w token.Words) {
	if !w.Prefix("clock", "timezone") {
		return
	}
	d, ok := tz.Hours(w.At(3), w.At(4))
	if !ok {
		x.tally.Unrecognized(baseline.FacetClock, n.Line.Number, token.Keyword(n, x.p.Config.Dialect()))
		return
	}
	x.p.Time.Timezone = baseline.Timezone{Name: w.At(2), Offset: d, Set: true, Line: n.Line.Number}
}

func (x *extraction) snmp(n *parse.Node, w token.Words, no bool) {
	s := &x.p.SNMP
	switch {
	case no:
	case w.Prefix("snmp-server", "community"):
		s.Communities = append(s.Communities, community(n, w))
		s.State = baseline.StateEnabled
		s.RecordVersion("v2c", n.Line.Number)
	case w.Prefix("snmp-server", "user"):
		u := baseline.SNMPUser{Name: w.At(2), Auth: w.Has("auth"), Privacy: w.Has("priv"), Line: n.Line.Number}
		if w.Has("v3") {
			s.Users = append(s.Users, u)
			s.RecordVersion("v3", n.Line.Number)
		}
		s.State = baseline.StateEnabled
	case w.Prefix("snmp-server", "host"):
		s.TrapHosts = append(s.TrapHosts, baseline.Server{Host: w.At(2), Rank: baseline.RankOrdered, Line: n.Line.Number})
	case w.Prefix("snmp-server", "location"):
		s.Location = strings.Join(w.From(2), " ")
	case w.Prefix("snmp-server", "contact"):
		s.Contact = strings.Join(w.From(2), " ")
	case w.Prefix("snmp-server", "enable"), w.Prefix("snmp-server", "manager"):
		s.State = baseline.StateEnabled
	}
}

// community decodes "snmp-server community NAME [view V] [RO|RW|read-only|
// read-write] [ipv6 ACL] [ACL]".
func community(n *parse.Node, w token.Words) baseline.Community {
	c := baseline.Community{Name: secret.New(w.At(2)), Line: n.Line.Number}
	rest := w.From(3)
	for i := 0; i < len(rest); i++ {
		switch strings.ToLower(rest[i]) {
		case "view", "ipv6":
			i++
		case "rw", "read-write":
			c.Write = true
		case "ro", "read-only":
		default:
			c.ACL, c.ACLLine = rest[i], n.Line.Number
		}
	}
	return c
}

// ip decodes ip http/ssh switches and named access lists.
func (x *extraction) ip(n *parse.Node, w token.Words, no bool) {
	svc := &x.p.Services
	state := baseline.StateEnabled
	if no {
		state = baseline.StateDisabled
	}
	switch {
	case w.Prefix("ip", "http", "server"):
		svc.HTTP.State, svc.HTTP.Line = state, n.Line.Number
	case w.Prefix("ip", "http", "secure-server"):
		svc.HTTPS.State, svc.HTTPS.Line = state, n.Line.Number
	case w.Prefix("ip", "http", "access-class"):
		svc.HTTP.ACL = w.At(len(w) - 1)
		svc.HTTPS.ACL = svc.HTTP.ACL
	case w.Prefix("ip", "ssh", "version"):
		x.sshV2 = w.At(3) == "2"
	case w.Prefix("ip", "access-list") && !no:
		name := w.At(3)
		if w.At(2) != "standard" && w.At(2) != "extended" {
			name = w.At(2)
		}
		a := baseline.ACL{Name: name, Rules: len(n.Children), Line: n.Line.Number}
		if len(w) == 4 && w.At(2) == "standard" {
			var bad *parse.Node
			a.Sources, bad = mgmt.SourceSet(n, false)
			if bad != nil {
				x.tally.Unrecognized(baseline.FacetACL, bad.Line.Number, token.Keyword(bad, x.p.Config.Dialect()))
			}
		}
		x.p.ACLs[name] = a
	}
}

// wiredRole resolves switching defaults before interpreting ports in configuration order.
func (x *extraction) wiredRole(doc *config.Document) {
	p := x.p
	x.centec = strings.EqualFold(p.Device.Vendor, "centec") || strings.EqualFold(p.Device.Platform, "centec")
	model := strings.ToUpper(p.Device.Model)
	routed := false
	for _, n := range doc.Root().Children {
		w := token.Split(n.Text)
		switch w.At(0) {
		case "switch":
			if w.At(2) == "provision" && w.At(3) != "" {
				x.switching = true
				if model == "" {
					model = strings.ToUpper(w.At(3))
				}
			}
		case "interface":
			x.switching = x.switching || slices.ContainsFunc(n.Children, func(c *parse.Node) bool {
				return c.Text == "switchport" || strings.HasPrefix(c.Text, "switchport ")
			})
			if interfaceKind(w.At(1)) == baseline.InterfacePhysical {
				routed = routed || slices.ContainsFunc(n.Children, func(c *parse.Node) bool {
					return c.Text == "no switchport" || strings.HasPrefix(c.Text, "ip address ")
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

func (x *extraction) finishLines() {
	for _, n := range x.lines {
		l := x.decodeLine(n)
		set, _ := x.p.AAA.Management(l.MethodSet)
		l.CommandAuthorization = l.CommandAuthorization || set.Commands.Remote()
		l.CommandAccounting = l.CommandAccounting || set.CommandAccounting.Remote()
		x.p.Lines = append(x.p.Lines, l)
		if l.Kind == baseline.LineVTY && l.Usable() && l.Allows("telnet") {
			x.p.Services.Telnet.State, x.p.Services.Telnet.Line = baseline.StateEnabled, cmp.Or(l.ProtocolLine, l.Line)
		}
	}
	if x.p.Services.Telnet.State != baseline.StateEnabled {
		vty := x.p.LinesOf(baseline.LineVTY)
		if (x.centec && len(vty) == 0) || slices.ContainsFunc(vty, func(l baseline.Line) bool { return l.ProtocolUnknown }) {
			x.p.Services.Telnet.State = baseline.StateUnset
		}
	}
}

// iface decodes an individual interface. Admission control and the PAE role are
// independent; an automatic MAC-only authenticator has no wired 802.1X PAE.
func (x *extraction) iface(n *parse.Node, w token.Words) {
	name := strings.Join(w.From(1), "")
	i := baseline.Interface{Name: name, Kind: interfaceKind(name), Line: n.Line.Number, Control: baseline.ControlBypass}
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
	for _, c := range n.Children {
		cw := token.Split(c.Text)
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
	pae                               string
	paeLine, legacyLine               int
	openLine, noDot1xLine, policyLine int
}

// resolve combines independently configured PAE, control, and authentication method selection.
func (a portAuth) resolve(i *baseline.Interface) {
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
	if a.noDot1xLine > 0 {
		i.Dot1x, i.Dot1xLine = false, a.noDot1xLine
	}
	if a.policyLine > 0 && i.Control != baseline.ControlBypass && i.Control != baseline.ControlBlocked {
		// An IBNS control subscriber policy determines which methods run.
		i.Control, i.ControlLine = baseline.ControlUnknown, a.policyLine
	}
}

func (x *extraction) portAuth(i *baseline.Interface, a *portAuth, c *parse.Node, w token.Words, no bool) bool {
	line := c.Line.Number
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
		a.noDot1xLine = 0
		if !no && !w.Has("dot1x") {
			a.noDot1xLine = line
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
		i.Shutdown, i.ShutdownLine = !no, c.Line.Number
	case w.At(0) == "description":
		i.Description, i.DescriptionLine = strings.Join(w.From(1), " "), c.Line.Number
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
			x.tally.Unrecognized(baseline.FacetInterface, c.Line.Number, token.Keyword(c, x.p.Config.Dialect()))
		}
	case w.Prefix("switchport", "access", "vlan"):
		i.AccessVLAN, i.AccessVLANLine = w.Int("vlan"), c.Line.Number
		if no {
			i.AccessVLAN = 0
		}
	case w.At(0) == "channel-group":
		i.Member, i.MemberLine, i.Aggregate = !no, c.Line.Number, ""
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
