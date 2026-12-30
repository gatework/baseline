package hillstone

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/set/ipset"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/mgmt"
	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/baseline/internal/tz"
)

// Name is the vendor key of this extractor.
const Name = "hillstone"

// aclAdminHost is the pseudo ACL that "admin host" entries form.
const aclAdminHost = "admin-host"

// zones maps StoneOS clock zone names to offsets.
var zones = map[string]string{"china": "+08:00", "beijing": "+08:00", "utc": "+00:00", "gmt": "+00:00"}

// Extractor decodes StoneOS configurations. It is stateless and safe for
// concurrent use.
type Extractor struct{}

// New returns a Hillstone extractor.
func New() *Extractor { return &Extractor{} }

// Vendor returns "hillstone".
func (*Extractor) Vendor() string { return Name }

// Facets returns the management dimensions this extractor supports.
func (*Extractor) Facets() []evidence.Dimension {
	return append(mgmt.Facets(), baseline.FacetSNMPTrapHosts, baseline.FacetNTPSource, baseline.FacetNTPAuth)
}

// Dialect returns the StoneOS dialect: blocks end in "exit", "#" starts a
// comment.
func (*Extractor) Dialect() config.Dialect {
	d := mgmt.CiscoDialect()
	d.Name = Name
	d.Comments = []string{"!", "#"}
	d.Terminators = []string{"exit", "End", "end"}
	d.Sensitive = append(d.Sensitive, mgmt.Sensitive("secret", "community", "password", "key", "value")...)
	return d
}

// Extract builds the posture of d from doc.
func (e *Extractor) Extract(ctx context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	p := &baseline.Posture{Device: d, Config: doc, ACLs: map[string]baseline.ACL{}}
	p.NAC.Wired = baseline.WiredOther
	p.AAA.Default = "admin"
	p.Logging.State = baseline.StateEnabled
	p.Time.NTPState = baseline.StateDisabled
	p.SNMP.State = baseline.StateDisabled
	x := &extraction{p: p, tally: baseline.NewTally(d.ID, Name, e.Facets()...), hosts: map[string]mgmt.SourceList{}, manage: map[string]int{}}
	for i := range doc.Root().ChildCount() {
		n := doc.Root().ChildAt(i)
		if i%256 == 0 && ctx.Err() != nil {
			return baseline.Extraction{}, ctx.Err()
		}
		x.statement(n)
	}
	x.finish()
	if err := ctx.Err(); err != nil {
		return baseline.Extraction{}, err
	}
	return x.tally.Result(p), nil
}

type extraction struct {
	p         *baseline.Posture
	tally     *baseline.Tally
	hosts     map[string]mgmt.SourceList // admin host sources by protocol
	manage    map[string]int             // protocol to the line of an interface managing it
	authz     string                     // aaa-server used for admin logins
	authzLine int                        // zero only when the binding is absent
}

func (x *extraction) statement(n *parse.Node) {
	w := token.Split(n.Text())
	switch {
	case w.Prefix("hostname"):
		x.p.Hostname = w.At(1)
	case w.Prefix("Version"), w.Prefix("version"):
		x.p.Version = w.At(1)
	case w.Prefix("aaa-server") && n.ChildCount() > 0:
		x.aaaServer(n, w)
	case w.Prefix("admin", "authorization-mode"), w.Prefix("admin", "auth-server"):
		x.adminBinding(w, n.Line().Number)
	case w.Prefix("admin", "host"):
		proto := w.At(len(w) - 1)
		x.hosts[proto] = x.hosts[proto].With(hostAccess(w), n.Line().Number)
	case w.Prefix("admin", "user"):
		x.account(n, w)
	case w.Prefix("interface"):
		for c := range n.Children() {
			if cw := token.Split(c.Text()); cw.Prefix("manage") {
				x.manage[cw.At(1)] = c.Line().Number
			}
		}
	case w.Prefix("logging", "syslog"):
		s := baseline.Server{Host: w.At(2), Rank: baseline.RankOrdered, Line: n.Line().Number}
		s.VRF, _ = w.After("vrouter")
		s.Port = w.Int("udp")
		if s.Host == "" || w.Has("udp") && (s.Port < 1 || s.Port > 65535) || w.Has("vrouter") && s.VRF == "" {
			x.tally.Unrecognized(baseline.FacetLogging, n.Line().Number, "logging syslog")
			return
		}
		// Host-only policies deduplicate addresses later. Endpoint policies
		// must still see receivers on a different port or in another VRF.
		x.p.Logging.Hosts = append(x.p.Logging.Hosts, s)
	case w.Prefix("ntp", "enable"):
		x.p.Time.NTPState, x.p.Time.NTPStateLine = baseline.StateEnabled, n.Line().Number
	case w.Prefix("ntp", "server"):
		s := baseline.Server{Host: w.At(2), Rank: baseline.RankOrdered, Keyed: w.Has("key"), Line: n.Line().Number}
		s.VRF, _ = w.After("vrouter")
		s.Source, _ = w.After("source")
		if s.Host == "" || w.Has("source") && s.Source == "" || w.Has("vrouter") && s.VRF == "" {
			x.tally.Unrecognized(baseline.FacetNTP, n.Line().Number, "ntp server")
			return
		}
		if w.Has("prefer") {
			s.Rank = baseline.RankPrimary
		}
		x.p.Time.NTP = append(x.p.Time.NTP, s)
	case w.Prefix("ntp", "authentication"):
		x.p.Time.Auth = true
	case w.Prefix("clock", "zone"):
		if off, ok := zones[strings.ToLower(w.At(2))]; ok {
			d, _ := tz.ParseFormat(off)
			x.p.Time.Timezone = baseline.Timezone{Name: w.At(2), Offset: d, Set: true, Line: n.Line().Number}
		} else {
			x.tally.Unrecognized(baseline.FacetClock, n.Line().Number, "clock zone")
		}
	case w.Prefix("snmp-server"):
		x.snmp(n, w)
	}
}

// hostAccess resolves the source grant of "admin host SOURCE PROTOCOL".
func hostAccess(w token.Words) ipset.Range {
	switch {
	case len(w) == 4 && w.At(2) == "any":
		return mgmt.AddressAccess("0.0.0.0/0")
	case len(w) == 4:
		return mgmt.AddressAccess(w.At(2))
	case len(w) == 6 && w.At(2) == "range":
		first, _ := netip.ParseAddr(w.At(3))
		last, _ := netip.ParseAddr(w.At(4))
		r, _ := ipset.NewRange(first, last)
		return r
	}
	return ipset.Range{}
}

// aaaServer decodes "aaa-server NAME type T" blocks: host is the primary,
// backup1 the secondary, backup2 the next.
func (x *extraction) aaaServer(n *parse.Node, w token.Words) {
	kind, _ := w.After("type")
	proto := strings.TrimSuffix(kind, "+")
	if proto != "tacacs" && proto != "radius" {
		return
	}
	g := baseline.ServerGroup{Name: w.At(1), Protocol: proto, Line: n.Line().Number}
	keyed := false
	for c := range n.Children() {
		cw := token.Split(c.Text())
		rank := map[string]baseline.Rank{"host": baseline.RankPrimary, "backup1": baseline.RankSecondary, "backup2": baseline.RankOrdered}
		if r, ok := rank[cw.At(0)]; ok {
			s := baseline.Server{Host: cw.At(1), Rank: r, Line: c.Line().Number}
			s.VRF, _ = cw.After("vrouter")
			g.Servers = append(g.Servers, s)
		}
		keyed = keyed || cw.At(0) == "secret"
	}
	for i := range g.Servers {
		g.Servers[i].Keyed = keyed
	}
	x.p.AAA.Groups = append(x.p.AAA.Groups, g)
}

// account decodes "admin user NAME" blocks.
func (x *extraction) account(n *parse.Node, w token.Words) {
	a := baseline.Account{Name: w.At(2), Services: []string{}, Line: n.Line().Number}
	for c := range n.Children() {
		cw := token.Split(c.Text())
		switch cw.At(0) {
		case "password":
			a.PasswordSet, a.Hashed = true, true
		case "role":
			a.Roles = append(a.Roles, cw.At(1))
			a.Admin = a.Admin || cw.At(1) == "admin"
		case "access":
			a.Services = append(a.Services, cw.At(1))
		}
	}
	x.p.Accounts = append(x.p.Accounts, a)
}

// snmp decodes snmp-server statements; "host" entries are the managers
// allowed to poll, which form the community's ACL.
func (x *extraction) snmp(n *parse.Node, w token.Words) {
	s := &x.p.SNMP
	switch {
	case w.Prefix("snmp-server", "manager"):
		s.State = baseline.StateEnabled
	case w.Prefix("snmp-server", "host"):
		v, explicit := w.After("version")
		line := n.Line().Number
		name, _ := w.After("community")
		if !explicit && !w.Has("version") {
			v, line = "v3", 0
		}
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		if !s.RecordVersion(v, line) {
			x.tally.Unrecognized(baseline.FacetSNMP, n.Line().Number, "snmp-server host")
		}
		if name != "" {
			x.managerCommunity(name, w.Has("rw"), n.Line().Number)
		}
		acl := x.p.ACLs["snmp-manager"]
		acl.Name, acl.Rules, acl.Line = "snmp-manager", acl.Rules+1, n.Line().Number
		x.p.ACLs["snmp-manager"] = acl
	case w.Prefix("snmp-server", "trap-host"):
		h, ok := mgmt.TrapHost(w.At(2), w.From(3), "vrouter", n.Line().Number)
		if !ok {
			x.tally.Unrecognized(baseline.FacetSNMPTrapHosts, n.Line().Number, "snmp-server trap-host")
			return
		}
		s.TrapHosts = append(s.TrapHosts, h)
	case w.Prefix("snmp-server", "user"):
		s.Users = append(s.Users, baseline.SNMPUser{Name: w.At(2), Auth: w.Has("authentication"), Privacy: w.Has("encryption"),
			Line: n.Line().Number})
	case w.Prefix("snmp-server", "location"):
		s.Location = strings.Join(w.From(2), " ")
	case w.Prefix("snmp-server", "contact"):
		s.Contact = strings.Join(w.From(2), " ")
	}
}

// Keep the first evidence of write access, even if a read-only manager
// using the same community appeared earlier.
func (x *extraction) managerCommunity(name string, write bool, line int) {
	s := &x.p.SNMP
	idx := slices.IndexFunc(s.Communities, func(c baseline.Community) bool { return c.Name.Reveal() == name })
	if idx < 0 {
		s.Communities = append(s.Communities, baseline.Community{
			Name: secret.New(name), Write: write, ACL: "snmp-manager", Line: line, ACLLine: line,
		})
	} else if write && !s.Communities[idx].Write {
		s.Communities[idx].Write, s.Communities[idx].Line = true, line
	}
}

// Keep the reference until all groups (including forward declarations) are
// known. Conflicting bindings cannot be resolved by taking the last word.
func (x *extraction) adminBinding(w token.Words, line int) {
	var target string
	switch {
	case len(w) == 4 && w.Prefix("admin", "authorization-mode", "aaa-server"):
		target = w.At(3)
	case len(w) == 3 && w.Prefix("admin", "auth-server"):
		target = w.At(2)
	}
	if x.authzLine != 0 && x.authz != target {
		target = ""
	}
	x.authz, x.authzLine = target, line
}

func (x *extraction) adminMethods() baseline.MethodSet {
	set := baseline.MethodSet{Name: "admin", Line: x.authzLine}
	if x.authzLine == 0 {
		set.Login = baseline.MethodList{{Kind: baseline.MethodLocal}}
		return set
	}
	g, ok := x.p.AAA.Group(x.authz)
	if !ok || len(g.Servers) == 0 || slices.ContainsFunc(g.Servers, func(s baseline.Server) bool { return strings.TrimSpace(s.Host) == "" }) {
		x.tally.Unrecognized(baseline.FacetManagementPaths, x.authzLine, "admin")
		return set
	}
	set.Login = baseline.MethodList{{Kind: baseline.MethodGroup, Protocol: g.Protocol, Group: g.Name}, {Kind: baseline.MethodLocal}}
	set.Authorization = set.Login
	return set
}

func (x *extraction) finish() {
	x.p.AAA.Sets = append(x.p.AAA.Sets, x.adminMethods())
	svc := &x.p.Services
	for proto, s := range mgmt.Listeners(svc) {
		s.State = baseline.StateDisabled
		if line, ok := x.manage[proto]; ok {
			s.State, s.Line = baseline.StateEnabled, line
		}
		x.hosts[proto].Bind(s, x.p.ACLs, aclAdminHost, proto)
	}
	svc.SSHv1.State = baseline.StateDisabled
}
