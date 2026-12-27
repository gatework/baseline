package panos

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/mgmt"
	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/baseline/internal/tz"
)

// Name is the vendor key of this extractor.
const Name = "panos"

const aclPermitted = "permitted-ip"

var trapCommunity = regexp.MustCompile(`(?i)\bsnmptrap\b.*?\bcommunity\s+(.+)`)

// Extractor decodes PAN-OS set-format configurations. It is stateless
// and safe for concurrent use.
type Extractor struct{}

// New returns a PAN-OS extractor.
func New() *Extractor { return &Extractor{} }

// Vendor returns "panos".
func (*Extractor) Vendor() string { return Name }

// Facets returns the management dimensions this extractor supports.
func (*Extractor) Facets() []evidence.Dimension {
	return append(mgmt.Facets(), baseline.FacetNTPAuth)
}

// Dialect returns the flat set-format dialect.
func (*Extractor) Dialect() config.Dialect {
	return config.Dialect{
		Name: Name,
		Sensitive: append(mgmt.Sensitive("phash", "password", "secret", "snmp-community-string", "authpwd", "privpwd",
			"key", "auth-key", "api-key", "preshared-key"), trapCommunity),
	}
}

// Extract builds the posture of d from doc.
func (e *Extractor) Extract(ctx context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	p := &baseline.Posture{Device: d, Config: doc, ACLs: map[string]baseline.ACL{}}
	p.NAC.Wired = baseline.WiredOther
	p.AAA.Default = "system"
	p.Logging.State = baseline.StateEnabled
	p.SNMP.State = baseline.StateEnabled
	svc := &p.Services
	svc.Telnet.State, svc.HTTP.State, svc.SSHv1.State, svc.NETCONF.State = baseline.StateDisabled,
		baseline.StateDisabled, baseline.StateDisabled, baseline.StateDisabled
	svc.SSH.State, svc.HTTPS.State = baseline.StateEnabled, baseline.StateEnabled
	x := &extraction{p: p, tally: baseline.NewTally(d.ID, Name, e.Facets()...), profiles: map[string]baseline.Method{}, servers: map[profileKey]map[string]*baseline.Server{},
		users: map[string]int{}}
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

type profileKey struct{ protocol, name string }

type extraction struct {
	systemAuthLine int
	p              *baseline.Posture
	tally          *baseline.Tally
	systemAuth     string                                     // authentication profile of administrators
	profiles       map[string]baseline.Method                 // authentication profile to its server profile
	servers        map[profileKey]map[string]*baseline.Server // server profile to servers by name
	order          map[profileKey][]string                    // server names by profile, in order
	receivers      map[receiverID]*syslogReceiver
	receiverOrder  []receiverID
	users          map[string]int
	permitted      mgmt.SourceList
	communities    []string
	ntpSlots       [2]ntpSlot
}

func (x *extraction) statement(n *parse.Node) {
	w := token.Split(n.Text())
	if w.At(0) != "set" {
		return
	}
	w = w.From(1)
	switch {
	case w.Prefix("deviceconfig", "system"):
		x.system(n, w.From(2))
	case w.Prefix("shared", "authentication-profile") && w.At(3) == "method":
		proto := map[string]string{"tacplus": "tacacs", "radius": "radius"}[w.At(4)]
		if prof, ok := w.After("server-profile"); ok && proto != "" {
			x.profiles[w.At(2)] = baseline.Method{Kind: baseline.MethodGroup, Protocol: proto, Group: prof}
		} else if w.At(4) == "local-database" {
			x.profiles[w.At(2)] = baseline.Method{Kind: baseline.MethodLocal}
		}
	case w.Prefix("shared", "server-profile", "tacplus"), w.Prefix("shared", "server-profile", "radius"):
		x.serverProfile(n, w)
	case w.Prefix("shared", "log-settings", "syslog") && w.At(4) == "server":
		x.syslog(n, w)
	case w.Prefix("mgt-config", "users"):
		x.user(n, w)
	}
}

func (x *extraction) system(n *parse.Node, w token.Words) {
	p := x.p
	switch {
	case w.Prefix("hostname"):
		p.Hostname = w.At(1)
	case w.Prefix("timezone"):
		if d, ok := tz.Named(w.At(1)); ok {
			p.Time.Timezone = baseline.Timezone{Name: w.At(1), Offset: d, Set: true, Line: n.Line().Number}
		} else {
			x.tally.Unrecognized(baseline.FacetClock, n.Line().Number, "timezone")
		}
	case w.Prefix("authentication-profile"):
		x.systemAuth, x.systemAuthLine = w.At(1), n.Line().Number
	case w.Prefix("service"):
		x.service(n, w)
	case w.Prefix("ntp-servers"):
		x.ntp(n, w)
	case w.Prefix("snmp-setting", "access-setting", "version"):
		x.snmpAccess(n, w)
	case w.Prefix("snmp-setting", "snmp-system", "location"):
		p.SNMP.Location = strings.Join(w.From(3), " ")
	case w.Prefix("snmp-setting", "snmp-system", "contact"):
		p.SNMP.Contact = strings.Join(w.From(3), " ")
	case w.Prefix("permitted-ip"):
		for _, source := range w.From(1) {
			if source != "[" && source != "]" {
				x.permitted = x.permitted.With(mgmt.AddressAccess(source), n.Line().Number)
			}
		}
	}
}

// service decodes "service disable-X yes|no".
func (x *extraction) service(n *parse.Node, w token.Words) {
	p := x.p
	state := baseline.StateEnabled
	if w.At(2) == "yes" {
		state = baseline.StateDisabled
	}
	target := map[string]*baseline.Service{"disable-telnet": &p.Services.Telnet, "disable-http": &p.Services.HTTP,
		"disable-https": &p.Services.HTTPS, "disable-ssh": &p.Services.SSH}[w.At(1)]
	if target == nil && w.At(1) != "disable-snmp" {
		return
	}
	if w.At(2) != "yes" && w.At(2) != "no" {
		facet := baseline.FacetService
		switch w.At(1) {
		case "disable-snmp":
			facet = baseline.FacetSNMP
		case "disable-telnet":
			facet = baseline.FacetTelnet
		}
		x.tally.Unrecognized(facet, n.Line().Number, "service")
		return
	}
	if target != nil {
		target.State, target.Line = state, n.Line().Number
	}
	if w.At(1) == "disable-snmp" {
		p.SNMP.State = state
	}
}

type ntpSlot struct {
	server baseline.Server
	mode   string
}

// PAN-OS may declare the authentication mode and address in either order.
func (x *extraction) ntp(n *parse.Node, w token.Words) {
	line := n.Line().Number
	var slot *ntpSlot
	switch w.At(1) {
	case "primary-ntp-server":
		slot = &x.ntpSlots[0]
		slot.server.Rank = baseline.RankPrimary
	case "secondary-ntp-server":
		slot = &x.ntpSlots[1]
		slot.server.Rank = baseline.RankSecondary
	default:
		x.tally.Unrecognized(baseline.FacetNTP, line, "ntp-servers")
		return
	}
	switch w.At(2) {
	case "ntp-server-address":
		host := w.At(3)
		if host == "" || len(w) != 4 || slot.server.Host != "" && slot.server.Host != host {
			x.tally.Unrecognized(baseline.FacetNTP, line, "ntp-server-address")
			return
		}
		slot.server.Host, slot.server.Line = host, line
	case "authentication-type":
		mode := w.At(3)
		if !validNTPMode(w.From(3)) || slot.mode != "" && slot.mode != mode {
			x.tally.Unrecognized(baseline.FacetNTPAuth, line, "authentication-type")
			return
		}
		slot.mode, slot.server.NTPAuthLine = mode, line
	default:
		x.tally.Unrecognized(baseline.FacetNTP, line, "ntp-servers")
	}
}

func validNTPMode(w token.Words) bool {
	switch w.At(0) {
	case "none", "autokey":
		return len(w) == 1
	case "symmetric-key":
		switch w.At(1) {
		case "":
			return len(w) == 1
		case "key-id":
			id := w.Int("key-id")
			return len(w) == 3 && id > 0 && id < 65535
		case "algorithm":
			switch w.At(2) {
			case "md5", "sha1", "sha256", "sha512":
				return len(w) == 3 || len(w) == 5 && w.At(3) == "authentication-key" && w.At(4) != ""
			}
		}
	}
	return false
}

func (x *extraction) finishNTP() {
	t := &x.p.Time
	for _, slot := range x.ntpSlots {
		s := slot.server
		if s.Host == "" {
			continue
		}
		s.NTPAuth = baseline.StateDisabled
		if slot.mode != "" && slot.mode != "none" {
			s.NTPAuth = baseline.StateEnabled
		}
		t.NTP = append(t.NTP, s)
	}
	if len(t.NTP) > 0 {
		t.NTPState = baseline.StateEnabled
		t.Auth = !slices.ContainsFunc(t.NTP, func(s baseline.Server) bool { return !s.NTPAuth.Enabled() })
	}
}

// snmpAccess decodes "snmp-setting access-setting version v2c
// snmp-community-string X" and "... version v3 users U authpwd/privpwd".
func (x *extraction) snmpAccess(n *parse.Node, w token.Words) {
	s := &x.p.SNMP
	v := w.At(3)
	if !s.RecordVersion(v, n.Line().Number) {
		x.tally.Unrecognized(baseline.FacetSNMP, n.Line().Number, "snmp-setting access-setting")
		return
	}
	if name, ok := w.After("snmp-community-string"); ok && !slices.Contains(x.communities, name) {
		x.communities = append(x.communities, name)
		s.Communities = append(s.Communities, baseline.Community{Name: secret.New(name), Line: n.Line().Number})
	}
	if v != "v3" || w.At(4) != "users" {
		return
	}
	i := slices.IndexFunc(s.Users, func(u baseline.SNMPUser) bool { return u.Name == w.At(5) })
	if i < 0 {
		i = len(s.Users)
		s.Users = append(s.Users, baseline.SNMPUser{Name: w.At(5), Line: n.Line().Number})
	}
	s.Users[i].Auth = s.Users[i].Auth || w.Has("authpwd")
	s.Users[i].Privacy = s.Users[i].Privacy || w.Has("privpwd")
}

// serverProfile decodes "shared server-profile tacplus|radius P server S
// address|ip-address|secret ...".
func (x *extraction) serverProfile(n *parse.Node, w token.Words) {
	proto := "tacacs"
	if w.At(2) == "radius" {
		proto = "radius"
	}
	prof := profileKey{proto, w.At(3)}
	if w.At(4) != "server" || w.At(5) == "" {
		return
	}
	if x.servers[prof] == nil {
		x.servers[prof] = map[string]*baseline.Server{}
		if x.order == nil {
			x.order = map[profileKey][]string{}
		}
	}
	name := w.At(5)
	s, ok := x.servers[prof][name]
	if !ok {
		s = &baseline.Server{Rank: baseline.RankOrdered, Line: n.Line().Number}
		x.servers[prof][name] = s
		x.order[prof] = append(x.order[prof], name)
	}
	switch w.At(6) {
	case "address", "ip-address":
		s.Host = w.At(7)
	case "secret":
		s.Keyed = w.At(7) != ""
		if !s.Keyed {
			x.tally.Unrecognized(baseline.FacetAAA, n.Line().Number, "server-profile")
		}
	case "port":
		s.Port = w.Int("port")
	}
}

// user decodes "mgt-config users NAME ...".
func (x *extraction) user(n *parse.Node, w token.Words) {
	name := w.At(2)
	i, ok := x.users[name]
	if !ok {
		i = len(x.p.Accounts)
		x.users[name] = i
		x.p.Accounts = append(x.p.Accounts, baseline.Account{Name: name, Line: n.Line().Number})
	}
	a := &x.p.Accounts[i]
	switch {
	case w.At(3) == "phash", w.At(3) == "password":
		a.PasswordSet, a.Hashed = true, w.At(3) == "phash"
	case w.At(3) == "authentication-profile":
		// Remote administrators have no local login.
		a.Services = []string{}
	case w.Prefix("mgt-config", "users", name, "permissions", "role-based"):
		a.Roles = append(a.Roles, w.At(5))
		a.Admin = a.Admin || w.At(5) == "superuser"
	}
}

func (x *extraction) finish() {
	x.finishSyslog()
	x.finishNTP()
	p := x.p
	for prof, names := range x.order {
		g := baseline.ServerGroup{Name: prof.name, Protocol: prof.protocol}
		for _, name := range names {
			if s := x.servers[prof][name]; s.Host != "" {
				g.Servers = append(g.Servers, *s)
			} else {
				x.tally.Unrecognized(baseline.FacetAAA, s.Line, "server-profile")
			}
		}
		p.AAA.Groups = append(p.AAA.Groups, g)
	}
	slices.SortFunc(p.AAA.Groups, func(a, b baseline.ServerGroup) int {
		if a.Name == b.Name {
			return strings.Compare(a.Protocol, b.Protocol)
		}
		return strings.Compare(a.Name, b.Name)
	})
	login := baseline.MethodList{{Kind: baseline.MethodLocal}}
	m, found := x.profiles[x.systemAuth]
	if x.systemAuthLine > 0 && !found {
		x.tally.Unrecognized(baseline.FacetAAA, x.systemAuthLine, "authentication-profile")
	}
	if found && m.Kind == baseline.MethodGroup {
		if _, ok := p.AAA.GroupFor(m.Protocol, m.Group); !ok {
			x.tally.Unrecognized(baseline.FacetAAA, x.systemAuthLine, "authentication-profile")
		}
		// Local administrators (phash) still log in when the profile fails.
		login = baseline.MethodList{m, {Kind: baseline.MethodLocal}}
	}
	p.AAA.Sets = []baseline.MethodSet{{Name: "system", Login: login, Authorization: login}}
	for _, svc := range []*baseline.Service{&p.Services.SSH, &p.Services.HTTPS, &p.Services.HTTP} {
		if acl, restricted := x.permitted.Apply(svc, aclPermitted); restricted {
			p.ACLs[aclPermitted] = acl
		}
	}
	if p.Services.SSH.Access == baseline.AccessUnknown && p.Services.SSH.AccessLine != 0 && len(p.SNMP.Communities) > 0 {
		x.tally.Unrecognized(baseline.FacetSNMP, p.Services.SSH.AccessLine, "permitted-ip")
	}
	if p.HasACL(aclPermitted) {
		for i := range p.SNMP.Communities {
			p.SNMP.Communities[i].ACL = aclPermitted
			p.SNMP.Communities[i].ACLLine = p.ACLs[aclPermitted].Line
		}
	}
	if len(p.Time.NTP) == 0 {
		p.Time.NTPState = baseline.StateDisabled
	}
}
