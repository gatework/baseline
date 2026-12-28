package ios

import (
	"strings"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/mgmt"
	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/baseline/internal/tz"
)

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
		s := baseline.Server{Rank: baseline.RankOrdered, Port: rest.Int("port"), Line: n.Line().Number}
		s.VRF, _ = rest.After("vrf")
		for _, t := range rest {
			if t != "vrf" && t != "ipv6" && t != "mgmt-if" && t != "inband" && s.Host == "" {
				s.Host = t
			}
			if t == "vrf" {
				break
			}
		}
		if s.Host == "" || rest.Has("port") && (s.Port < 1 || s.Port > 65535) || rest.Has("vrf") && s.VRF == "" {
			x.tally.Unrecognized(baseline.FacetLogging, n.Line().Number, token.Keyword(n, x.p.Config.Dialect()))
			return
		}
		l.Hosts = append(l.Hosts, s)
	case w.Prefix("logging", "source-interface"):
		mgmt.LoggingSource(l, x.tally, w.At(2), n.Line().Number)
	}
}

func (x *extraction) ntp(n *parse.Node, w token.Words, no bool) {
	t := &x.p.Time
	switch {
	case no:
	case w.Prefix("ntp", "server"), w.Prefix("ntp", "peer"):
		rest := w.From(2)
		s := baseline.Server{Rank: baseline.RankOrdered, NTPPeer: w.At(1) == "peer", Keyed: rest.Has("key"), Line: n.Line().Number}
		if rest.At(0) == "vrf" {
			s.VRF, rest = rest.At(1), rest.From(2)
		}
		if rest.At(0) == "mgmt-if" || rest.At(0) == "inband" || rest.At(0) == "ip" {
			rest = rest.From(1)
		}
		s.Host = rest.At(0)
		s.Source, _ = rest.After("source")
		if s.Host == "" || s.Host == "prefer" || s.Host == "source" || s.Host == "key" ||
			rest.Has("source") && s.Source == "" || s.Keyed && rest.Int("key") <= 0 {
			x.tally.Unrecognized(baseline.FacetNTP, n.Line().Number, "ntp "+w.At(1))
			return
		}
		if rest.Has("prefer") {
			s.Rank = baseline.RankPrimary
		}
		t.NTP = append(t.NTP, s)
	case w.Prefix("ntp", "source"):
		if w.At(2) == "" {
			x.tally.Unrecognized(baseline.FacetNTPSource, n.Line().Number, "ntp source")
			return
		}
		t.Source, t.SourceLine = w.At(2), n.Line().Number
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
		x.tally.Unrecognized(baseline.FacetClock, n.Line().Number, token.Keyword(n, x.p.Config.Dialect()))
		return
	}
	x.p.Time.Timezone = baseline.Timezone{Name: w.At(2), Offset: d, Set: true, Line: n.Line().Number}
}

func (x *extraction) snmp(n *parse.Node, w token.Words, no bool) {
	s := &x.p.SNMP
	switch {
	case no:
	case w.Prefix("snmp-server", "community"):
		s.Communities = append(s.Communities, community(n, w))
		s.State = baseline.StateEnabled
		s.RecordVersion("v2c", n.Line().Number)
	case w.Prefix("snmp-server", "user"):
		u := baseline.SNMPUser{Name: w.At(2), Auth: w.Has("auth"), Privacy: w.Has("priv"), Line: n.Line().Number}
		if w.Has("v3") {
			s.Users = append(s.Users, u)
			s.RecordVersion("v3", n.Line().Number)
		}
		s.State = baseline.StateEnabled
	case w.Prefix("snmp-server", "host"):
		h, ok := mgmt.TrapHost(w.At(2), w.From(3), "vrf", n.Line().Number)
		if !ok {
			x.tally.Unrecognized(baseline.FacetSNMPTrapHosts, n.Line().Number, "snmp-server host")
			return
		}
		s.TrapHosts = append(s.TrapHosts, h)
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
	c := baseline.Community{Name: secret.New(w.At(2)), Line: n.Line().Number}
	rest := w.From(3)
	for i := 0; i < len(rest); i++ {
		switch strings.ToLower(rest[i]) {
		case "view", "ipv6":
			i++
		case "rw", "read-write":
			c.Write = true
		case "ro", "read-only":
		default:
			c.ACL, c.ACLLine = rest[i], n.Line().Number
		}
	}
	return c
}
