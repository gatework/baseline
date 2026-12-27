package ios

import (
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
)

type serverRef struct{ protocol, name string }

func (x *extraction) register(ref serverRef, s baseline.Server) {
	if _, ok := x.hosts[ref]; !ok {
		x.order = append(x.order, ref)
	}
	x.hosts[ref] = s
}

// IOS permits the same host to serve RADIUS and TACACS+ independently.
// Private servers belong to their group only. Built-in groups follow
// declaration order and contain all global servers of their protocol.
func (x *extraction) resolveGroups() {
	a := &x.p.AAA
	for _, m := range x.members {
		i := slices.IndexFunc(a.Groups, func(g baseline.ServerGroup) bool {
			return g.Name == m.group && g.Protocol == m.protocol
		})
		if i < 0 {
			continue
		}
		s, ok := x.hosts[serverRef{m.protocol, m.host}]
		if m.private != nil {
			s = *m.private
		} else if !ok || s.Host == "" {
			x.tally.Unrecognized(baseline.FacetAAA, m.line, "server")
			continue
		}
		s.Rank, s.Line = baseline.RankOrdered, m.line
		s.Keyed = s.Keyed || x.keyed[m.protocol]
		a.Groups[i].Servers = append(a.Groups[i].Servers, s)
	}
	for _, name := range []string{"tacacs+", "radius"} {
		if _, ok := a.Group(name); ok || !x.usesGroup(name) {
			continue
		}
		g := baseline.ServerGroup{Name: name, Protocol: protocol(name)}
		for _, ref := range x.order {
			if ref.protocol == g.Protocol {
				s := x.hosts[ref]
				s.Rank, s.Keyed = baseline.RankOrdered, s.Keyed || x.keyed[ref.protocol]
				g.Servers = append(g.Servers, s)
			}
		}
		if len(g.Servers) > 0 {
			a.Groups = append(a.Groups, g)
		}
	}
}

func (x *extraction) usesGroup(name string) bool {
	for _, set := range x.p.AAA.Sets {
		for _, methods := range []baseline.MethodList{set.Login, set.Authorization, set.Commands, set.Accounting, set.CommandAccounting} {
			for _, method := range methods {
				if method.Group == name {
					return true
				}
			}
		}
	}
	return false
}

// aaa decodes aaa new-model, groups and method lists.
func (x *extraction) aaa(n *parse.Node, w token.Words, no bool) {
	switch {
	case w.Prefix("aaa", "new-model"):
		x.newModel = !no
	case no:
	case w.Prefix("aaa", "group", "server"):
		g := baseline.ServerGroup{Name: w.At(4), Protocol: protocol(w.At(3)), Line: n.Line().Number}
		for c := range n.Children() {
			cw := token.Split(c.Text())
			switch {
			case cw.Prefix("server", "name"):
				x.members = append(x.members, member{group: g.Name, protocol: g.Protocol, host: cw.At(2), line: c.Line().Number})
			case cw.Prefix("server-private"):
				s := baseline.Server{Host: cw.At(1), Keyed: cw.Has("key"), Line: c.Line().Number}
				x.members = append(x.members, member{group: g.Name, protocol: g.Protocol, host: s.Host, private: &s, line: c.Line().Number})
			case cw.Prefix("server"):
				x.members = append(x.members, member{group: g.Name, protocol: g.Protocol, host: cw.At(1), line: c.Line().Number})
			}
		}
		x.p.AAA.Groups = append(x.p.AAA.Groups, g)
	case w.Prefix("aaa", "authentication", "login"):
		x.set(w.At(3), n).Login = x.methods(n, w.From(4), baseline.FacetManagementPaths)
	case w.Prefix("aaa", "authorization", "exec"):
		x.set(w.At(3), n).Authorization = x.methods(n, w.From(4), baseline.FacetManagementPaths)
	case w.Prefix("aaa", "authorization", "commands"):
		if w.At(3) == "15" {
			x.set(w.At(4), n).Commands = x.methods(n, w.From(5), baseline.FacetAAACommandAuthorization)
		}
	case w.Prefix("aaa", "accounting", "exec"):
		x.set(w.At(3), n).Accounting = x.methods(n, w.From(4), baseline.FacetAAAAccounting)
	case w.Prefix("aaa", "accounting", "commands"):
		if w.At(3) == "15" {
			x.set(w.At(4), n).CommandAccounting = x.methods(n, w.From(5), baseline.FacetAAAAccounting)
		}
	}
}

func (x *extraction) set(name string, n *parse.Node) *baseline.MethodSet {
	for i := range x.p.AAA.Sets {
		if x.p.AAA.Sets[i].Name == name {
			return &x.p.AAA.Sets[i]
		}
	}
	x.p.AAA.Sets = append(x.p.AAA.Sets, baseline.MethodSet{Name: name, Line: n.Line().Number})
	return &x.p.AAA.Sets[len(x.p.AAA.Sets)-1]
}

// methods decodes an IOS method chain. Unknown steps can change the order
// of fallback, so the list cannot substantiate a successful check.
func (x *extraction) methods(n *parse.Node, w token.Words, dim evidence.Dimension) baseline.MethodList {
	var out baseline.MethodList
	for i := 0; i < len(w); i++ {
		switch w[i] {
		case "group":
			if i+1 >= len(w) {
				x.tally.Unrecognized(dim, n.Line().Number, "aaa group")
				return nil
			}
			i++
			m := baseline.Method{Kind: baseline.MethodGroup, Group: w[i]}
			if w[i] == "tacacs+" || w[i] == "radius" {
				m.Protocol = protocol(w[i])
			}
			out = append(out, m)
		case "local", "local-case":
			out = append(out, baseline.Method{Kind: baseline.MethodLocal})
		case "none":
			out = append(out, baseline.Method{Kind: baseline.MethodNone})
		case "start-stop", "stop-only", "wait-start":
		default:
			x.tally.Unrecognized(dim, n.Line().Number, "aaa")
			return nil
		}
	}
	if len(out) == 0 {
		x.tally.Unrecognized(dim, n.Line().Number, "aaa")
	}
	return out
}

// serverBlock decodes "tacacs server NAME" and "radius server NAME"
// blocks, which define a server named NAME.
func (x *extraction) serverBlock(n *parse.Node, w token.Words) {
	if w.At(1) != "server" {
		return
	}
	s := baseline.Server{Line: n.Line().Number}
	for c := range n.Children() {
		cw := token.Split(c.Text())
		switch {
		case cw.Prefix("address"):
			s.Host = cw.At(2)
		case cw.Prefix("key"), cw.Prefix("pac", "key"):
			s.Keyed = true
		case cw.Prefix("port"):
			s.Port = cw.Int("port")
		}
	}
	if s.Host == "" || w.At(2) == "" {
		x.tally.Unrecognized(baseline.FacetAAA, n.Line().Number, w.At(0)+" server")
		return
	}
	x.register(serverRef{protocol(w.At(0)), w.At(2)}, s)
}

// legacyServer decodes "tacacs-server host A [key K]" and global keys.
func (x *extraction) legacyServer(n *parse.Node, w token.Words, no bool) {
	proto := protocol(w.At(0))
	switch {
	case no:
	case w.At(1) == "host":
		if w.At(2) == "" {
			x.tally.Unrecognized(baseline.FacetAAA, n.Line().Number, w.At(0)+" host")
			return
		}
		x.register(serverRef{proto, w.At(2)}, baseline.Server{Host: w.At(2), Keyed: w.Has("key"), Port: w.Int("port"), Line: n.Line().Number})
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
