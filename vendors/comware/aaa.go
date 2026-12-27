package comware

import (
	"strings"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
)

// aaaScheme decodes "hwtacacs scheme NAME" and "radius scheme NAME"
// blocks. Other hwtacacs/radius statements (nas-ip, dynamic-author,
// session-control) are global options the model does not hold.
func (x *extraction) aaaScheme(n *parse.Node, w token.Words) {
	if w.At(1) != "scheme" {
		return
	}
	if w.At(2) == "" {
		x.unknown(n, baseline.FacetAAA)
		return
	}
	g := baseline.ServerGroup{Name: w.At(2), Protocol: protocol(w.At(0)), Line: n.Line().Number}
	keyed := map[string]bool{}
	var vrf string
	for c := range n.Children() {
		cw := token.Split(c.Text())
		switch cw.At(0) {
		case "primary", "secondary":
			s, ok := schemeServer(cw)
			if !ok {
				x.unknown(c, baseline.FacetAAA)
				continue
			}
			s.Line = c.Line().Number
			g.Servers = append(g.Servers, s)
		case "key":
			if !hasKey(cw.From(2)) {
				x.unknown(c, baseline.FacetAAA)
				continue
			}
			keyed[cw.At(1)] = true
		case "vpn-instance":
			vrf = cw.At(1)
		case "nas-ip", "user-name-format", "timer", "accounting-on", "attribute", "retry", "data-flow-format",
			"response-pending-limit", "server-load-sharing", "stop-accounting-buffer", "security-policy-server":
		default:
			x.unknown(c, baseline.FacetAAA)
		}
	}
	for i := range g.Servers {
		s := &g.Servers[i]
		s.Keyed = s.Keyed || keyed[s.Function]
		if s.VRF == "" {
			s.VRF = vrf
		}
	}
	x.p.AAA.Groups = append(x.p.AAA.Groups, g)
}

func hasKey(w token.Words) bool {
	if w.At(0) == "cipher" || w.At(0) == "simple" {
		w = w.From(1)
	}
	return w.At(0) != ""
}

// schemeServer decodes "primary|secondary FUNCTION [ipv6] HOST [port N]
// [vpn-instance V] [key ...]".
func schemeServer(w token.Words) (baseline.Server, bool) {
	s := baseline.Server{Rank: baseline.RankPrimary, Function: w.At(1)}
	if w.At(0) == "secondary" {
		s.Rank = baseline.RankSecondary
	}
	switch s.Function {
	case "authentication", "authorization", "accounting":
	default:
		return s, false
	}
	rest := w.From(2)
	if rest.At(0) == "ipv6" {
		rest = rest.From(1)
	}
	s.Host = rest.At(0)
	if s.Host == "" {
		return s, false
	}
	s.Port = rest.Int("port")
	s.VRF, _ = rest.After("vpn-instance")
	if rest.Has("port") && (s.Port < 1 || s.Port > 65535) || rest.Has("vpn-instance") && s.VRF == "" {
		return s, false
	}
	for i, arg := range rest {
		if arg == "key" {
			s.Keyed = hasKey(rest.From(i + 1))
			return s, s.Keyed
		}
	}
	return s, true
}

// domain decodes "domain NAME" blocks and "domain default enable NAME".
func (x *extraction) domain(n *parse.Node, w token.Words, undo bool) {
	if w.At(1) == "default" {
		if w.At(2) == "enable" && !undo {
			x.p.AAA.Default, x.defaultDomainLine = w.At(3), n.Line().Number
		}
		return
	}
	if undo || len(w) != 2 {
		return
	}
	set := baseline.MethodSet{Name: w.At(1), Line: n.Line().Number}
	var def struct{ authn, authz, acct baseline.MethodList }
	var cmdAcct baseline.MethodList
	for c := range n.Children() {
		cw := token.Split(c.Text())
		var target *baseline.MethodList
		switch {
		case cw.Prefix("authentication", "login"):
			target = &set.Login
		case cw.Prefix("authorization", "login"):
			target = &set.Authorization
		case cw.Prefix("authorization", "command"):
			target = &set.Commands
		case cw.Prefix("accounting", "login"):
			target = &set.Accounting
		case cw.Prefix("accounting", "command"):
			target = &cmdAcct
		case cw.Prefix("authentication", "default"):
			target = &def.authn
		case cw.Prefix("authorization", "default"):
			target = &def.authz
		case cw.Prefix("accounting", "default"):
			target = &def.acct
		default:
			continue
		}
		*target = methods(cw.From(2))
		if len(*target) == 0 {
			switch {
			case cw.At(0) == "accounting":
				x.unknown(c, baseline.FacetAAAAccounting)
			case cw.Prefix("authorization", "command"):
				x.unknown(c, baseline.FacetAAACommandAuthorization)
			default:
				x.unknown(c, baseline.FacetAAA)
			}
		}
	}
	// Login-specific methods fall back to the domain's default methods.
	set.Login = or(set.Login, def.authn)
	set.Authorization = or(set.Authorization, def.authz)
	set.Commands = or(set.Commands, def.authz)
	set.Accounting = or(set.Accounting, def.acct)
	set.CommandAccounting = or(cmdAcct, def.acct)
	// Comware's own default is local for every function.
	local := baseline.MethodList{{Kind: baseline.MethodLocal}}
	set.Login = or(set.Login, local)
	set.Authorization = or(set.Authorization, local)
	set.Accounting = or(set.Accounting, local)
	x.p.AAA.Sets = append(x.p.AAA.Sets, set)
}

// methods decodes "hwtacacs-scheme tac radius-scheme rad local none".
func methods(w token.Words) baseline.MethodList {
	var out baseline.MethodList
	for i := 0; i < len(w); i++ {
		switch t := w[i]; {
		case t == "local":
			out = append(out, baseline.Method{Kind: baseline.MethodLocal})
		case t == "none":
			out = append(out, baseline.Method{Kind: baseline.MethodNone})
		case (t == "hwtacacs-scheme" || t == "radius-scheme") && w.At(i+1) != "":
			out = append(out, baseline.Method{
				Kind: baseline.MethodGroup, Protocol: protocol(strings.TrimSuffix(t, "-scheme")), Group: w[i+1],
			})
			i++
		default:
			return nil
		}
	}
	return out
}

func protocol(word string) string {
	if word == "hwtacacs" {
		return "tacacs"
	}
	return word
}

func or(a, b baseline.MethodList) baseline.MethodList {
	if len(a) > 0 {
		return a
	}
	return b
}
