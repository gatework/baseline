package check

import (
	"strconv"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
)

// Keep the existing policy/waiver subject. The member key below it identifies
// the concrete function or endpoint used by both findings and passing scopes.
func memberField(path assess.Subject) evidence.Field {
	b, _ := path.MarshalText()
	return evidence.Field{Key: "object_key", Value: string(b)}
}

func aaaScope(id assess.RuleID) scopeFunc {
	return func(p *baseline.Posture, _ assess.RulePolicy, visit visitObject) {
		switch id {
		case "aaa.server_rank":
			visitRanks(p, func(g baseline.ServerGroup, _ string, path assess.Subject, _, _ bool) { visit(path, g.Line, "") })
		case "aaa.server_key":
			visitAuthServers(p, func(_ string, s baseline.Server, path assess.Subject) { visit(path, s.Line, "") })
		case "aaa.command_authorization":
			visitFunction(p, p.CommandAuthorizationPaths(), "command", visit)
		case "aaa.accounting":
			visitFunction(p, p.ManagementPaths(), "accounting", visit)
			visitFunction(p, p.CommandAccountingPaths(), "command accounting", visit)
		case "aaa.login_fallback":
			visitFallback(p, visit)
		case "aaa.login_remote", "aaa.servers":
			for _, m := range p.ManagementPaths() {
				skip := ""
				if id == "aaa.servers" && !m.Found {
					skip = "outside_scope"
				}
				visit(assess.NewSubject("aaa", m.Name), m.Set.Line, skip)
			}
		}
	}
}

func visitFunction(p *baseline.Posture, paths []baseline.ManagementPath, function string, visit visitObject) {
	for _, m := range paths {
		visit(assess.NewSubject("aaa", m.Name).Child("function", function), m.Set.Line, "")
	}
	if function == "accounting" {
		return // Only command accounting has a per-line switch.
	}
	for _, l := range p.LinesOf(baseline.LineVTY) {
		skip := ""
		if !l.Usable() {
			skip = "outside_scope"
		}
		visit(assess.NewSubject("line", lineName(l)).Child("function", function), l.Line, skip)
	}
}

func visitFallback(p *baseline.Posture, visit visitObject) {
	emit := func(m baseline.ManagementPath, name string, applies bool) {
		skip := ""
		if !m.Found || !applies {
			skip = "outside_scope"
		}
		visit(assess.NewSubject("aaa", m.Name).Child("deviation", name), m.Set.Line, skip)
	}
	for _, m := range p.ManagementPaths() {
		emit(m, "method_none.login", true)
		emit(m, "method_none.authorization", len(m.Set.Authorization) > 0)
		emit(m, "local_fallback", m.Set.Login.Remote())
	}
	for _, m := range p.CommandAuthorizationPaths() {
		emit(m, "method_none.command", len(m.Set.Commands) > 0)
	}
}

func groupPath(g baseline.ServerGroup) assess.Subject {
	path := assess.NewSubject("aaa-group", g.Name)
	if g.Protocol != "" {
		path = path.Child("protocol", g.Protocol)
	}
	return path
}

// A shared role set has a single identity. When functions declare their own
// roles, check each declared function together with its shared endpoints.
func visitRanks(p *baseline.Posture, visit func(baseline.ServerGroup, string, assess.Subject, bool, bool)) {
	for _, g := range p.AAA.Groups {
		named := false
		for _, fn := range []string{"authentication", "authorization", "accounting"} {
			primary, secondary, specific := serverRoles(g, fn)
			if specific {
				named = true
				visit(g, fn, groupPath(g).Child("function", fn), primary, secondary)
			}
		}
		if !named {
			if primary, secondary, _ := serverRoles(g, ""); primary || secondary {
				visit(g, "shared", groupPath(g).Child("function", "shared"), primary, secondary)
			}
		}
	}
}

// Configuration order alone never proves either role.
func serverRoles(g baseline.ServerGroup, fn string) (primary, secondary, specific bool) {
	for _, s := range g.Servers {
		if !s.Serves(fn) || s.Rank != baseline.RankPrimary && s.Rank != baseline.RankSecondary {
			continue
		}
		primary = primary || s.Rank == baseline.RankPrimary
		secondary = secondary || s.Rank == baseline.RankSecondary
		specific = specific || s.Function != ""
	}
	return primary, secondary, specific
}

// Preserve the group and transport, both of which are lost after flattening
// a login chain to a list of servers. Rank and credential state may change.
func visitAuthServers(p *baseline.Posture, visit func(string, baseline.Server, assess.Subject)) {
	for _, m := range p.ManagementPaths() {
		if !m.Found {
			continue
		}
		if _, ok := p.AAA.ServerHosts(m.Set.Login, "authentication"); !ok {
			continue
		}
		seen := make(map[baseline.Method]bool)
		for _, method := range m.Set.Login {
			if method.Kind != baseline.MethodGroup || seen[method] {
				continue
			}
			seen[method] = true
			g, ok := p.AAA.GroupFor(method.Protocol, method.Group)
			if !ok {
				continue
			}
			for _, s := range g.For("authentication") {
				path := groupPath(g).Child("aaa", m.Name).Child("function", "authentication").Child("server", s.Host)
				if s.VRF != "" {
					path = path.Child("vrf", s.VRF)
				}
				if s.Port > 0 {
					path = path.Child("port", strconv.Itoa(s.Port))
				}
				visit(m.Name, s, path)
			}
		}
	}
}
