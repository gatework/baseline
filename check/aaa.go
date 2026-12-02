package check

import (
	"context"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/baseline"
)

func aaaRules() []Rule {
	// Lines only name method sets; without them the default set applies.
	aaa := facets(baseline.FacetAAA, baseline.FacetManagementPaths)
	return []Rule{
		assess.Check(meta("aaa.login_remote", titleAAALogin, assess.SeverityHigh, assess.CategorySecurity, aaa,
			assess.Text("protocol", "")), loginRemote),
		assess.Check(meta("aaa.login_fallback", titleAAAFallback, assess.SeverityHigh, assess.CategorySecurity, aaa),
			loginFallback),
		assess.Check(meta("aaa.command_authorization", titleAAACommandAuthz, assess.SeverityMedium,
			assess.CategorySecurity, aaa), commandAuthorization),
		assess.Check(meta("aaa.accounting", titleAAAAccounting, assess.SeverityMedium, assess.CategoryCompliance, aaa),
			accounting),
		assess.NewRule(meta("aaa.servers", titleAAAServers, assess.SeverityMedium, assess.CategoryConfiguration, aaa,
			serverParams(2)...), aaaServers),
		assess.Check(meta("aaa.server_rank", titleAAAServerRank, assess.SeverityMedium, assess.CategoryConfiguration,
			facets(baseline.FacetAAA)), serverRank),
		assess.Check(meta("aaa.server_key", titleAAAServerKey, assess.SeverityHigh, assess.CategorySecurity, aaa),
			serverKey),
	}
}

func loginRemote(in Input) []assess.Finding {
	p := in.Model
	var out []assess.Finding
	for _, m := range p.ManagementPaths() {
		switch {
		case !m.Found:
			out = append(out, found(p, device(p).Child("aaa", m.Name), 0, fixAAA, detailNoManagementSet, m.Name))
		case !m.Set.Login.Remote():
			out = append(out, found(p, device(p).Child("aaa", m.Name), m.Set.Line, fixAAA, detailLoginLocal, m.Set.Login))
		case in.Params.Text("protocol") != "" && m.Set.Login[0].Protocol != in.Params.Text("protocol"):
			out = append(out, found(p, device(p).Child("aaa", m.Name), m.Set.Line, fixAAA, detailLoginProtocol, m.Set.Login, in.Params.Text("protocol")))
		}
	}
	return out
}

func loginFallback(in Input) []assess.Finding {
	p := in.Model
	var out []assess.Finding
	for _, m := range p.ManagementPaths() {
		if !m.Found {
			continue
		}
		for _, l := range []struct {
			name string
			list baseline.MethodList
		}{{"login", m.Set.Login}, {"authorization", m.Set.Authorization}, {"command", m.Set.Commands}} {
			if l.list.Has(baseline.MethodNone) {
				f := found(p, device(p).Child("aaa", m.Name), m.Set.Line, fixAAA, detailMethodNone, l.name, l.list)
				f.Fields = []evidence.Field{{Key: "deviation", Value: "method_none." + l.name}}
				out = append(out, f)
			}
		}
		if m.Set.Login.Remote() && !m.Set.Login.Has(baseline.MethodLocal) {
			f := found(p, device(p).Child("aaa", m.Name), m.Set.Line, fixAAA, detailNoFallback, m.Set.Login)
			f.Fields = []evidence.Field{{Key: "deviation", Value: "local_fallback"}}
			out = append(out, f)
		}
	}
	return out
}

func commandAuthorization(in Input) []assess.Finding {
	return lineSwitch(in.Model, "command", func(s baseline.MethodSet) baseline.MethodList { return s.Commands },
		func(l baseline.Line) bool { return l.CommandAuthorization }, "command authorization")
}

func accounting(in Input) []assess.Finding {
	p := in.Model
	out := lineSwitch(p, "accounting", func(s baseline.MethodSet) baseline.MethodList { return s.Accounting },
		func(l baseline.Line) bool { return true }, "")
	return append(out, lineSwitch(p, "command accounting",
		func(s baseline.MethodSet) baseline.MethodList { return s.CommandAccounting },
		func(l baseline.Line) bool { return l.CommandAccounting }, "command accounting")...)
}

// lineSwitch reports a management method list that is not remote, and
// usable VTY lines whose per-line switch is off.
func lineSwitch(p *baseline.Posture, name string, list func(baseline.MethodSet) baseline.MethodList,
	on func(baseline.Line) bool, switchName string,
) []assess.Finding {
	var out []assess.Finding
	for _, m := range p.ManagementPaths() {
		if m.Found && !list(m.Set).Remote() {
			f := found(p, device(p).Child("aaa", m.Name), m.Set.Line, fixAAA, detailNotRemote, name, list(m.Set))
			f.Fields = []evidence.Field{{Key: "function", Value: name}}
			out = append(out, f)
		}
	}
	for _, l := range p.LinesOf(baseline.LineVTY) {
		if l.Usable() && !on(l) {
			f := found(p, lineSubject(p, l), l.Line, fixAAA, detailLineSwitch, lineName(l), switchName)
			f.Fields = []evidence.Field{{Key: "function", Value: name}}
			out = append(out, f)
		}
	}
	return out
}

func aaaServers(_ context.Context, in Input) ([]assess.Finding, error) {
	spec, err := serverSpec(in)
	if err != nil {
		return nil, err
	}
	p := in.Model
	var out []assess.Finding
	for _, m := range p.ManagementPaths() {
		if !m.Found {
			continue
		}
		servers := p.AAA.Servers(m.Set.Login, "authentication")
		out = append(out, serverFindings(p, device(p).Child("aaa", m.Name), firstLine(servers), fixAAA, spec, baseline.Hosts(servers))...)
	}
	return out, nil
}

func serverRank(in Input) []assess.Finding {
	p := in.Model
	var out []assess.Finding
	for _, g := range p.AAA.Groups {
		for _, fn := range []string{"authentication", "authorization", "accounting"} {
			var primary, secondary bool
			for _, s := range g.Servers {
				if s.Function != fn {
					continue
				}
				primary = primary || s.Rank == baseline.RankPrimary
				secondary = secondary || s.Rank == baseline.RankSecondary
			}
			if secondary && !primary {
				f := found(p, device(p).Child("aaa-group", g.Name), g.Line, fixAAA, detailNoPrimary, g.Name, fn)
				f.Fields = []evidence.Field{{Key: "function", Value: fn}}
				out = append(out, f)
			}
		}
	}
	return out
}

func serverKey(in Input) []assess.Finding {
	p := in.Model
	var out []assess.Finding
	seen := map[string]bool{}
	for _, m := range p.ManagementPaths() {
		if !m.Found {
			continue
		}
		for _, s := range p.AAA.Servers(m.Set.Login, "authentication") {
			if !s.Keyed && !seen[s.Host] {
				seen[s.Host] = true
				f := found(p, device(p).Child("aaa", m.Name), s.Line, fixAAA, detailNoKey, s.Host)
				f.Fields = []evidence.Field{{Key: "deviation", Value: "server_key." + s.Host}}
				out = append(out, f)
			}
		}
	}
	return out
}
