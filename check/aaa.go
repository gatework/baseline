package check

import (
	"context"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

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
			assess.CategorySecurity, facets(baseline.FacetAAA, baseline.FacetAAACommandAuthorization)), commandAuthorization),
		assess.Check(meta("aaa.accounting", titleAAAAccounting, assess.SeverityMedium, assess.CategoryCompliance,
			facets(baseline.FacetAAA, baseline.FacetAAAAccounting)),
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
		out = appendMethodNone(out, p, m, "login", m.Set.Login)
		out = appendMethodNone(out, p, m, "authorization", m.Set.Authorization)
		if m.Set.Login.Remote() && !m.Set.Login.Has(baseline.MethodLocal) {
			f := found(p, device(p).Child("aaa", m.Name), m.Set.Line, fixAAA, detailNoFallback, m.Set.Login)
			f.Fields = []evidence.Field{{Key: "deviation", Value: "local_fallback"}}
			out = append(out, f)
		}
	}
	for _, m := range p.CommandAuthorizationPaths() {
		out = appendMethodNone(out, p, m, "command", m.Set.Commands)
	}
	return out
}

func appendMethodNone(out []assess.Finding, p *baseline.Posture, m baseline.ManagementPath, name string, list baseline.MethodList) []assess.Finding {
	if !list.Has(baseline.MethodNone) {
		return out
	}
	f := found(p, device(p).Child("aaa", m.Name), m.Set.Line, fixAAA, detailMethodNone, name, list)
	f.Fields = []evidence.Field{{Key: "deviation", Value: "method_none." + name}}
	return append(out, f)
}

func commandAuthorization(in Input) []assess.Finding {
	p := in.Model
	out := remoteLists(p, p.CommandAuthorizationPaths(), "command", func(s baseline.MethodSet) baseline.MethodList { return s.Commands })
	return append(out, lineSwitch(p, "command", "command authorization", func(l baseline.Line) (bool, int) {
		return l.CommandAuthorization, l.CommandAuthorizationLine
	})...)
}

func accounting(in Input) []assess.Finding {
	p := in.Model
	out := remoteLists(p, p.ManagementPaths(), "accounting", func(s baseline.MethodSet) baseline.MethodList { return s.Accounting })
	out = append(out, remoteLists(p, p.CommandAccountingPaths(), "command accounting",
		func(s baseline.MethodSet) baseline.MethodList { return s.CommandAccounting })...)
	return append(out, lineSwitch(p, "command accounting", "command accounting", func(l baseline.Line) (bool, int) {
		return l.CommandAccounting, l.CommandAccountingLine
	})...)
}

func remoteLists(p *baseline.Posture, paths []baseline.ManagementPath, name string, list func(baseline.MethodSet) baseline.MethodList) []assess.Finding {
	var out []assess.Finding
	for _, m := range paths {
		if list(m.Set).Remote() {
			continue
		}
		f := found(p, device(p).Child("aaa", m.Name), m.Set.Line, fixAAA, detailNotRemote, name, list(m.Set))
		f.Fields = []evidence.Field{{Key: "function", Value: name}}
		out = append(out, f)
	}
	return out
}

func lineSwitch(p *baseline.Posture, name, switchName string, state func(baseline.Line) (bool, int)) []assess.Finding {
	var out []assess.Finding
	for _, l := range p.LinesOf(baseline.LineVTY) {
		if on, line := state(l); l.Usable() && !on {
			f := found(p, lineSubject(p, l), l.Line, fixAAA, detailLineSwitch, lineName(l), switchName)
			f.Evidence = appendLines(f.Evidence, p, line)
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
		hosts, ok := p.AAA.ServerHosts(m.Set.Login, "authentication")
		if !ok {
			continue // The extractor marks unresolved management paths partial.
		}
		fs := serverFindings(p, device(p).Child("aaa", m.Name), m.Set.Line, fixAAA, spec, hosts)
		if len(fs) > 0 {
			for _, s := range p.AAA.Servers(m.Set.Login, "authentication") {
				for i := range fs {
					fs[i].Evidence = appendLines(fs[i].Evidence, p, s.Line)
				}
			}
		}
		out = append(out, fs...)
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
	for _, m := range p.ManagementPaths() {
		if !m.Found {
			continue
		}
		seen := make(map[baseline.Server]bool)
		for _, s := range p.AAA.Servers(m.Set.Login, "authentication") {
			if !s.Keyed && !seen[s] {
				seen[s] = true
				f := found(p, device(p).Child("aaa", m.Name), s.Line, fixAAA, detailNoKey, s.Host)
				f.Fields = []evidence.Field{{Key: "deviation", Value: "server_key." + s.Host}}
				out = append(out, f)
			}
		}
	}
	return out
}
