package check

import (
	"cmp"
	"context"
	"fmt"
	"iter"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/tz"
)

func loggingRules() []Rule {
	f := facets(baseline.FacetLogging)
	return []Rule{
		assess.Check(meta("logging.enabled", titleLoggingEnabled, assess.SeverityHigh, assess.CategoryConfiguration, f),
			func(in Input) []assess.Finding {
				return enabled(in.Model, in.Model.Logging.State, "info-center", fixLogging)
			}),
		assess.NewRule(meta("logging.hosts", titleLoggingHosts, assess.SeverityMedium, assess.CategoryConfiguration, f,
			append(serverParams("logging.hosts"), assess.List("endpoints"))...), func(_ context.Context, in Input) ([]assess.Finding, error) {
			return serverList(in, "logging", in.Model.Logging.Hosts, fixLogging)
		}),
		assess.Check(meta("logging.source", titleLoggingSource, assess.SeverityLow, assess.CategoryConfiguration, facets(baseline.FacetLoggingSource),
			assess.Text("interface", "")), func(in Input) []assess.Finding {
			p := in.Model
			return sourceCheck(p, device(p).Child("logging", "source"), p.Logging.Source, in.Params.Text("interface"), fixLogging, p.Logging.SourceLine)
		}),
	}
}

func timeRules() []Rule {
	f := facets(baseline.FacetNTP)
	return []Rule{
		assess.Check(meta("ntp.enabled", titleNTPEnabled, assess.SeverityHigh, assess.CategoryConfiguration, f),
			func(in Input) []assess.Finding { return enabled(in.Model, in.Model.Time.NTPState, "NTP", fixNTP) }),
		assess.NewRule(meta("ntp.servers", titleNTPServers, assess.SeverityMedium, assess.CategoryConfiguration, f,
			append(serverParams("ntp.servers"), assess.List("endpoints"))...), func(_ context.Context, in Input) ([]assess.Finding, error) {
			return serverList(in, "ntp", in.Model.Time.NTP, fixNTP)
		}),
		assess.Check(meta("ntp.source", titleNTPSource, assess.SeverityLow, assess.CategoryConfiguration, facets(baseline.FacetNTP, baseline.FacetNTPSource),
			assess.Text("interface", "")), func(in Input) []assess.Finding {
			p := in.Model
			var out []assess.Finding
			for _, peer := range p.Time.Sources() {
				sub := ntpSourceSubject(device(p).Child("ntp", "source"), peer)
				fs := sourceCheck(p, sub, peer.Source, in.Params.Text("interface"), fixNTP, peer.Line)
				if len(fs) > 0 && peer.SourceLine > 0 && peer.Line != peer.SourceLine {
					fs[0].Evidence = append(fs[0].Evidence, sourceRef(p, peer.SourceLine))
				}
				out = append(out, fs...)
			}
			return out
		}),
		assess.Check(meta("ntp.auth", titleNTPAuth, assess.SeverityLow, assess.CategorySecurity, facets(baseline.FacetNTP, baseline.FacetNTPAuth)),
			ntpAuth),
		assess.NewRule(meta("clock.timezone", titleClockTimezone, assess.SeverityLow, assess.CategoryConfiguration,
			facets(baseline.FacetClock), assess.Text("offset", "+08:00")), timezone),
	}
}

// Per-slot authentication takes precedence over the global toggle. Devices
// without slot-level evidence retain the original singleton subject.
func visitNTPAuth(t baseline.Time, sub assess.Subject, visit func(assess.Subject, int, baseline.Server)) {
	hasSlots := false
	for _, s := range t.NTP {
		if s.NTPAuth == baseline.StateUnset {
			continue
		}
		hasSlots = true
		visit(sub.Child("slot", s.Rank.String()), cmp.Or(s.NTPAuthLine, s.Line), s)
	}
	if !hasSlots {
		visit(sub, 0, baseline.Server{})
	}
}

func ntpAuth(in Input) []assess.Finding {
	p := in.Model
	var out []assess.Finding
	visitNTPAuth(p.Time, device(p).Child("ntp", "auth"), func(sub assess.Subject, line int, s baseline.Server) {
		if s.NTPAuth == baseline.StateUnset {
			if !p.Time.Auth {
				out = append(out, found(p, sub, 0, fixNTP, detailDisabled, "NTP 认证"))
			}
			return
		}
		if !s.NTPAuth.Enabled() {
			f := found(p, sub, line, fixNTP, detailNTPAuthSlot, s.Host)
			f.Evidence = appendLines(f.Evidence, p, s.Line)
			out = append(out, f)
		}
	})
	return out
}

func snmpRules() []Rule {
	f := facets(baseline.FacetSNMP)
	return []Rule{
		communityRule{assess.Check(meta("snmp.default_community", titleSNMPDefault, assess.SeverityCritical, assess.CategorySecurity, f,
			assess.List("forbidden", "public", "private", "community", "snmp", "admin", "cisco", "h3c")), defaultCommunity)},
		assess.Check(meta("snmp.write_community", titleSNMPWrite, assess.SeverityHigh, assess.CategorySecurity, f),
			writeCommunity),
		assess.Check(meta("snmp.community_acl", titleSNMPACL, assess.SeverityMedium, assess.CategorySecurity,
			facets(baseline.FacetSNMP, baseline.FacetACL)), communityACL),
		assess.Check(meta("snmp.v3_only", titleSNMPV3Only, assess.SeverityMedium, assess.CategorySecurity, f), v3Only),
		assess.Check(meta("snmp.v3_privacy", titleSNMPV3Privacy, assess.SeverityMedium, assess.CategorySecurity, f),
			v3Privacy),
		assess.NewRule(meta("snmp.trap_hosts", titleSNMPTrapHosts, assess.SeverityLow, assess.CategoryConfiguration,
			facets(baseline.FacetSNMP, baseline.FacetSNMPTrapHosts),
			assess.List("servers"), assess.Text("order", string(OrderAny)), assess.Bool("exclusive", false),
			assess.Integer("min", serverMinimum("snmp.trap_hosts"))),
			func(_ context.Context, in Input) ([]assess.Finding, error) {
				if in.Model.SNMP.State != baseline.StateEnabled {
					return nil, nil
				}
				return serverList(in, "snmp-trap", in.Model.SNMP.TrapHosts, fixSNMP)
			}),
		assess.Check(meta("snmp.location", titleSNMPLocation, assess.SeverityInfo, assess.CategoryConfiguration, f),
			func(in Input) []assess.Finding {
				p := in.Model
				if p.SNMP.State != baseline.StateEnabled || p.SNMP.Location != "" {
					return nil
				}
				return []assess.Finding{found(p, device(p).Child("snmp", "location"), 0, fixSNMP, detailNoLocation)}
			}),
	}
}

// enabled reports a feature that is not enabled.
func enabled(p *baseline.Posture, s baseline.State, name, fix string) []assess.Finding {
	if s.Enabled() {
		return nil
	}
	return []assess.Finding{found(p, device(p).Child("feature", name), 0, fix, detailDisabled, name)}
}

func serverList(in Input, kind string, servers []baseline.Server, fix string) ([]assess.Finding, error) {
	spec, err := serverSpec(in)
	if err != nil {
		return nil, err
	}
	p := in.Model
	var endpoints []Endpoint
	if kind == "logging" || kind == "ntp" {
		endpoints, err = ParseEndpoints(in.Params.List("endpoints"), kind == "ntp")
		if err != nil {
			return nil, err
		}
	}
	sub := device(p).Child(kind, "servers")
	if len(endpoints) == 0 {
		return serverFindings(p, sub, firstLine(servers), fix, spec, baseline.Hosts(servers)), nil
	}
	if len(spec.Expected) > 0 {
		return nil, fmt.Errorf(errEndpointConflict, ErrParam)
	}
	spec.EndpointIdentity = true
	for _, e := range endpoints {
		spec.Expected = append(spec.Expected, e.String())
	}
	source, sourceLine := p.Logging.Source, p.Logging.SourceLine
	if kind == "ntp" {
		source, sourceLine = p.Time.Source, p.Time.SourceLine
	}
	actual := make([]string, 0, len(servers))
	observed := make(map[Endpoint]bool, len(servers))
	for _, s := range baseline.Ordered(servers) {
		e := EndpointOf(s, kind == "ntp", source)
		if !observed[e] {
			actual = append(actual, e.String())
			observed[e] = true
		}
	}
	findings := serverFindings(p, sub, firstLine(servers), fix, spec, actual)
	for i := range findings {
		describeMissingEndpoints(&findings[i], endpoints, observed)
		for _, s := range servers {
			line := s.SourceLine
			if s.Source == "" {
				line = sourceLine
			}
			findings[i].Evidence = appendLines(findings[i].Evidence, p, s.Line, s.PortLine, line)
		}
	}
	return findings, nil
}

func timezone(_ context.Context, in Input) ([]assess.Finding, error) {
	p := in.Model
	want, ok := tz.ParseFormat(in.Params.Text("offset"))
	if !ok {
		return nil, errOffset(in.Params.Text("offset"))
	}
	z := p.Time.Timezone
	sub := device(p).Child("clock", "timezone")
	switch {
	case !z.Set:
		f := found(p, sub, 0, fixClock, detailTimezoneUnset)
		f.Expected = tz.Format(want)
		return []assess.Finding{f}, nil
	case z.Offset != want:
		f := found(p, sub, z.Line, fixClock, detailTimezone, z.Name, tz.Format(z.Offset), tz.Format(want))
		f.Expected, f.Actual = tz.Format(want), tz.Format(z.Offset)
		return []assess.Finding{f}, nil
	}
	return nil, nil
}

func defaultCommunity(in Input) []assess.Finding {
	p := in.Model
	forbidden := in.Params.List("forbidden")
	var out []assess.Finding
	for c, subject := range communitySubjects(p) {
		name := c.Name.Reveal()
		if slices.ContainsFunc(forbidden, func(f string) bool { return strings.EqualFold(f, name) }) {
			out = append(out, found(p, subject, c.Line, fixSNMP, detailCommunity))
		}
	}
	return out
}

// communitySubjects identifies a declaration without using its credential.
// The source line is normally unique. Imported models can omit or reuse a
// line, in which case the declaration's position identifies that entry.
func communitySubjects(p *baseline.Posture) iter.Seq2[baseline.Community, assess.Subject] {
	return func(yield func(baseline.Community, assess.Subject) bool) {
		root := device(p)
		seen := make(map[int]bool)
		for i, c := range p.SNMP.Communities {
			key := "entry-" + itoa(i+1)
			if c.Line > 0 && !seen[c.Line] {
				key = "line-" + itoa(c.Line)
				seen[c.Line] = true
			}
			if !yield(c, root.Child("snmp-community-ref", key)) {
				return
			}
		}
	}
}

// communityRule also recognizes the name-based subjects used by older waivers.
type communityRule struct{ Rule }

// PreviousWaiverSubject returns only the old subject of the matching entry.
// It stays masked in every rendering and is revealed only to match policy.
func (communityRule) PreviousWaiverSubject(p *baseline.Posture, f assess.Finding) (kind string, path secret.Secret) {
	const oldKind = "snmp-community"
	current := f.Subject.String()
	for c, subject := range communitySubjects(p) {
		if subject.String() == current {
			old := device(p).Child(oldKind, strings.ToLower(c.Name.Reveal()))
			return oldKind, secret.New(old.String())
		}
	}
	return "", secret.Secret{}
}

func writeCommunity(in Input) []assess.Finding {
	p := in.Model
	var out []assess.Finding
	for _, c := range p.SNMP.Communities {
		if c.Write {
			out = append(out, found(p, device(p).Child("snmp-community", "write"), c.Line, fixSNMP, detailWriteCommunity))
		}
	}
	return out
}

func communityACL(in Input) []assess.Finding {
	p := in.Model
	var out []assess.Finding
	for _, c := range p.SNMP.Communities {
		sub := device(p).Child("snmp-community", "line-"+itoa(c.Line))
		switch {
		case c.ACL == "":
			out = append(out, found(p, sub, c.Line, fixSNMP, detailCommunityNoACL, c.Line))
		case p.ACLs[c.ACL].Sources != nil && !p.ACLs[c.ACL].SourceRestricted():
			f := found(p, sub, c.Line, fixSNMP, detailACLAll, c.ACL)
			f.Evidence = appendLines(f.Evidence, p, p.ACLs[c.ACL].Line)
			out = append(out, f)
		case !p.HasACL(c.ACL):
			f := found(p, sub, c.Line, fixSNMP, detailCommunityBadACL, c.ACL)
			f.Evidence = appendLines(f.Evidence, p, c.ACLLine)
			out = append(out, f)
		}
	}
	return out
}

func v3Only(in Input) []assess.Finding {
	p := in.Model
	var weak []string
	var refs []evidence.SourceRef
	var defaults []evidence.Field
	for _, fact := range p.SNMP.ActiveVersions() {
		if fact.Version == "v3" {
			continue
		}
		weak = append(weak, fact.Version)
		if fact.VendorDefault {
			defaults = append(defaults, evidence.Field{Key: "vendor_default", Value: fact.Version})
		} else {
			refs = appendLines(refs, p, fact.Lines...)
		}
	}
	if len(weak) == 0 {
		return nil
	}
	f := found(p, device(p).Child("snmp", "version"), 0, fixSNMP, detailVersions, strings.Join(weak, ", "))
	f.Evidence, f.Fields = refs, defaults
	return []assess.Finding{f}
}

func v3Privacy(in Input) []assess.Finding {
	p := in.Model
	var out []assess.Finding
	for _, u := range p.SNMP.Users {
		if !u.Auth || !u.Privacy {
			f := found(p, device(p).Child("snmp-user", u.Name), u.Line, fixSNMP, detailV3User, u.Name, u.Auth, u.Privacy)
			reason := "missing_auth_and_privacy"
			if u.Auth {
				reason = "missing_privacy"
			} else if u.Privacy {
				reason = "missing_auth"
			}
			out = append(out, withReason(f, reason))
		}
	}
	return out
}
