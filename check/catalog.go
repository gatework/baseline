package check

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
)

// Rule is a check over one device posture.
type Rule = assess.Rule[*baseline.Posture]

// Input is what a check evaluates.
type Input = assess.Input[*baseline.Posture]

// Rules returns the vendor-neutral checks in report order.
func Rules() []Rule {
	rules := slices.Concat(aaaRules(), loggingRules(), timeRules(), snmpRules(), lineRules(), serviceRules(),
		accountRules(), nacRules(), interfaceRules())
	for i, r := range rules {
		id := r.Meta().ID
		if scope := objectScope(id); scope != nil {
			scoped := objectRule{Rule: r, visit: scope}
			switch id {
			case "logging.hosts":
				rules[i] = endpointRule{scoped, baseline.FacetLoggingSource}
			case "ntp.servers":
				rules[i] = endpointRule{scoped, baseline.FacetNTPSource}
			default:
				rules[i] = scoped
			}
		}
	}
	return rules
}

// New returns the catalog of the vendor-neutral checks and the given
// extra rules (vendor text rules).
func New(extra ...Rule) (*assess.Catalog[*baseline.Posture], error) {
	return assess.NewCatalog(slices.Concat(Rules(), extra)...)
}

// meta declares a check.
func meta(id assess.RuleID, title string, sev assess.Severity, cat assess.Category,
	requires []evidence.Dimension, params ...assess.Param,
) assess.Meta {
	return assess.Meta{ID: id, Title: title, Severity: sev, Category: cat, Requires: requires, Params: params}
}

func facets(f ...evidence.Dimension) []evidence.Dimension { return f }

// device returns the subject of a device-level finding.
func device(p *baseline.Posture) assess.Subject { return assess.NewSubject("device", p.Device.Label()) }

// found builds one finding about subject; line, when positive, is cited as
// evidence in the device configuration.
func found(p *baseline.Posture, sub assess.Subject, line int, fix, detail string, args ...any) assess.Finding {
	f := assess.Finding{Subject: sub, Detail: fmt.Sprintf(detail, args...), Remediation: &assess.Remediation{Summary: fix}}
	if line > 0 {
		f.Evidence = []evidence.SourceRef{sourceRef(p, line)}
	}
	return f
}

// withReason records a closed, non-identifying observation. Changing the
// reason for the same violation must not change its tracking key.
func withReason(f assess.Finding, reason string) assess.Finding {
	f.Fields = append(f.Fields, evidence.Field{Key: "reason", Value: reason})
	return f
}

func sourceRef(p *baseline.Posture, line int) evidence.SourceRef {
	ref := evidence.SourceRef{Device: p.Device.ID, Command: "configuration", Line: line}
	if p.Config != nil {
		ref.Digest = p.Config.RawDigest()
	}
	return ref
}

// serverParams are the parameters of a server-list check.
func serverParams(id string) []assess.Param {
	return []assess.Param{
		assess.List("servers"), assess.Text("order", string(OrderStrict)),
		assess.Bool("exclusive", false), assess.Integer("min", serverMinimum(id)),
	}
}

// Keep the validation floor and catalog default identical.
func serverMinimum(id string) int {
	switch id {
	case "ntp.servers", "aaa.servers":
		return 2
	case "logging.hosts", "snmp.trap_hosts":
		return 1
	}
	return 0
}

func serverSpec(in Input) (ServerSpec, error) {
	s := ServerSpec{
		Expected: in.Params.List("servers"), Order: Order(in.Params.Text("order")),
		Exclusive: in.Params.Bool("exclusive"), Min: in.Params.Integer("min"),
	}
	if !s.Order.Valid() {
		return s, fmt.Errorf("%w: order %q is not strict, primary or any", ErrParam, s.Order)
	}
	return s, nil
}

// serverFindings turns server-list problems into findings.
func serverFindings(p *baseline.Posture, sub assess.Subject, line int, fix string, spec ServerSpec, actual []string) []assess.Finding {
	var out []assess.Finding
	for _, pr := range spec.Compare(actual) {
		var f assess.Finding
		switch pr.Kind {
		case ProblemMissing:
			f = found(p, sub, line, fix, detailMissing, strings.Join(pr.Hosts, ", "))
		case ProblemUnexpected:
			f = found(p, sub, line, fix, detailUnexpected, strings.Join(pr.Hosts, ", "))
		case ProblemOrder:
			f = found(p, sub, line, fix, detailOrder, strings.Join(actual, " > "), strings.Join(spec.Expected, " > "))
		case ProblemTooFew:
			f = found(p, sub, line, fix, detailTooFew, pr.Detail)
		}
		f.Expected, f.Actual = strings.Join(spec.Expected, " > "), strings.Join(actual, " > ")
		f.Fields = []evidence.Field{{Key: "problem", Value: string(pr.Kind)}}
		if pr.Kind == ProblemTooFew {
			f.Fields = append(f.Fields, evidence.Field{Key: "minimum", Value: itoa(spec.Min)},
				evidence.Field{Key: "observed_count", Value: itoa(len(actual))})
		}
		if pr.Kind == ProblemMissing || pr.Kind == ProblemUnexpected {
			for _, endpoint := range pr.Hosts {
				f.Fields = append(f.Fields, evidence.Field{Key: "endpoint", Value: endpoint})
			}
		}
		out = append(out, f)
	}
	return out
}

// firstLine returns the configuration line of the first server, or 0.
func firstLine(servers []baseline.Server) int {
	if len(servers) == 0 {
		return 0
	}
	return servers[0].Line
}

// sourceCheck reports a missing source interface, or one not matching
// pattern (a path.Match glob, case-insensitive) when pattern is set.
func sourceCheck(p *baseline.Posture, sub assess.Subject, source, pattern, fix string, line int) []assess.Finding {
	var f assess.Finding
	switch {
	case source == "":
		f = withReason(found(p, sub, line, fix, detailNoSource), "missing")
	case pattern != "" && !globMatch(pattern, source):
		f = withReason(found(p, sub, line, fix, detailSourceMismatch, source, pattern), "mismatched")
	default:
		return nil
	}
	f.Expected, f.Actual = cmp.Or(pattern, valueConfigured), cmp.Or(source, valueUnset)
	return []assess.Finding{f}
}
