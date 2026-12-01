package check

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/baseline"
)

func nacRules() []Rule {
	f := facets(baseline.FacetNAC)
	return []Rule{
		assess.Check(meta("nac.dot1x", titleNACDot1x, assess.SeverityMedium, assess.CategorySecurity, f),
			func(in Input) []assess.Finding {
				p := in.Model
				if p.NAC.Dot1x {
					return nil
				}
				return []assess.Finding{found(p, device(p).Child("nac", "dot1x"), 0, fixNAC, detailDisabled, "802.1X")}
			}),
		assess.Check(meta("nac.ports", titleNACPorts, assess.SeverityMedium, assess.CategorySecurity,
			facets(baseline.FacetNAC, baseline.FacetInterface), assess.List("exempt_descriptions"),
			assess.List("exempt_vlans")), nacPorts),
		assess.Check(meta("nac.domain", titleNACDomain, assess.SeverityMedium, assess.CategoryConfiguration, f,
			assess.Text("domain", "")), nacDomain),
		assess.Check(meta("nac.method", titleNACMethod, assess.SeverityLow, assess.CategorySecurity, f,
			assess.Text("method", "eap")), func(in Input) []assess.Finding {
			p := in.Model
			want := in.Params.Text("method")
			if !p.NAC.Dot1x || want == "" || strings.EqualFold(p.NAC.Method, want) {
				return nil
			}
			return []assess.Finding{found(p, device(p).Child("nac", "method"), p.NAC.Line, fixNAC, detailMethod, p.NAC.Method, want)}
		}),
	}
}

func interfaceRules() []Rule {
	f := facets(baseline.FacetInterface)
	return []Rule{
		assess.Check(meta("iface.edge", titleIfaceEdge, assess.SeverityLow, assess.CategoryConfiguration, f,
			assess.List("exempt_descriptions")), func(in Input) []assess.Finding {
			return ports(in, "edge", func(i baseline.Interface) bool { return i.EndHost() && !i.Edge })
		}),
		assess.Check(meta("iface.description", titleIfaceDescription, assess.SeverityInfo, assess.CategoryConfiguration, f,
			assess.List("exempt_descriptions")), func(in Input) []assess.Finding {
			return ports(in, "description", func(i baseline.Interface) bool {
				uplink := i.Kind == baseline.InterfacePhysical || i.Kind == baseline.InterfaceAggregate
				return uplink && !i.Shutdown && (i.Mode == baseline.PortTrunk || i.Mode == baseline.PortRouted) &&
					i.Description == ""
			})
		}),
		assess.Check(meta("iface.vlan1", titleIfaceVLAN1, assess.SeverityLow, assess.CategorySecurity, f,
			assess.List("exempt_descriptions")), func(in Input) []assess.Finding {
			return ports(in, "vlan1", func(i baseline.Interface) bool {
				return i.EndHost() && i.Mode == baseline.PortAccess && i.AccessVLAN == 1
			})
		}),
	}
}

func nacPorts(in Input) []assess.Finding {
	vlans := in.Params.List("exempt_vlans")
	return ports(in, "nac", func(i baseline.Interface) bool {
		if !i.EndHost() || i.Dot1x || i.MACAuth {
			return false
		}
		return i.AccessVLAN == 0 || !slices.Contains(vlans, strconv.Itoa(i.AccessVLAN))
	})
}

// ports aggregates the interfaces that bad selects, minus those whose
// description matches exempt_descriptions, into one finding per device.
func ports(in Input, kind string, bad func(baseline.Interface) bool) []assess.Finding {
	p := in.Model
	exempt := in.Params.List("exempt_descriptions")
	f := assess.Finding{Subject: device(p).Child("ports", kind), Remediation: &assess.Remediation{Summary: fixInterface}}
	for _, i := range p.Interfaces {
		if bad(i) && (i.Description == "" || !anyGlob(exempt, i.Description)) {
			f.Fields = append(f.Fields, evidence.Field{Key: "interface", Value: i.Name})
			f.Evidence = append(f.Evidence, sourceRef(p, i.Line))
		}
	}
	if len(f.Fields) == 0 {
		return nil
	}
	f.Actual = strconv.Itoa(len(f.Fields))
	f.Detail = fmt.Sprintf(detailPorts, len(f.Fields))
	return []assess.Finding{f}
}

func nacDomain(in Input) []assess.Finding {
	p := in.Model
	want := in.Params.Text("domain")
	if want == "" {
		return nil
	}
	// Keep one finding per unexpected domain, with all of its affected
	// bindings. This also covers an enabled authenticator with no domain.
	byDomain := make(map[string]int)
	var out []assess.Finding
	for _, b := range p.NAC.DomainBindings() {
		if strings.EqualFold(b.Domain, want) {
			continue
		}
		key := strings.ToLower(b.Domain)
		i, ok := byDomain[key]
		if !ok {
			sub := device(p).Child("nac", "domain")
			if b.Domain != "" {
				sub = device(p).Child("nac-domain", b.Domain)
			}
			f := found(p, sub, 0, fixNAC, detailDomain, b.Domain, want)
			if b.Domain == "" {
				f.Detail = fmt.Sprintf(detailDomainUnset, want)
			}
			f.Expected, f.Actual = want, cmp.Or(b.Domain, valueUnset)
			i = len(out)
			byDomain[key] = i
			out = append(out, f)
		}
		out[i].Fields = append(out[i].Fields, evidence.Field{Key: "binding", Value: strings.TrimSpace(b.Method + " " + b.Binding)})
		out[i].Evidence = append(out[i].Evidence, sourceRef(p, b.Line))
		for _, line := range []int{b.EnableLine, b.BindingLine} {
			if line > 0 && line != b.Line {
				out[i].Evidence = append(out[i].Evidence, sourceRef(p, line))
			}
		}
	}
	return out
}
