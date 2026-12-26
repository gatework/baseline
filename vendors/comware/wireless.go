package comware

import (
	"cmp"
	"context"

	"github.com/gatework/baseline"
	"github.com/gatework/netparse/comware"
)

// A staged template may be enabled before its first binding. Only assess
// domains attached to radios, retaining the first binding in source order.
func (x *extraction) wirelessDomains(ctx context.Context) error {
	doc := x.p.Config
	if len(doc.Sections("wlan ap")) == 0 && len(doc.Sections("wlan ap-group")) == 0 {
		return nil
	}
	cfg := comware.DecodeWLAN(doc.Content())
	if err := ctx.Err(); err != nil {
		return err
	}
	if !cfg.Complete {
		x.tally.Unrecognized(baseline.FacetNAC, cfg.IssueLine, "wlan")
		return nil
	}
	bound := make(map[string]int)
	for _, b := range cfg.Bindings {
		if bound[b.Name] == 0 {
			bound[b.Name] = b.Line
		}
	}
	for _, t := range cfg.Templates {
		line := bound[t.Name]
		if line == 0 {
			continue
		}
		delete(bound, t.Name)
		if !t.Enabled || t.ClientSecurity == "" {
			continue
		}
		var domain string
		var decl int
		switch t.ClientSecurity {
		case "mac":
			domain, decl = t.MACDomain, t.MACLine
		case "dot1x":
			domain, decl = t.Dot1XDomain, t.Dot1XLine
		default:
			x.tally.Unrecognized(baseline.FacetNAC, t.Line, "wlan service-template")
			continue
		}
		x.p.NAC.Bindings = append(x.p.NAC.Bindings, baseline.NACDomain{
			Method: t.ClientSecurity, Binding: "wlan service-template " + t.Name,
			Domain:     cmp.Or(domain, cfg.DefaultDomain, x.p.AAA.Default),
			Line:       cmp.Or(decl, cfg.DefaultDomainLine, x.defaultDomainLine, t.Line),
			EnableLine: t.EnabledLine, BindingLine: line,
		})
	}
	for _, b := range cfg.Bindings {
		if bound[b.Name] == b.Line {
			x.tally.Unrecognized(baseline.FacetNAC, b.Line, "service-template")
		}
	}
	return nil
}
