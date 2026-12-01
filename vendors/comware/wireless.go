package comware

import (
	"cmp"
	"strings"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/parse"
	"github.com/gatework/wireless/vendors/h3c"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
)

// wirelessDomains resolves the offline wireless decoder's admission model against
// configured radio bindings. A staged template can be enabled before it is bound.
func (x *extraction) wirelessDomains() {
	doc := x.p.Config
	templates := doc.Sections("wlan service-template")
	bound := boundTemplates(doc.Sections("wlan ap"), doc.Sections("wlan ap-group"))
	if len(bound) == 0 {
		return
	}
	o := capture.Output{Command: h3c.CommandConfiguration, Raw: doc.Content().Text()}
	snap := h3c.New(h3c.Options{}).Decode(capture.Capture{Host: x.p.Device.Mgmt, Outputs: []capture.Output{o}})
	cfg, ok := snap.Config()
	if !ok || !snap.Configuration.Status.Complete() {
		x.tally.Unrecognized(baseline.FacetNAC, 0, "wlan")
		return
	}
	// Walk the definitions in configuration order, which also preserves the
	// line numbers that the semantic decoder does not retain.
	for _, n := range templates {
		name := strings.TrimPrefix(n.Text, "wlan service-template ")
		binding := bound[name]
		if binding == nil {
			continue
		}
		t, known := cfg.Templates[name]
		if !known {
			continue
		}
		delete(bound, name)
		if !t.Enabled || t.ClientSecurity == "" {
			continue
		}
		var domain, keyword string
		switch t.ClientSecurity {
		case "mac":
			domain, keyword = t.MACDomain, "mac-authentication domain"
		case "dot1x":
			domain, keyword = t.Dot1XDomain, "dot1x domain"
		default:
			x.unknown(n, baseline.FacetNAC)
			continue
		}
		line := cmp.Or(x.defaultDomainLine, n.Line.Number)
		if decl := n.ChildrenWithPrefix(keyword); len(decl) > 0 {
			line = decl[len(decl)-1].Line.Number
		}
		enabled, enabledHere := n.Child("service-template enable")
		if !enabledHere {
			x.unknown(n, baseline.FacetNAC)
			continue
		}
		x.p.NAC.Bindings = append(x.p.NAC.Bindings, baseline.NACDomain{
			Method: t.ClientSecurity, Binding: "wlan service-template " + name,
			Domain: cmp.Or(domain, cfg.DefaultDomain, x.p.AAA.Default), Line: line,
			EnableLine: enabled.Line.Number, BindingLine: binding.Line.Number,
		})
	}
	// A radio referring to an unknown template cannot prove its domain.
	for _, n := range bound {
		x.unknown(n, baseline.FacetNAC)
	}
}

func boundTemplates(aps, groups []*parse.Node) map[string]*parse.Node {
	bound := make(map[string]*parse.Node)
	add := func(radio *parse.Node) {
		for _, n := range radio.ChildrenWithPrefix("service-template") {
			if name := token.Split(n.Text).At(1); name != "" && (bound[name] == nil || n.Line.Number < bound[name].Line.Number) {
				bound[name] = n
			}
		}
	}
	for _, ap := range aps {
		for _, r := range ap.ChildrenWithPrefix("radio") {
			add(r)
		}
	}
	for _, g := range groups {
		for _, m := range g.ChildrenWithPrefix("ap-model") {
			for _, r := range m.ChildrenWithPrefix("radio") {
				add(r)
			}
		}
	}
	return bound
}
