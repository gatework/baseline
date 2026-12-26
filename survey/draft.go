package survey

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// draftDoc mirrors the policy document layout.
type draftDoc struct {
	Layers []draftLayer `yaml:"layers"`
}

type draftLayer struct {
	Name   string                `yaml:"name"`
	Scope  []string              `yaml:"scope,omitempty"`
	Checks map[string]draftCheck `yaml:"checks,omitempty"`
}

type draftCheck struct {
	Params map[string]any `yaml:"params"`
}

// Draft renders a policy whose default layer expects every global
// consensus, whose region layers expect the regional consensus where it
// differs from the global one, and whose site layers expect the site
// consensus where it differs from its region's. When every region's
// consensus of a setting is the region's own name, the default layer uses
// "${region}" instead. Local settings are not drafted.
func (s Survey) Draft() ([]byte, error) {
	if err := ValidateQuorum(s.Quorum); err != nil {
		return nil, err
	}
	doc := draftDoc{Layers: []draftLayer{{Name: "default", Checks: map[string]draftCheck{}}}}
	regional := map[string]map[string]draftCheck{}
	for _, k := range Keys() {
		if k.Local {
			continue
		}
		g, _ := s.Lookup(k.Check, "global")
		template := s.regionNamed(k, g)
		if template {
			doc.Layers[0].Checks[k.Check] = draftCheck{Params: map[string]any{k.Param: "${region}"}}
		} else if g.Reached {
			doc.Layers[0].Checks[k.Check] = draftCheck{Params: params(k, g.Consensus)}
		}
		for _, d := range s.Distributions {
			if d.Check != k.Check || d.Scope == "global" || !d.Reached {
				continue
			}
			if d.Consensus == s.inherited(d, g, template) {
				continue
			}
			if regional[d.Scope] == nil {
				regional[d.Scope] = map[string]draftCheck{}
			}
			regional[d.Scope][k.Check] = draftCheck{Params: params(k, d.Consensus)}
		}
	}
	scopes := slices.Sorted(maps.Keys(regional))
	for _, scope := range scopes {
		name := strings.ReplaceAll(scope, "=", "-")
		doc.Layers = append(doc.Layers, draftLayer{Name: name, Scope: []string{scope}, Checks: regional[scope]})
	}
	body, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("survey: draft: %w", err)
	}
	header := fmt.Sprintf("# Draft baseline policy from %d devices at quorum %g.\n"+
		"# Review expectations and outliers with `baseline survey` before use.\n", s.Devices, s.Quorum)
	return append([]byte(header), body...), nil
}

// inherited returns the effective expectation before d's layer is applied.
func (s Survey) inherited(d, global Distribution, template bool) string {
	if region, ok := strings.CutPrefix(d.Scope, "region="); ok {
		if template {
			return strings.ToLower(region)
		}
		return global.Consensus
	}
	// A site spanning regions has no single proven parent. Emit its own
	// agreed value so it applies regardless of regional policy.
	if d.Region == "" {
		return ""
	}
	if r, ok := s.Lookup(d.Check, "region="+d.Region); ok && r.Reached {
		return r.Consensus
	}
	return global.Consensus
}

// regionNamed requires agreement in every represented region and a known
// region for every eligible device before writing a fleet-wide template.
func (s Survey) regionNamed(k Key, global Distribution) bool {
	if k.Param != "domain" {
		return false
	}
	var regions, eligible int
	for _, d := range s.Distributions {
		region, ok := strings.CutPrefix(d.Scope, "region=")
		if !ok || d.Check != k.Check || d.Eligible == 0 {
			continue
		}
		if !d.Reached || !strings.EqualFold(d.Consensus, region) {
			return false
		}
		regions++
		eligible += d.Eligible
	}
	return regions > 1 && eligible == global.Eligible
}

func params(k Key, value string) map[string]any {
	if k.Param != "servers" {
		return map[string]any{k.Param: value}
	}
	servers := Split(value)
	return map[string]any{"servers": servers, "order": "strict", "min": len(servers)}
}
