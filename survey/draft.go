package survey

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/device"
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
			if err := setLiteral(doc.Layers[0].Checks, k, g.Consensus); err != nil {
				return nil, err
			}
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
			if err := setLiteral(regional[d.Scope], k, d.Consensus); err != nil {
				return nil, err
			}
		}
	}
	scopes := slices.Sorted(maps.Keys(regional))
	for _, scope := range scopes {
		if !exactScope(scope) {
			return nil, fmt.Errorf("survey: draft: scope %q cannot be represented by a single selector", scope)
		}
		name := strings.Replace(scope, "=", "-", 1)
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

// A comma or whitespace can turn an inventory literal into several terms.
// Require the generated selector to match its original field verbatim.
func exactScope(scope string) bool {
	key, value, ok := strings.Cut(scope, "=")
	if !ok || strings.ContainsAny(value, ", \t\n\r") {
		return false
	}
	var probe device.Device
	switch key {
	case "site":
		probe.Site = value
	case "region":
		scope = "label:" + scope
		probe.Labels = map[string]string{"region": value}
	default:
		return false
	}
	sel, err := device.ParseSelection([]string{scope}, nil)
	return err == nil && sel.Match(probe)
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
// region for every device, including unsupported devices, because policy
// resolution precedes capability checks.
func (s Survey) regionNamed(k Key, global Distribution) bool {
	if k.Param != "domain" {
		return false
	}
	var regions, eligible, represented int
	for _, d := range s.Distributions {
		region, ok := strings.CutPrefix(d.Scope, "region=")
		if !ok || d.Check != k.Check {
			continue
		}
		represented += d.Eligible + d.Unsupported
		if strings.TrimSpace(region) == "" {
			return false
		}
		if d.Eligible == 0 {
			continue
		}
		if !d.Reached || !strings.EqualFold(d.Consensus, region) {
			return false
		}
		regions++
		eligible += d.Eligible
	}
	return regions > 1 && eligible == global.Eligible && represented == s.Devices
}

func setLiteral(checks map[string]draftCheck, k Key, value string) error {
	if strings.Contains(value, "${") {
		return fmt.Errorf("survey: draft: %s contains a policy variable delimiter", k.Check)
	}
	params := map[string]any{k.Param: value}
	if k.Param == "servers" {
		servers := Split(value)
		params[k.Param], params["order"], params["min"] = servers, "strict", len(servers)
	}
	checks[k.Check] = draftCheck{Params: params}
	return nil
}
