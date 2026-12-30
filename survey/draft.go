package survey

import (
	"cmp"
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
// "${region}" instead. Local settings are not drafted. With no proposals,
// Draft returns no document, so a caller cannot publish an empty policy.
func (s Survey) Draft() ([]byte, error) {
	return s.DraftWithMinimums(nil)
}

// Minimum binds an explicit policy floor to a selected inventory device.
// The server count seen on a device is never a source of this value.
type Minimum struct {
	DeviceID string
	Check    string
	Count    int
}

// DraftWithMinimums preserves approved overrides when the draft is used
// as a standalone trial. Other checks keep their built-in minimums.
func (s Survey) DraftWithMinimums(minimums []Minimum) ([]byte, error) {
	if err := s.validateDraft(); err != nil {
		return nil, err
	}
	doc, err := s.draftLayers()
	if err != nil {
		return nil, err
	}
	if len(doc.Layers) == 1 && len(doc.Layers[0].Checks) == 0 {
		return nil, nil
	}
	if err := doc.preserveMinimums(minimums); err != nil {
		return nil, err
	}
	body, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("survey: draft: %w", err)
	}
	header := fmt.Sprintf(
		"# Draft from %d devices, quorum %g, at least %d supporting devices per scope.\n"+
			"# Compare against the formal policy on the same selection before adoption.\n"+
			"# Review other settings and waivers separately. This file replaces the trial policy.\n",
		s.Devices, s.Quorum, cmp.Or(s.MinSamples, DefaultMinSamples),
	)
	return append([]byte(header), body...), nil
}

func (s Survey) draftLayers() (draftDoc, error) {
	doc := draftDoc{Layers: []draftLayer{{Name: "default", Checks: map[string]draftCheck{}}}}
	regional := map[string]map[string]draftCheck{}
	for _, k := range surveyKeys(s.ExactEndpoints) {
		if k.Local {
			continue
		}
		g, _ := s.Lookup(k.Check, "global")
		template := s.regionNamed(k, g)
		parents := s.reachedRegions(k.Check)
		if template {
			doc.Layers[0].Checks[k.Check] = draftCheck{Params: map[string]any{k.Param: "${region}"}}
		} else if g.Reached {
			if err := setLiteral(doc.Layers[0].Checks, k, g.Consensus); err != nil {
				return draftDoc{}, err
			}
		}
		for _, d := range s.Distributions {
			if d.Check != k.Check || d.Scope == "global" || !d.Reached {
				continue
			}
			if d.Consensus == inherited(d, g, template, parents) {
				continue
			}
			if regional[d.Scope] == nil {
				regional[d.Scope] = map[string]draftCheck{}
			}
			if err := setLiteral(regional[d.Scope], k, d.Consensus); err != nil {
				return draftDoc{}, err
			}
		}
	}
	scopes := slices.Sorted(maps.Keys(regional))
	for _, scope := range scopes {
		if !exactScope(scope) {
			return draftDoc{}, fmt.Errorf("survey: draft: scope %q cannot be represented by a single selector", scope)
		}
		name := strings.Replace(scope, "=", "-", 1)
		doc.Layers = append(doc.Layers, draftLayer{Name: name, Scope: []string{scope}, Checks: regional[scope]})
	}
	return doc, nil
}

// Group equal floors together to avoid introducing one policy layer per device.
func (doc *draftDoc) preserveMinimums(floors []Minimum) error {
	type target struct{ device, check string }
	seen := make(map[target]bool, len(floors))
	groups := make(map[string]*draftLayer)
	for _, f := range floors {
		switch f.Check {
		case "ntp.servers", "logging.hosts", "aaa.servers", "snmp.trap_hosts":
		default:
			return fmt.Errorf("survey: unexpected minimum for %q", f.Check)
		}
		k := target{device: f.DeviceID, check: f.Check}
		if seen[k] || f.Count < 0 || !exactScope("id="+f.DeviceID) {
			return fmt.Errorf("survey: invalid or duplicate minimum for %q", f.Check)
		}
		seen[k] = true
		name := fmt.Sprintf("minimum-%s-%d", f.Check, f.Count)
		if groups[name] == nil {
			groups[name] = &draftLayer{
				Name:   name,
				Checks: map[string]draftCheck{f.Check: {Params: map[string]any{"min": f.Count}}},
			}
		}
		groups[name].Scope = append(groups[name].Scope, "id="+f.DeviceID)
	}
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		l := groups[name]
		slices.Sort(l.Scope)
		doc.Layers = append(doc.Layers, *l)
	}
	return nil
}

// Draft can be called on a decoded survey. A repeated scope could double
// the represented population and manufacture support for a region template.
func (s Survey) validateDraft() error {
	if err := ValidateQuorum(s.Quorum); err != nil {
		return err
	}
	if s.MinSamples < 0 {
		return fmt.Errorf("survey: draft: invalid minimum sample count")
	}
	params := map[string]string{}
	for _, k := range surveyKeys(s.ExactEndpoints) {
		params[k.Check] = k.Param
	}
	if s.Devices < 0 {
		return fmt.Errorf("survey: draft: negative device count")
	}
	// A device has at most one site and one region. Missing labels are
	// allowed, and different rules for the same scope count the same fleet.
	sizes := map[string]int{"global": s.Devices}
	left := map[string]int{"region": s.Devices, "site": s.Devices}
	type key struct{ check, scope string }
	seen := make(map[key]struct{}, len(s.Distributions))
	for i := range s.Distributions {
		d := &s.Distributions[i]
		k := key{check: d.Check, scope: d.Scope}
		if _, duplicate := seen[k]; duplicate {
			return fmt.Errorf("survey: draft: duplicate distribution at index %d", i)
		}
		seen[k] = struct{}{}
		size, valid := d.population(s.Devices)
		if !valid {
			return fmt.Errorf("survey: draft: invalid population at index %d", i)
		}
		if expected, ok := sizes[d.Scope]; ok {
			if expected != size {
				return fmt.Errorf("survey: draft: inconsistent scope population at index %d", i)
			}
		} else {
			group, value, _ := strings.Cut(d.Scope, "=")
			available, known := left[group]
			if !known || value == "" || size > available {
				return fmt.Errorf("survey: draft: invalid scope or population at index %d", i)
			}
			sizes[d.Scope] = size
			left[group] -= size
		}
		if params[d.Check] == "" || d.Param != params[d.Check] {
			return fmt.Errorf("survey: draft: inconsistent parameter at index %d", i)
		}
		if !d.supportsConsensus(s.Quorum, cmp.Or(s.MinSamples, DefaultMinSamples)) {
			return fmt.Errorf("survey: draft: inconsistent consensus at index %d", i)
		}
	}
	return nil
}

// Subtract before summing to reject overflow in decoded counters.
func (d *Distribution) population(limit int) (int, bool) {
	remaining := limit
	for _, count := range [...]int{d.Eligible, d.Unsupported, d.NotApplicable} {
		if count < 0 || count > remaining {
			return 0, false
		}
		remaining -= count
	}
	return limit - remaining, true
}

// Validate the claimed winner against the actual vote counts and the
// current quorum. Neither reference values nor mixed paths supply votes.
func (d *Distribution) supportsConsensus(quorum float64, minimum int) bool {
	if !d.Reached {
		return d.Consensus == ""
	}
	if d.Tied || d.Consensus == "" || d.Eligible <= 0 {
		return false
	}
	remaining := d.Eligible
	for _, n := range []int{d.Absent, d.Unknown} {
		if n < 0 || n > remaining {
			return false
		}
		remaining -= n
	}
	if remaining != d.Observed || d.Mixed < 0 || d.Mixed > remaining {
		return false
	}
	remaining -= d.Mixed
	votes := make(map[string]int, len(d.Values))
	var runnerUp int
	for _, v := range d.Values {
		if v.Count <= 0 || v.Count > remaining || v.Value == "" || votes[v.Value] != 0 {
			return false
		}
		votes[v.Value] = v.Count
		remaining -= v.Count
		if v.Value != d.Consensus {
			runnerUp = max(runnerUp, v.Count)
		}
	}
	winner := votes[d.Consensus]
	if winner < minimum || winner <= runnerUp || remaining != 0 {
		return false
	}
	return float64(winner)/float64(d.Eligible) >= quorum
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
	case "id":
		probe.ID = value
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
func inherited(d, global Distribution, template bool, parents map[string]string) string {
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
	if v, ok := parents[d.Region]; ok {
		return v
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
	if k.Param == "servers" || k.Param == "endpoints" {
		// Consensus describes the observed list. Order and minimum are
		// independent policy decisions.
		params[k.Param] = Split(value)
	}
	checks[k.Check] = draftCheck{Params: params}
	return nil
}

func (s Survey) reachedRegions(check string) map[string]string {
	parents := make(map[string]string)
	for _, d := range s.Distributions {
		if region, ok := strings.CutPrefix(d.Scope, "region="); ok && d.Check == check && d.Reached {
			parents[region] = d.Consensus
		}
	}
	return parents
}
