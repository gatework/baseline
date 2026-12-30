package report

import (
	"maps"
	"slices"
	"strconv"

	"github.com/gatework/netops/v2/evidence"
)

// Requirement is the assistant-safe declaration for one rule and device.
// Layer numbers are one-based in the recorded applied order, never names.
type Requirement struct {
	LayerBasis  string            `json:"layer_basis"`
	Declaration evidence.Digest   `json:"declaration_sha256,omitempty"`
	Definition  evidence.Digest   `json:"definition_sha256,omitempty"`
	Enabled     bool              `json:"enabled"`
	Severity    string            `json:"severity"`
	EnabledBy   int               `json:"enabled_by,omitempty"`
	SeverityBy  int               `json:"severity_by,omitempty"`
	Parameters  []ParameterSource `json:"parameters"`
}

// ParameterSource exposes closed facts only. In particular no lookup keys,
// addresses, descriptions, policy text or user-defined names are copied.
type ParameterSource struct {
	Name          string `json:"name"`
	Source        string `json:"source"`
	Layer         int    `json:"layer,omitempty"`
	Value         string `json:"value,omitempty"`
	SiteDependent bool   `json:"site_dependent,omitempty"`
}

// Requirement projects the frozen policy. A legacy override with no recorded
// provenance must not be attributed to the current policy or a guessed layer.
func (c Check) Requirement(d Device) Requirement {
	override := d.Policy[c.ID]
	layer := func(name string) int {
		if name == "" {
			return 0
		}
		return slices.Index(d.Layers, name) + 1
	}
	out := Requirement{
		LayerBasis: "matched_order",
		Enabled:    override.Enabled == nil || *override.Enabled,
		Severity:   c.EffectiveSeverity(d).String(),
		EnabledBy:  layer(d.EnabledBy[c.ID]),
		SeverityBy: layer(d.SeverityBy[c.ID]),
		Parameters: []ParameterSource{},
	}
	if c.Definition.Valid() {
		out.Definition = c.Definition
	}
	// Keep the built-in declaration separate from optional text-rule definitions.
	// This is an identity of the public schema, never a verification fingerprint.
	hash := evidence.NewHasher("baseline/declaration/v1").String("id", string(c.ID)).
		String("severity", c.Severity.String()).String("definition", string(out.Definition))
	for _, dim := range c.Requires {
		hash.String("requires", string(dim))
	}
	for _, name := range slices.Sorted(maps.Keys(c.Params)) {
		if !knownParameter(name) {
			continue
		}
		hash.String("name", name).String("kind", string(c.Params[name].Kind)).
			String("default", safeParameter(name, c.Params[name].Default))
		param := ParameterSource{
			Name: name, Source: "default",
			SiteDependent: slices.Contains(d.SiteParameters[c.ID], name),
		}
		value, ok := override.Params[name]
		if ok {
			param.Layer = layer(d.ParamLayers[c.ID][name])
			param.Source = parameterOrigin(d.ParamSources[c.ID][name], param.Layer)
		} else {
			value = c.Params[name].Default
		}
		param.Value = safeParameter(name, value)
		out.Parameters = append(out.Parameters, param)
	}
	out.Declaration = hash.Sum()
	return out
}

func parameterOrigin(source string, layer int) string {
	if layer > 0 {
		switch source {
		case "":
			return "literal"
		case "variable", "lookup", "lookup_default":
			return source
		}
	}
	return "unknown"
}

func knownParameter(name string) bool {
	switch name {
	case "deployment", "domain", "endpoints", "exclusive", "exempt_descriptions",
		"exempt_interfaces", "exempt_vlans", "forbidden", "interface", "max_minutes",
		"method", "min", "names", "offset", "order", "protocol", "servers":
		return true
	default:
		return false
	}
}

func safeParameter(name string, value any) string {
	switch name {
	case "min", "max_minutes":
		switch n := value.(type) {
		case int:
			return strconv.Itoa(n)
		case uint64:
			return strconv.FormatUint(n, 10)
		case float64:
			if n == float64(int(n)) {
				return strconv.Itoa(int(n))
			}
		}
	case "exclusive":
		if b, ok := value.(bool); ok {
			return strconv.FormatBool(b)
		}
	case "order":
		if s, ok := value.(string); ok && slices.Contains([]string{"any", "primary", "strict"}, s) {
			return s
		}
	case "deployment":
		if s, ok := value.(string); ok && slices.Contains([]string{"consistent", "off", "required"}, s) {
			return s
		}
	}
	return ""
}
