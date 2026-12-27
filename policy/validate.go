package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/assess"
)

// The typed YAML decoder drops null list members and maps an explicit null
// to an omitted slice. Keep their original nodes to guard against widening
// the scope of a policy or waiver.
func validateSelectors(body []byte) error {
	type selectors struct {
		Scope  yaml.Node
		Except yaml.Node
	}
	var doc struct {
		Layers  []selectors
		Waivers []selectors
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("%w: selectors: %w", ErrInvalid, err)
	}
	for _, s := range slices.Concat(doc.Layers, doc.Waivers) {
		for _, node := range []yaml.Node{s.Scope, s.Except} {
			if node.IsZero() {
				continue
			}
			var clauses []any
			if err := node.Decode(&clauses); err != nil || len(clauses) == 0 || slices.Contains(clauses, nil) {
				return fmt.Errorf("%w: line %d: scope and except require nonempty selectors", ErrInvalid, node.Line)
			}
		}
	}
	return nil
}

func indexLookups(vars map[string]Lookup) error {
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		v := vars[name]
		if _, builtin := builtins[name]; builtin || !varName.MatchString(name) {
			return fmt.Errorf("%w: variable %q", ErrInvalid, name)
		}
		if !deviceVariable(v.By) {
			return fmt.Errorf("%w: variable %s: by %q is not a device variable", ErrInvalid, name, v.By)
		}
		index := make(map[string]any, len(v.Values))
		for key, value := range v.Values {
			folded := foldKey(key)
			if _, exists := index[folded]; exists {
				return fmt.Errorf("%w: variable %s: duplicate case-insensitive key", ErrInvalid, name)
			}
			index[folded] = value
		}
		v.Values = index
		vars[name] = v
	}
	return nil
}

// Validate even shadowed layers before matching inventory. A malformed
// reference must never silently become a literal policy expectation.
func (p *Policy) validateTemplates(l Layer) error {
	for _, id := range slices.Sorted(maps.Keys(l.Checks)) {
		params := l.Checks[id].Params
		for _, name := range slices.Sorted(maps.Keys(params)) {
			if !p.validTemplate(params[name]) {
				return fmt.Errorf("%w: layer %s: %s.%s: malformed or unknown variable reference", ErrInvalid, l.Name, id, name)
			}
		}
	}
	return nil
}

func (p *Policy) validTemplate(value any) bool {
	switch v := value.(type) {
	case []any:
		return !slices.ContainsFunc(v, func(item any) bool { return !p.validTemplate(item) })
	case string:
		for {
			_, rest, ok := strings.Cut(v, "${")
			if !ok {
				return true
			}
			name, tail, closed := strings.Cut(rest, "}")
			_, lookup := p.vars[name]
			if !closed || (!lookup && !deviceVariable(name)) {
				return false
			}
			v = tail
		}
	}
	return true
}

// foldKey uses the same Unicode equivalence classes as strings.EqualFold.
func foldKey(key string) string {
	return strings.Map(func(r rune) rune {
		for next := unicode.SimpleFold(r); next > r; next = unicode.SimpleFold(r) {
			r = next
		}
		return r
	}, key)
}

// ValidateParameters checks IDs, patterns and parameter names on every layer,
// including layers outside a particular inventory or hidden by later overrides.
// The engine validates the types and values after variable expansion.
func (p *Policy) ValidateParameters(metas []assess.Meta) error {
	known := make([]assess.RuleID, 0, len(metas))
	params := make(map[assess.RuleID][]assess.Param, len(metas))
	for _, m := range metas {
		known = append(known, m.ID)
		params[m.ID] = m.Params
	}
	if err := p.Validate(known); err != nil {
		return err
	}
	for _, l := range p.layers {
		for _, id := range slices.Sorted(maps.Keys(l.Checks)) {
			for _, name := range slices.Sorted(maps.Keys(l.Checks[id].Params)) {
				if !slices.ContainsFunc(params[id], func(p assess.Param) bool { return p.Name() == name }) {
					return fmt.Errorf("%w: layer %s: unknown parameter %s.%s", ErrInvalid, l.Name, id, name)
				}
			}
		}
	}
	return nil
}
