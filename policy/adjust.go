package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
)

// ExactScope limits a local adjustment to one literal site or device ID.
func ExactScope(scope string) bool {
	key, value, ok := strings.Cut(scope, "=")
	return ok && (key == "site" || key == "id") && value != "" &&
		!strings.ContainsAny(value, ",=*?[]|") &&
		strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

// LiteralParameters accepts only a JSON object of policy scalars or lists
// of strings. A repeated key must never silently change an operator's target.
func LiteralParameters(raw string) (map[string]any, error) {
	const limit = 32 << 10
	if len(raw) > limit || !utf8.ValidString(raw) || !json.Valid([]byte(raw)) {
		return nil, fmt.Errorf("%w: invalid parameters", ErrInvalid)
	}
	d := json.NewDecoder(strings.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil, fmt.Errorf("%w: expected parameter object", ErrInvalid)
	}
	out := make(map[string]any)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || !varName.MatchString(name) || out[name] != nil {
			return nil, fmt.Errorf("%w: invalid or duplicate parameter", ErrInvalid)
		}
		var v any
		if d.Decode(&v) != nil || !literal(v) {
			return nil, fmt.Errorf("%w: invalid literal parameter", ErrInvalid)
		}
		out[name] = v
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty parameter object", ErrInvalid)
	}
	return out, nil
}

func literal(v any) bool {
	switch x := v.(type) {
	case string:
		return !strings.Contains(x, "${") && strings.IndexFunc(x, unicode.IsControl) < 0
	case []any:
		for _, item := range x {
			value, ok := item.(string)
			if !ok || !literal(value) {
				return false
			}
		}
		return true
	case float64, bool:
		return true
	default:
		return false
	}
}

// WithScopedParameters adds a final, explicitly scoped layer to a validated
// policy. Re-encoding the original tree preserves unrelated declarations,
// including text packs, lookups, exceptions and waivers.
func WithScopedParameters(body []byte, scope, id, raw string) ([]byte, error) {
	if !ExactScope(scope) || id == "" {
		return nil, fmt.Errorf("%w: an exact scope and rule are required", ErrInvalid)
	}
	params, err := LiteralParameters(raw)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%w: invalid policy document", ErrInvalid)
	}
	root := doc.Content[0]
	var layers *yaml.Node
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Tag == "!!merge" {
			return nil, fmt.Errorf("%w: expected explicit policy fields", ErrInvalid)
		}
		if root.Content[i].Value == "layers" {
			layers = root.Content[i+1]
		}
	}
	if layers == nil {
		layers = &yaml.Node{Kind: yaml.SequenceNode}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "layers"}, layers)
	}
	if layers.Kind != yaml.SequenceNode || layers.Anchor != "" {
		return nil, fmt.Errorf("%w: expected explicit policy layers", ErrInvalid)
	}
	target := evidence.NewHasher("baseline/scoped-layer/v1").String("formal", string(evidence.DigestOf(body))).
		String("scope", scope).String("rule", id).Sum()
	var node yaml.Node
	rules := map[assess.RuleID]assess.RulePolicy{assess.RuleID(id): {Params: params}}
	if err := node.Encode(Layer{Name: "review-" + target.Short(), Scope: []string{scope}, Checks: rules}); err != nil {
		return nil, fmt.Errorf("%w: invalid adjustment", ErrInvalid)
	}
	layers.Style = 0
	layers.Content = append(layers.Content, &node)
	updated, err := yaml.Marshal(&doc)
	if err != nil || len(updated) > bootstrap.MaxFileBytes || bytes.Equal(updated, body) {
		return nil, fmt.Errorf("%w: cannot encode scoped policy", ErrInvalid)
	}
	if _, err := Decode(updated); err != nil {
		return nil, err
	}
	return updated, nil
}
