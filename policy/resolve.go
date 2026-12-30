package policy

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/secret"
)

var (
	varName     = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	labelRef    = regexp.MustCompile(`^label\.[a-z][a-z0-9_.-]{0,63}$`)
	varRef      = regexp.MustCompile(`\$\{([a-z][a-z0-9_.-]*)\}`)
	regionTerm  = regexp.MustCompile(`(^|[ ,\t\r\n])region=`)
	wholeVarRef = regexp.MustCompile(`^\$\{([a-z][a-z0-9_.-]*)\}$`)
)

func deviceVariable(name string) bool {
	return builtins[name] != nil || labelRef.MatchString(name)
}

// builtins are the device variables, by name.
var builtins = map[string]func(device.Device) string{
	"name": func(d device.Device) string { return d.Name }, "id": func(d device.Device) string { return d.ID },
	"site": func(d device.Device) string { return d.Site }, "role": func(d device.Device) string { return d.Role },
	"vendor": func(d device.Device) string { return d.Vendor }, "model": func(d device.Device) string { return d.Model },
	"platform": func(d device.Device) string { return d.Platform },
	"region":   func(d device.Device) string { return d.Labels["region"] },
}

// Resolved is the effective policy of one device.
type Resolved struct {
	// Policy is the assess policy with variables expanded.
	Policy assess.Policy
	// Layers are the names of the layers that applied, in order.
	Layers []string
	// Expired are the IDs of waivers that match the device but have
	// expired.
	Expired []string

	// ParamLayers names the layer supplying each effective parameter.
	ParamLayers map[assess.RuleID]map[string]string
	// ParamSources records variable and lookup expansion without disclosing lookup values.
	ParamSources map[assess.RuleID]map[string]string
	// SeverityBy names the layer supplying a severity override.
	SeverityBy map[assess.RuleID]string
	// SiteParameters lists parameters whose effective target depends on a site selector or lookup.
	SiteParameters map[assess.RuleID][]string
	// EnabledBy names the layer which last enabled or disabled a check.
	EnabledBy map[assess.RuleID]string

	waivers []Waiver
}

// Resolve applies the layers that select d, expands variables and selects
// the waivers in force on d at now. known lists every check ID, against
// which enable and disable globs expand.
func (p *Policy) Resolve(d device.Device, now time.Time, known []assess.RuleID) (Resolved, error) {
	return p.ResolveFor(d, now, known, nil)
}

// ResolveFor resolves the full effective policy as Resolve does. It keeps
// active and expired waivers whose check patterns overlap selected. An
// empty selection keeps all waivers that match the device.
func (p *Policy) ResolveFor(d device.Device, now time.Time, known, selected []assess.RuleID) (Resolved, error) {
	r := Resolved{Policy: assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{}}, ParamLayers: map[assess.RuleID]map[string]string{}, EnabledBy: map[assess.RuleID]string{}}
	for _, l := range p.layers {
		if !l.applies(d) {
			continue
		}
		r.Layers = append(r.Layers, l.Name)
		for _, id := range known {
			if slices.ContainsFunc(l.Enable, func(g string) bool { return idMatch(g, id) }) {
				applyRule(&r, id, assess.RulePolicy{Enabled: new(true)}, l.Name)
			}
			if slices.ContainsFunc(l.Disable, func(g string) bool { return idMatch(g, id) }) {
				applyRule(&r, id, assess.RulePolicy{Enabled: new(false)}, l.Name)
			}
		}
		for _, id := range slices.Sorted(maps.Keys(l.Checks)) {
			applyRule(&r, id, l.Checks[id], l.Name)
		}
	}
	r.SiteParameters = p.siteParameters(r.ParamLayers)
	for _, id := range slices.Sorted(maps.Keys(r.Policy.Rules)) {
		rp := r.Policy.Rules[id]
		params, sources, err := p.expand(d, rp.Params)
		if err != nil {
			return Resolved{}, fmt.Errorf("policy: check %s: %w", id, err)
		}
		if len(sources) > 0 {
			if r.ParamSources == nil {
				r.ParamSources = make(map[assess.RuleID]map[string]string)
			}
			r.ParamSources[id] = sources
		}
		rp.Params = params
		r.Policy.Rules[id] = rp
	}
	today := now.Format(dateLayout)
	for _, w := range p.waivers {
		if !w.scope.Match(d) || len(selected) > 0 && !slices.ContainsFunc(selected, w.matchesCheck) {
			continue
		}
		if w.Expires < today {
			r.Expired = append(r.Expired, w.ID)
			continue
		}
		r.waivers = append(r.waivers, w)
	}
	return r, nil
}

// siteParameters follows the winning override, including variable-based site inventories.
func (p *Policy) siteParameters(origins map[assess.RuleID]map[string]string) map[assess.RuleID][]string {
	var out map[assess.RuleID][]string
	for _, layer := range p.layers {
		site := slices.ContainsFunc(layer.Scope, func(scope string) bool { return siteTerm.MatchString(scope) })
		for id, override := range layer.Checks {
			for key, v := range override.Params {
				if origins[id][key] != layer.Name || (!site && !p.siteValue(v)) {
					continue
				}
				if out == nil {
					out = make(map[assess.RuleID][]string)
				}
				out[id] = append(out[id], key)
			}
		}
	}
	for _, keys := range out {
		slices.Sort(keys)
	}
	return out
}

var siteTerm = regexp.MustCompile(`(^|[ ,\t\r\n])site=`)

func (p *Policy) siteValue(value any) bool {
	switch v := value.(type) {
	case []any:
		return slices.ContainsFunc(v, p.siteValue)
	case string:
		for _, ref := range varRef.FindAllStringSubmatch(v, -1) {
			key := ref[1]
			for range len(p.vars) + 1 {
				if key == "site" {
					return true
				}
				lookup, ok := p.vars[key]
				if !ok {
					break
				}
				key = lookup.By
			}
		}
	}
	return false
}

// applyRule records where each effective setting came from at the point it is merged.
func applyRule(r *Resolved, id assess.RuleID, rp assess.RulePolicy, layer string) {
	r.Policy.Rules[id] = merge(r.Policy.Rules[id], rp)
	if rp.Enabled != nil {
		r.EnabledBy[id] = layer
	}
	if rp.Severity != assess.SeverityUnset {
		if r.SeverityBy == nil {
			r.SeverityBy = make(map[assess.RuleID]string)
		}
		r.SeverityBy[id] = layer
	}
	if len(rp.Params) == 0 {
		return
	}
	if r.ParamLayers[id] == nil {
		r.ParamLayers[id] = make(map[string]string)
	}
	for name := range rp.Params {
		r.ParamLayers[id][name] = layer
	}
}

// Waiver returns the waiver in force that accepts f.
func (r Resolved) Waiver(f assess.Finding) (Waiver, bool) {
	return r.WaiverWithPreviousSubject(f, nil)
}

// HasSubjectWaiver reports whether resolving an aggregate can require
// inspecting its members.
func (r Resolved) HasSubjectWaiver(id assess.RuleID) bool {
	return slices.ContainsFunc(r.waivers, func(w Waiver) bool { return w.Subject != "" && w.matchesCheck(id) })
}

// MemberWaiver selects only waivers that apply to an individual member.
// An earlier waiver of the aggregate takes precedence and stays grouped.
// Accept both the display subject and the encoded keys returned in reports.
func (r Resolved) MemberWaiver(f assess.Finding, member assess.Subject) (Waiver, bool) {
	for _, w := range r.waivers {
		if !w.matchesCheck(f.Rule) {
			continue
		}
		if w.Subject == "" || wildcard(w.Subject, f.Subject.String()) {
			break
		}
		encoded, _ := member.MarshalText()
		if wildcard(w.Subject, member.String()) || wildcard(w.Subject, string(encoded)) || wildcard(w.Subject, member.ObjectKey("device")) {
			return w, true
		}
	}
	return Waiver{}, false
}

// WaiverWithPreviousSubject accepts old subject patterns after a rule has
// changed its public subject kind. The lookup is called only if a matching
// rule has a subject-specific waiver. Declaration order determines precedence.
func (r Resolved) WaiverWithPreviousSubject(f assess.Finding, lookup func() (kind string, path secret.Secret)) (Waiver, bool) {
	var previousKind string
	var previous secret.Secret
	for _, w := range r.waivers {
		if !w.matchesCheck(f.Rule) {
			continue
		}
		if w.Subject != "" {
			if lookup != nil {
				previousKind, previous = lookup()
				lookup = nil
			}
			if !matchesSubject(w.Subject, f.Subject, previousKind, previous) {
				continue
			}
		}
		return w, true
	}
	return Waiver{}, false
}

func (w Waiver) matchesCheck(id assess.RuleID) bool {
	return slices.ContainsFunc(w.Checks, func(g string) bool { return idMatch(g, id) })
}

func matchesSubject(pattern string, current assess.Subject, previousKind string, previous secret.Secret) bool {
	if previous.Empty() {
		return wildcard(pattern, current.String())
	}
	// Old and unqualified globs retain their historical match set. A
	// pattern naming the new kind matches only the public locator, even
	// if a credential happens to contain the same path fragment.
	parts := current.Parts()
	if len(parts) > 0 && strings.Contains(pattern, "/"+parts[len(parts)-1].Kind+":") &&
		!strings.Contains(pattern, "/"+previousKind+":") {
		return wildcard(pattern, current.String())
	}
	return wildcard(pattern, previous.Reveal())
}

func (l Layer) applies(d device.Device) bool {
	return l.scope.Match(d) && (l.except.Empty() || !l.except.Match(d))
}

// merge applies b over a: a set Enabled or Severity replaces a's, and
// parameters replace one by one.
func merge(a, b assess.RulePolicy) assess.RulePolicy {
	if b.Enabled != nil {
		a.Enabled = new(*b.Enabled)
	}
	if b.Severity != assess.SeverityUnset {
		a.Severity = b.Severity
	}
	if len(b.Params) > 0 {
		params := maps.Clone(a.Params)
		if params == nil {
			params = map[string]any{}
		}
		maps.Copy(params, b.Params)
		a.Params = params
	}
	return a
}

// expand substitutes variables in parameter values. A string that is
// exactly one reference to a list-valued lookup becomes that list, and
// inside a list it is spliced.
func (p *Policy) expand(d device.Device, params map[string]any) (map[string]any, map[string]string, error) {
	if params == nil {
		return params, nil, nil
	}
	var sources map[string]string
	out := make(map[string]any, len(params))
	for _, k := range slices.Sorted(maps.Keys(params)) {
		var origin expansion
		e, err := p.expandValue(d, params[k], &origin)
		if err != nil {
			return nil, nil, fmt.Errorf("param %s: %w", k, err)
		}
		if origin != 0 {
			if sources == nil {
				sources = make(map[string]string)
			}
			sources[k] = origin.name()
		}
		out[k] = e
	}
	return out, sources, nil
}

// Mixed lists and nested lookups retain the strongest source. A fallback in
// any branch must remain visible to the reviewer even after interpolation.
type expansion uint8

const (
	variable expansion = iota + 1
	lookup
	fallback
)

func (e expansion) name() string {
	return [...]string{"literal", "variable", "lookup", "lookup_default"}[e]
}

func (p *Policy) expandValue(d device.Device, v any, source *expansion) (any, error) {
	switch t := v.(type) {
	case string:
		if m := wholeVarRef.FindStringSubmatch(t); m != nil {
			return p.value(d, m[1], source)
		}
		var err error
		s := varRef.ReplaceAllStringFunc(t, func(ref string) string {
			if err != nil {
				return ""
			}
			val, e := p.value(d, varRef.FindStringSubmatch(ref)[1], source)
			if e != nil {
				err = e
				return ""
			}
			switch val.(type) {
			case string, int, uint64, float64, bool:
				return fmt.Sprint(val)
			default:
				err = fmt.Errorf("%w: interpolation requires a scalar value", ErrInvalid)
				return ""
			}
		})
		return s, err
	case []any:
		var out []any
		for _, e := range t {
			x, err := p.expandValue(d, e, source)
			if err != nil {
				return nil, err
			}
			if list, ok := x.([]any); ok {
				out = append(out, list...)
			} else {
				out = append(out, x)
			}
		}
		return out, nil
	}
	return v, nil
}

// value resolves a device variable or lookup. An absent lookup key must
// have an explicit fallback so an empty expectation cannot disable a check.
func (p *Policy) value(d device.Device, name string, source *expansion) (any, error) {
	*source = max(*source, variable)
	if f, ok := builtins[name]; ok {
		v := f(d)
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("%w: missing device variable %q", ErrInvalid, name)
		}
		return v, nil
	}
	if k, ok := strings.CutPrefix(name, "label."); ok {
		v := d.Labels[k]
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("%w: missing label %q", ErrInvalid, k)
		}
		return v, nil
	}
	l, ok := p.vars[name]
	if !ok {
		return nil, fmt.Errorf("%w: unknown variable %q", ErrInvalid, name)
	}
	*source = max(*source, lookup)
	key, err := p.value(d, l.By, source)
	value, present := l.Values[foldKey(fmt.Sprint(key))]
	if err != nil || !present {
		if l.Default == nil {
			return nil, fmt.Errorf("%w: variable %s: no matching value or default", ErrInvalid, name)
		}
		*source = fallback
		value = l.Default
	}
	if list, ok := value.([]any); ok {
		return slices.Clone(list), nil
	}
	return value, nil
}

// ParseSelector parses device selector expressions, accepting "region=X" for
// "label:region=X".
func ParseSelector(exprs ...string) (device.Selector, error) {
	out := make([]string, len(exprs))
	for i, e := range exprs {
		out[i] = NormalizeSelector(e)
	}
	return device.ParseSelection(out, nil)
}

// NormalizeSelector expands the region naming-rule label for the shared device selector.
func NormalizeSelector(expr string) string {
	return regionTerm.ReplaceAllString(expr, "${1}label:region=")
}

// idMatch matches a check ID against a glob such as "ntp.*".
func idMatch(glob string, id assess.RuleID) bool {
	ok, err := path.Match(glob, string(id))
	return err == nil && ok
}

// wildcard matches s against a pattern where "*" matches any run of
// characters, including "/".
func wildcard(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}
