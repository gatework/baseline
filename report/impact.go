package report

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/secret"
)

// PolicyDelta compares two policies on identical evidence. The caller replaces
// the local subject and rule with audience-appropriate opaque identifiers.
type PolicyDelta struct {
	ID                assess.RuleID   `json:"-"`
	Subject           string          `json:"-"`
	Partial           bool            `json:"-"`
	Affected          bool            `json:"affected"`
	Before            Status          `json:"before,omitempty"`
	After             Status          `json:"after,omitempty"`
	BeforeSeverity    string          `json:"before_severity,omitempty"`
	AfterSeverity     string          `json:"after_severity,omitempty"`
	Changes           []string        `json:"changes"`
	ChangedParameters []string        `json:"changed_parameters,omitempty"`
	Relaxations       []string        `json:"relaxations,omitempty"`
	Deviations        *DeviationDelta `json:"deviations,omitempty"`
}

// DeviationDelta compares distinct open deviations when an object fails under
// both standards. Removed means absent under the trial, never verified repaired.
// Only counts cross the projection boundary, even for very large lists.
type DeviationDelta struct {
	Added    int `json:"added"`
	Removed  int `json:"removed"`
	Retained int `json:"retained"`
}

// EffectiveLayers identifies winning declarations for the checks in the report.
func (d Device) EffectiveLayers() map[string]bool {
	out := make(map[string]bool)
	for _, name := range d.EnabledBy {
		out[name] = true
	}
	for _, name := range d.SeverityBy {
		out[name] = true
	}
	for _, params := range d.ParamLayers {
		for _, name := range params {
			out[name] = true
		}
	}
	return out
}

type requirementState struct {
	check    Check
	status   Status
	severity assess.Severity
	objects  map[string]Status
	waivers  map[string][]Waiver
	open     map[string][]Deviation
	partial  bool
}

func policyStates(d Device, checks []Check) map[assess.RuleID]*requirementState {
	statuses := d.CheckStatuses(checks)
	states := make(map[assess.RuleID]*requirementState, len(checks))
	for _, c := range checks {
		state := &requirementState{check: c, status: statuses[c.ID], severity: c.EffectiveSeverity(d)}
		states[c.ID] = state
		switch state.status {
		case StatusError, StatusIncomplete:
			state.partial = true
		case StatusPass, StatusFail, StatusWaived:
			state.partial = d.RuleIncomplete(c.ID)
		case StatusDisabled, StatusNotApplicable, StatusUnsupported:
			// Scope and platform status are distinct from missing observations.
		}
		if objects, ok := d.ObjectsFor(c.ID); ok && len(objects) > 0 {
			state.objects = make(map[string]Status, len(objects))
			for _, o := range objects {
				if _, exists := state.objects[o.Subject]; exists {
					o.Status = StatusIncomplete
					state.partial = true
				}
				state.objects[o.Subject] = o.Status
			}
		}
	}
	for _, res := range d.Results {
		if s := states[res.Finding.Rule]; s != nil {
			s.record(res)
		}
	}
	return states
}

func (s *requirementState) record(res Result) {
	if res.Open() {
		if s.open == nil {
			s.open = make(map[string][]Deviation)
		}
	} else if s.waivers == nil {
		s.waivers = make(map[string][]Waiver)
	}
	for _, dev := range res.Deviations() {
		key := dev.ObjectKey
		if len(s.objects) == 0 {
			key = "device"
		}
		if res.Open() {
			s.open[key] = append(s.open[key], dev)
		} else {
			s.waivers[key] = append(s.waivers[key], *res.Waiver)
		}
	}
}

func (s *requirementState) member(subject string) Status {
	if s == nil {
		return ""
	}
	if len(s.objects) == 0 {
		return s.status
	}
	return s.objects[subject]
}

// ComparePolicy returns changes and outstanding issues by object. A device
// changing its standard cannot produce a configuration-verification verdict.
func ComparePolicy(formal Device, before []Check, trial Device, after []Check) []PolicyDelta {
	return comparePolicy(formal, before, trial, after, false)
}

// CompareCurrentPolicy is exclusively for two live policy evaluations using
// the same built-in rule engine, metadata and observation. Never use it with
// imported or historical reports: their masked defaults may differ even if
// their public declarations match. For those reports use ComparePolicy.
func CompareCurrentPolicy(formal Device, before []Check, trial Device, after []Check) []PolicyDelta {
	return comparePolicy(formal, before, trial, after, true)
}

func comparePolicy(formal Device, before []Check, trial Device, after []Check, current bool) []PolicyDelta {
	a, b := policyStates(formal, before), policyStates(trial, after)
	keys := make(map[assess.RuleID]bool, len(a))
	for id := range a {
		keys[id] = true
	}
	for id := range b {
		keys[id] = true
	}
	deltas := []PolicyDelta{}
	for _, id := range slices.Sorted(maps.Keys(keys)) {
		x, y := a[id], b[id]
		base := PolicyDelta{ID: id}
		base.requirements(x, y, formal, trial, current)
		for _, sub := range subjects(x, y) {
			delta := base
			delta.Subject = sub
			delta.Before, delta.After = x.member(sub), y.member(sub)
			delta.Changes = slices.Clip(base.Changes)
			delta.Relaxations = slices.Clip(base.Relaxations)
			delta.classify(x, y)
			if len(delta.Changes) > 0 {
				deltas = append(deltas, delta)
			}
		}
	}
	return deltas
}

func subjects(a, b *requirementState) []string {
	keys := map[string]bool{}
	for _, s := range []*requirementState{a, b} {
		if s == nil {
			continue
		}
		for key := range s.objects {
			keys[key] = true
		}
	}
	if len(keys) == 0 {
		return []string{"device"}
	}
	return slices.Sorted(maps.Keys(keys))
}

// A common built-in default follows from the same running engine, never from
// equality of two masks. An explicit override on either side invalidates it.
func sameBuiltinDefault(a, b Check, formal, trial Device, name string) bool {
	if a.ID == "" || a.ID != b.ID || strings.HasPrefix(string(a.ID), "text.") || a.Definition != "" || b.Definition != "" {
		return false
	}
	if _, ok := formal.Policy[a.ID].Params[name]; ok {
		return false
	}
	if _, ok := trial.Policy[b.ID].Params[name]; ok {
		return false
	}
	if a.Params[name].Kind == "" || a.Params[name].Default != secret.Mask || b.Params[name].Default != secret.Mask {
		return false
	}
	return a.Title == b.Title && a.Category == b.Category && a.Severity == b.Severity &&
		slices.Equal(a.Requires, b.Requires) && maps.EqualFunc(a.Params, b.Params, func(x, y Parameter) bool {
		return x.Kind == y.Kind && equalParameter(x.Default, y.Default)
	})
}

func (d *PolicyDelta) requirements(a, b *requirementState, formal, trial Device, current bool) {
	if a != nil {
		d.BeforeSeverity = a.severity.String()
	}
	if b != nil {
		d.AfterSeverity = b.severity.String()
	}
	if a == nil || b == nil {
		return
	}
	if a.severity != b.severity {
		d.change("severity_changed")
		if b.severity < a.severity {
			d.relax("lower_severity")
		}
	}
	if a.check.Definition != b.check.Definition {
		d.change("definition_changed")
	}
	if len(a.check.Params) == 0 && len(b.check.Params) == 0 {
		return
	}
	_, _, old := a.check.Effective(formal)
	_, _, proposed := b.check.Effective(trial)
	if !equalParameter(old["servers"], proposed["servers"]) || !equalParameter(old["endpoints"], proposed["endpoints"]) {
		d.serverRequirements(old, proposed)
	}
	for _, name := range slices.Sorted(maps.Keys(old)) {
		want, got := old[name], proposed[name]
		if want == secret.Mask || got == secret.Mask {
			// A common masked built-in default needs no override comparison.
			if !current || !sameBuiltinDefault(a.check, b.check, formal, trial, name) {
				d.Partial = true
			}
			continue
		}
		if equalParameter(want, got) {
			continue
		}
		if knownParameter(name) {
			d.ChangedParameters = append(d.ChangedParameters, name)
		}
		d.relaxParameter(name, want, got)
	}
	if len(d.ChangedParameters) > 0 {
		d.change("requirement_changed")
	}
}

// A previously required host can disappear even when the observation passes
// both policies. Compare identities across host/endpoint representations.
// Endpoint policies additionally require source, port and VRF constraints.
func (d *PolicyDelta) serverRequirements(before, after map[string]any) {
	oldHosts, oldEndpoints := requiredServers(before, d.ID)
	newHosts, newEndpoints := requiredServers(after, d.ID)
	for host := range oldHosts {
		if !newHosts[host] {
			d.relax("required_server_removed")
			break
		}
	}
	for endpoint, host := range oldEndpoints {
		if newHosts[host] && newEndpoints[endpoint] == "" {
			d.relax("endpoint_constraints_removed")
			break
		}
	}
}

func requiredServers(params map[string]any, id assess.RuleID) (hosts map[string]bool, endpoints map[string]string) {
	hosts = make(map[string]bool)
	endpoints = make(map[string]string)
	items := func(name string) []string {
		switch list := params[name].(type) {
		case []string:
			return list
		case []any:
			out := make([]string, 0, len(list))
			for _, v := range list {
				if s, ok := v.(string); ok {
					out = append(out, s)
				}
			}
			return out
		}
		return nil
	}
	for _, s := range items("servers") {
		hosts[strings.ToLower(strings.TrimSpace(s))] = true
	}
	defaultPort := "port=514"
	if id == "ntp.servers" {
		defaultPort = "port=123"
	}
	for _, s := range items("endpoints") {
		fields := strings.Fields(s)
		if len(fields) == 0 {
			continue
		}
		host := strings.ToLower(fields[0])
		hosts[host] = true
		attrs := slices.DeleteFunc(fields[1:], func(v string) bool { return v == defaultPort })
		slices.Sort(attrs)
		endpoints[host+" "+strings.Join(attrs, " ")] = host
	}
	return hosts, endpoints
}

// Policies and declared defaults can use different Go representations of
// the same YAML scalar or list. Compare their stable serialized values.
func equalParameter(a, b any) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && bytes.Equal(x, y)
}

func (d *PolicyDelta) relaxParameter(name string, before, after any) {
	switch name {
	case "min", "max_minutes":
		a, e1 := strconv.Atoi(safeParameter(name, before))
		b, e2 := strconv.Atoi(safeParameter(name, after))
		if e1 != nil || e2 != nil {
			return
		}
		if name == "min" && b < a {
			d.relax("minimum_lowered")
		}
		if name == "max_minutes" && b > a {
			d.relax("maximum_raised")
		}
	case "exclusive":
		if before == true && after == false {
			d.relax("exclusive_removed")
		}
	case "order":
		modes := []string{"any", "primary", "strict"}
		a, b := slices.Index(modes, safeParameter(name, before)), slices.Index(modes, safeParameter(name, after))
		if b >= 0 && b < a {
			d.relax("order_relaxed")
		}
	case "deployment":
		if before == "required" && after != "required" {
			d.relax("deployment_relaxed")
		}
	}
}

func (d *PolicyDelta) classify(a, b *requirementState) {
	x, y := d.Before, d.After
	switch {
	case a == nil || b == nil:
		d.change("scope_changed")
		if b == nil {
			d.relax("rule_removed")
		}
	case d.Partial || a.partial || b.partial || x == StatusIncomplete || y == StatusIncomplete || x == StatusError || y == StatusError:
		d.Partial = true
		d.Changes = append(d.Changes, "incomparable")
	case x == StatusUnsupported || y == StatusUnsupported:
		d.Changes = append(d.Changes, "incomparable")
	case outside(x) || outside(y):
		if x != y {
			d.change("scope_changed")
			if !outside(x) && outside(y) {
				d.relax("scope_reduced")
			}
		}
	case x == StatusWaived || y == StatusWaived:
		if x != y || !slices.Equal(a.waivers[d.Subject], b.waivers[d.Subject]) {
			d.change("waiver_changed")
			if x != StatusWaived && y == StatusWaived {
				d.relax("waiver_added")
			}
		}
	case x == StatusFail && y == StatusPass:
		d.change("cleared_by_policy")
		d.relax("previous_failure_cleared")
	case x == StatusPass && y == StatusFail:
		d.change("introduced")
	case x == StatusFail && y == StatusFail:
		d.compareFailures(a.open[d.Subject], b.open[d.Subject])
	}
}

func (d *PolicyDelta) compareFailures(before, after []Deviation) {
	if len(before) == 0 || len(after) == 0 {
		// Legacy status-only reports have no member-level comparison.
		d.Changes = append(d.Changes, "persistent")
		return
	}
	counts := compareDeviations(before, after)
	if counts.Added != 0 || counts.Removed != 0 {
		d.change("deviations_changed")
	}
	if counts.Retained > 0 {
		d.Changes = append(d.Changes, "persistent")
	}
	d.Deviations = &counts
}

func compareDeviations(before, after []Deviation) DeviationDelta {
	if len(before) == 1 && len(after) == 1 && before[0] == after[0] {
		return DeviationDelta{Retained: 1}
	}
	const (
		formal = 1
		trial  = 2
	)
	membership := make(map[Deviation]uint8, len(before))
	for _, part := range before {
		membership[part] |= formal
	}
	for _, part := range after {
		membership[part] |= trial
	}
	var out DeviationDelta
	for _, seen := range membership {
		switch seen {
		case formal:
			out.Removed++
		case trial:
			out.Added++
		case formal | trial:
			out.Retained++
		}
	}
	return out
}

func outside(s Status) bool {
	return s == "" || s == StatusDisabled || s == StatusNotApplicable
}

func (d *PolicyDelta) change(name string) {
	d.Affected = true
	d.Changes = append(d.Changes, name)
}

func (d *PolicyDelta) relax(name string) {
	d.Relaxations = append(d.Relaxations, name)
}
