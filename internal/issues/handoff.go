package issues

import (
	"cmp"
	"context"
	"strings"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
)

// ShiftDevice keeps comparison facts for one device, never source lines,
// parameters, waiver notes or raw observations. The raw subject is only a join key.
type ShiftDevice struct {
	Device, Evidence, Restriction string
	At                            time.Time
	Identity, ScopeChanged        bool
	facts                         map[subject]mark
	risks                         map[string]shiftRisk
	Gaps                          []Gap
}

type subject struct{ rule, object string }
type mark struct{ status, policy string }
type shiftRisk struct {
	risk Risk
	key  subject
}

// Rows estimates the number of comparison rows contributed by this side.
func (d ShiftDevice) Rows() int { return len(d.risks) + len(d.Gaps) }

// ObserveShift projects a device after the caller has verified the original
// per-device clock. Both reports must use the same decision time.
func ObserveShift(ctx context.Context, env string, d *report.Device, checks []report.Check, at time.Time, identity bool) (ShiftDevice, error) {
	key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
	v := ShiftDevice{Device: key, At: d.Source.CapturedAt, Identity: identity, Evidence: EvidenceID(d.Source, key), Restriction: ClosureLimit(d.Source, at)}
	q := Query{List: func(r Risk, p report.Deviation) {
		if v.risks == nil {
			v.risks = map[string]shiftRisk{}
		}
		v.risks[r.Finding] = shiftRisk{r, subject{r.Rule, p.ObjectKey}}
	}}
	projected, err := q.Project(ctx, env, d, checks, at)
	if err != nil {
		return ShiftDevice{}, err
	}
	v.Gaps = projected.Gaps
	single := report.Report{PolicyBasis: "formal", Checks: checks, Devices: []report.Device{*d}}
	observations, err := single.OutcomesAt(d.Source.BatchID, at)
	if err != nil {
		return ShiftDevice{}, err
	}
	invalid := map[string]bool{}
	for i := range checks {
		if strings.HasPrefix(string(checks[i].ID), "text.") && !checks[i].Definition.Valid() {
			invalid[string(checks[i].ID)] = true
		}
	}
	v.facts = make(map[subject]mark, len(observations))
	for i := range observations {
		o := &observations[i]
		k := subject{o.Rule, o.Subject}
		if invalid[o.Rule] {
			o.Policy = ""
		}
		if _, exists := v.facts[k]; exists {
			o.Status = "incomplete"
		}
		v.facts[k] = mark{o.Status, o.Policy}
	}
	return v, ctx.Err()
}

func (d ShiftDevice) observation(k subject) *assess.Observation {
	m, ok := d.facts[k]
	if !ok {
		return nil
	}
	return &assess.Observation{DeviceKey: d.Device, Rule: k.rule, Subject: k.object, Status: m.status, Policy: m.policy, ObservedAt: d.At}
}

// Change separates the observed transition from any later verification.
// Risk contains only opaque identities and fixed codes besides the rule name.
// The caller resolves the latter against the public catalog before export.
type Change struct {
	Risk
	Transition string `json:"transition"`
	Reason     string `json:"transition_reason,omitempty"`
	Before     string `json:"before_evidence,omitempty"`
	After      string `json:"after_evidence,omitempty"`
	PriorOpen  bool   `json:"prior_open"`
	Present    bool   `json:"in_after"`
}

// CompareShift joins by device, rule and subject first. Distinct deviations
// of the same subject never certify each other's continuation or resolution.
func CompareShift(before, after ShiftDevice, emit func(Change)) {
	for id, old := range before.risks {
		current := after.risks[id]
		emit(changeFor(before, after, old, current))
	}
	for id, current := range after.risks {
		if _, seen := before.risks[id]; !seen {
			emit(changeFor(before, after, shiftRisk{}, current))
		}
	}
}

func changeFor(a, b ShiftDevice, old, now shiftRisk) Change {
	active := now
	if active.risk.Finding == "" {
		active = old
	}
	c := Change{Risk: active.risk, Before: a.Evidence, After: b.Evidence, PriorOpen: old.risk.Open, Present: now.risk.Finding != "", Transition: "incomparable"}
	c.Open = c.Present && now.risk.Open
	switch {
	case a.Device == "" || b.Device == "":
		c.Reason = "device_unobserved"
	case !a.Identity || !b.Identity || a.Device != b.Device:
		c.Reason = "identity_unverified"
	case a.ScopeChanged || b.ScopeChanged:
		c.Transition, c.Reason = "policy_changed", "scope_changed"
	default:
		c.Transition, c.Reason = transition(a, b, active.key, old, now)
	}
	return c
}

func transition(a, b ShiftDevice, key subject, old, now shiftRisk) (string, string) {
	t := assess.ComparePair(a.observation(key), b.observation(key))
	switch {
	case t.Reason == "policy_changed":
		return "policy_changed", t.Reason
	case t.Reason == "missing_policy" || t.Reason == "object_unobserved":
		return "incomparable", t.Reason
	case a.Restriction != "":
		return "incomparable", "before_" + a.Restriction
	case b.Restriction != "":
		return "incomparable", "after_" + b.Restriction
	case !b.At.After(a.At):
		return "incomparable", "not_newer"
	case now.risk.Finding != "" && !now.risk.Open:
		return "waived", ""
	case old.risk.Finding != "" && !old.risk.Open:
		return "incomparable", "previously_waived"
	case t.State == "new" && now.risk.Open && !old.risk.Open:
		return "new", ""
	case t.State == "persistent" && now.risk.Open && old.risk.Open:
		return "persistent", ""
	case t.State == "resolved" && old.risk.Open && now.risk.Finding == "":
		return "observed_pass", ""
	default:
		return "incomparable", cmp.Or(t.Reason, "deviation_changed")
	}
}
