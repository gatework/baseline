package issues

import (
	"testing"
	"time"
)

func TestShiftCoverageWithoutFindings(t *testing.T) {
	t.Parallel()
	side := func(ts int64) ShiftDevice {
		return ShiftDevice{Identity: true, Device: "A", At: time.Unix(ts, 0), facts: map[subject]mark{
			{"clock.timezone", "device"}: {"pass", "p"},
			{"scope", "port1"}:           {"pass", "p"},
			{"scope", "port2"}:           {"pass", "p"},
			{"unknown", "device"}:        {"pass", ""},
			{"text.private", "device"}:   {"pass", "p"},
			{"disabled", "device"}:       {"disabled", "p"},
			{"waived", "device"}:         {"waived", "p"},
			{"outside", "device"}:        {"not_applicable", "p"},
			{"multi", "1"}:               {"pass", "p"},
			{"multi", "2"}:               {"not_applicable", "p"},
		}}
	}
	a, b := side(1), side(2)
	b.facts[subject{"text.private", "device"}] = mark{"pass", "q"}
	delete(b.facts, subject{"scope", "port2"})
	delete(b.facts, subject{"clock.timezone", "device"})
	var counts ShiftCoverage
	changed := map[string]string{}
	counts.Observe(a, b, func(rule, reason string) { changed[rule] = reason })
	if counts != (ShiftCoverage{Total: 8, Comparable: 1, Unpaired: 1, Unverified: 1, PolicyChanged: 1, ScopeChanged: 1, Disabled: 1, Waived: 1, NotApplicable: 1}) || len(changed) != 3 || changed["scope"] != "object_unobserved" || changed["unknown"] != "missing_policy" || changed["text.private"] != "policy_changed" {
		t.Fatalf("wrong device/check denominator: %+v %v", counts, changed)
	}
}

func TestShiftScopeDriftDominatesObservation(t *testing.T) {
	t.Parallel()
	key := subject{"ntp.enabled", "device"}
	a := ShiftDevice{Identity: true, Device: "A", At: time.Unix(1, 0), facts: map[subject]mark{key: {"fail", "p"}}, risks: map[string]shiftRisk{"id": {key: key, risk: Risk{Finding: "id", Open: true}}}}
	b := ShiftDevice{Identity: true, Device: "A", At: time.Unix(2, 0), facts: map[subject]mark{key: {"pass", "p"}}}
	for _, tc := range []struct {
		scope       bool
		restriction string
		reason      string
	}{
		{true, "", "scope_changed"}, {false, "file_mtime", "after_file_mtime"},
	} {
		b.ScopeChanged, b.Restriction = tc.scope, tc.restriction
		var got Change
		CompareShift(a, b, func(c Change) { got = c })
		var totals ShiftCoverage
		totals.Observe(a, b, func(string, string) { t.Fatal("device drift must not produce per-rule duplicates") })
		if totals.Comparable != 0 || totals.Total != 1 || got.Reason != tc.reason || tc.scope && got.Transition != "policy_changed" {
			t.Fatalf("wrong state: %+v %+v", totals, got)
		}
	}
}
