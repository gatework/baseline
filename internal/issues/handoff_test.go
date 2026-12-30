package issues

import (
	"testing"
	"time"
)

func TestShiftObjectTransitions(t *testing.T) {
	t.Parallel()
	key := subject{"clock.timezone", "device"}
	at := time.Unix(1768000000, 0)
	for _, tc := range []struct {
		name, before, after, policy, availability, expected string
		same, retired                                       bool
	}{
		{name: "first failure", before: "pass", after: "fail", expected: "new"},
		{name: "persistent", before: "fail", after: "fail", expected: "persistent"},
		{name: "only observed", before: "fail", after: "pass", expected: "observed_pass"},
		{name: "no positive scope", before: "fail", expected: "incomparable"},
		{name: "later waiver", before: "fail", after: "waived", expected: "waived"},
		{name: "lapsed waiver", before: "waived", after: "fail", expected: "incomparable"},
		{name: "different requirement", before: "fail", after: "pass", policy: "different", expected: "policy_changed"},
		{name: "reused", before: "fail", after: "pass", availability: "reused", expected: "incomparable"},
		{name: "same timestamp", before: "fail", after: "pass", same: true, expected: "incomparable"},
		{name: "retired", before: "fail", after: "pass", retired: true, expected: "incomparable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			makeSide := func(status string) ShiftDevice {
				v := ShiftDevice{Device: "d", Identity: true, At: at, facts: map[subject]mark{}}
				if status != "" {
					v.facts[key] = mark{status, "policy"}
				}
				if status == "fail" || status == "waived" {
					v.risks = map[string]shiftRisk{"id": {key: key, risk: Risk{Finding: "id", Open: status == "fail"}}}
				}
				return v
			}
			a, b := makeSide(tc.before), makeSide(tc.after)
			if !tc.same {
				b.At = at.Add(time.Minute)
			}
			b.Identity = !tc.retired
			if tc.policy != "" {
				b.facts[key] = mark{tc.after, tc.policy}
			}
			b.Restriction = tc.availability
			var changes []Change
			CompareShift(a, b, func(c Change) { changes = append(changes, c) })
			if len(changes) != 1 || changes[0].Transition != tc.expected {
				t.Fatalf("%s: %+v", tc.expected, changes)
			}
		})
	}
}

func TestShiftDoesNotMergeDistinctDeviations(t *testing.T) {
	t.Parallel()
	key := subject{"ntp.servers", "ntp"}
	side := func(id string, ts int64) ShiftDevice {
		return ShiftDevice{Device: "d", At: time.Unix(ts, 0), Identity: true, facts: map[subject]mark{key: {"fail", "policy"}},
			risks: map[string]shiftRisk{id: {key: key, risk: Risk{Finding: id, Open: true}}}}
	}
	var count int
	CompareShift(side("x", 1), side("y", 2), func(c Change) {
		if c.Transition != "incomparable" || c.Reason != "deviation_changed" {
			t.Fatalf("wrong conclusion: %+v", c)
		}
		count++
	})
	if count != 2 {
		t.Fatalf("dropped object changes: %d", count)
	}
}
