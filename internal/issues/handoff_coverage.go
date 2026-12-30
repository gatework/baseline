package issues

import "github.com/gatework/baseline/report"

// ShiftCoverage counts selected rules on common devices once per device
// regardless of the number of ports, deviations or successful observations.
// A matching pair of exclusions contributes no affirmative evidence.
type ShiftCoverage struct {
	Total         int `json:"total"`
	Comparable    int `json:"comparable"`
	Unpaired      int `json:"unpaired"`
	Unverified    int `json:"unverified"`
	PolicyChanged int `json:"policy_changed"`
	ScopeChanged  int `json:"scope_changed"`
	Disabled      int `json:"disabled"`
	NotApplicable int `json:"not_applicable"`
	Waived        int `json:"waived"`
}

type shiftPair uint16

const (
	leftPresent shiftPair = 1 << iota
	rightPresent
	changedPolicy
	unknownPolicy
	changedObject
	unverified
	assessed
	waived
	disabled
)

// Observe compares every explicit outcome, including matching passes.
// A device or rule absent on one side is already noted by the caller.
// Emit at most one drift diagnostic per common device and rule.
func (s *ShiftCoverage) Observe(a, b ShiftDevice, emit func(rule, reason string)) {
	if a.Device == "" || b.Device != a.Device {
		return
	}
	rules := make(map[string]shiftPair, min(len(a.facts), 64))
	for k, x := range a.facts {
		pair := leftPresent
		if y, ok := b.facts[k]; ok {
			pair |= rightPresent | compareMarks(x, y)
		} else {
			pair |= changedObject
		}
		rules[k.rule] |= pair
	}
	for k := range b.facts {
		if _, ok := a.facts[k]; !ok {
			rules[k.rule] |= rightPresent | changedObject
		}
	}
	eligible := a.Identity && b.Identity && a.Restriction == "" && b.Restriction == "" && !a.At.IsZero() && b.At.After(a.At)
	for rule, pair := range rules {
		s.Total++
		switch {
		case pair&leftPresent == 0 || pair&rightPresent == 0:
			s.Unpaired++
		case a.ScopeChanged || b.ScopeChanged:
			s.ScopeChanged++
		case !eligible:
			s.Unverified++
		case pair&changedPolicy != 0:
			s.PolicyChanged++
			emit(rule, "policy_changed")
		case pair&unknownPolicy != 0:
			s.Unverified++
			emit(rule, "missing_policy")
		case pair&changedObject != 0:
			s.ScopeChanged++
			emit(rule, "object_unobserved")
		case pair&unverified != 0:
			s.Unverified++
		case pair&assessed != 0:
			s.Comparable++
		case pair&waived != 0:
			s.Waived++
		case pair&disabled != 0:
			s.Disabled++
		default:
			s.NotApplicable++
		}
	}
}

func compareMarks(a, b mark) shiftPair {
	switch {
	case a.policy == "" || b.policy == "":
		return unknownPolicy
	case a.policy != b.policy:
		return changedPolicy
	case a.status == "disabled" && b.status == "disabled":
		return disabled
	case a.status == "not_applicable" && b.status == "not_applicable":
		return 0
	case a.status == "not_applicable" || b.status == "not_applicable" || a.status == "disabled" || b.status == "disabled":
		return changedObject
	case !assessedMark(a) || !assessedMark(b):
		return unverified
	case a.status == "waived" || b.status == "waived":
		return waived
	default:
		return assessed
	}
}

func assessedMark(m mark) bool {
	st := report.Status(m.status)
	return st == report.StatusPass || st == report.StatusFail || st == report.StatusWaived
}
