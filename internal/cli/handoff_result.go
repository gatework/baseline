package cli

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/baseline/internal/issues"
)

type shiftScope struct {
	Coverage     issues.ShiftCoverage `json:"device_rules"`
	Common       int                  `json:"common_devices"`
	Added        int                  `json:"added_devices"`
	Missing      int                  `json:"absent_devices"`
	Unverified   int                  `json:"identity_unverified"`
	AddedRules   []string             `json:"added_rules,omitempty"`
	MissingRules []string             `json:"absent_rules,omitempty"`
}

type shiftCounts struct {
	New          int `json:"new"`
	Persistent   int `json:"persistent"`
	Passed       int `json:"observed_pass"`
	Changed      int `json:"policy_changed"`
	Waived       int `json:"waived"`
	Incomparable int `json:"incomparable"`
	Prior        int `json:"prior_open"`
	Open         int `json:"after_open"`
	Resolved     int `json:"config_resolved"`
	Pending      int `json:"pending"`
	Conflicts    int `json:"conflicts"`
	Gaps         int `json:"gaps"`
}

type shiftRow struct {
	issues.Change
	ObservedResult string           `json:"independent_result,omitempty"`
	Review         *runtimeFollowup `json:"runtime_review,omitempty"`
	Kind           string           `json:"kind"`
	Verification   string           `json:"verification,omitempty"`
	Proof          string           `json:"verification_evidence,omitempty"`
	Observed       time.Time        `json:"verified_observation,omitzero"`
	Explanation    string           `json:"verification_reason,omitempty"`
	Conflict       bool             `json:"conflict,omitempty"`
	Service        string           `json:"service_recovery,omitempty"`
	Next           string           `json:"next_action"`
}

type shiftResult struct {
	Runtime  *runtimeCounts `json:"runtime_pairing,omitempty"`
	Before   shiftInfo      `json:"before"`
	After    shiftInfo      `json:"after"`
	Scope    shiftScope     `json:"scope"`
	Counts   shiftCounts    `json:"summary"`
	Partial  bool           `json:"partial"`
	Revision string         `json:"revision"`
	Offset   int            `json:"offset"`
	Next     int            `json:"next_offset,omitempty"`
	Total    int            `json:"total"`
	Rows     []shiftRow     `json:"rows"`
	Manifest string         `json:"manifest_sha256,omitempty"`
	all      []shiftRow
	names    map[string]string
}

func newShift(a, b *shiftSource, names map[string]string) *shiftResult {
	s := &shiftResult{Before: a.info(), After: b.info(), names: names, Scope: shiftScope{
		AddedRules: shiftRuleDelta(a, b, names), MissingRules: shiftRuleDelta(b, a, names)}}
	for _, id := range s.Scope.AddedRules {
		s.note("", "scope", "rule_added", "review_scope")
		s.all[len(s.all)-1].Rule = id
	}
	for _, id := range s.Scope.MissingRules {
		s.note("", "scope", "rule_absent", "review_scope")
		s.all[len(s.all)-1].Rule = id
	}
	return s
}

func (s *shiftResult) join(a, b issues.ShiftDevice) {
	key := cmp.Or(b.Device, a.Device)
	switch {
	case a.Device == "":
		s.Scope.Added++
		s.note(key, "scope", "device_added", "review_scope")
	case b.Device == "":
		s.Scope.Missing++
		s.note(key, "scope", "device_absent", "review_scope")
	default:
		s.Scope.Common++
		if a.ScopeChanged || b.ScopeChanged {
			s.note(key, "scope", "scope_changed", "review_policy")
		}
		s.Scope.Coverage.Observe(a, b, func(rule, reason string) {
			next := "review_policy"
			if reason == "object_unobserved" {
				next = "review_scope"
			}
			s.note(key, "scope", reason, next)
			r := &s.all[len(s.all)-1]
			r.Rule, r.Before, r.After = s.names[rule], a.Evidence, b.Evidence
		})
		if a.Identity && b.Identity && a.Restriction == "" && b.Restriction == "" && !b.At.After(a.At) {
			s.note(key, "gaps", "not_newer", "verify_after_evidence")
			r := &s.all[len(s.all)-1]
			r.Before, r.After = a.Evidence, b.Evidence
		}
	}
	if a.Device != "" && !a.Identity || b.Device != "" && !b.Identity {
		s.Scope.Unverified++
		s.note(key, "scope", "identity_unverified", "review_identity")
	}
	s.addGaps(a, "before")
	s.addGaps(b, "after")
	issues.CompareShift(a, b, func(c issues.Change) {
		c.Rule = s.names[c.Rule]
		s.all = append(s.all, shiftRow{Change: c, Kind: "finding", Service: "not_verified"})
	})
}

func (s *shiftResult) note(key, kind, reason, next string) {
	var row shiftRow
	row.Kind, row.Next, row.Device, row.Reason, row.Transition = kind, next, key, reason, kind
	s.all = append(s.all, row)
}

func (s *shiftResult) addGaps(v issues.ShiftDevice, side string) {
	restricted := v.Restriction != ""
	for _, gap := range v.Gaps {
		// A missing configuration also produces a generic device gap.
		// Keep the specific reason once, preserving unrelated rule gaps.
		if gap.Rule == "" && gap.Object == "" {
			if gap.Code == "evidence_incomplete" && v.Restriction == "configuration_missing" {
				gap.Code = v.Restriction
			}
			if gap.Code == v.Restriction {
				restricted = false
			}
		}
		s.note(v.Device, "gaps", side+"_"+gap.Code, gap.Next)
		r := &s.all[len(s.all)-1]
		r.Rule, r.Object, r.Evidence = s.names[gap.Rule], gap.Object, v.Evidence
		if gap.Code == "unsupported_rule" {
			r.Next = "review_platform_support"
		}
	}
	if restricted {
		s.note(v.Device, "gaps", side+"_"+v.Restriction, "verify_"+side+"_evidence")
		s.all[len(s.all)-1].Evidence = v.Evidence
	}
}

func (s *shiftResult) countRows(proofs map[string]handoffProof, verify bool) {
	for i := range s.all {
		r := &s.all[i]
		switch r.Kind {
		case "finding":
			r.attach(proofs[r.Finding], verify)
			s.Counts.add(r)
		case "gaps":
			s.Counts.Gaps++
		}
	}
}

// updateStatus uses whole-scope counters. Only an explicit verification
// requires inspecting individual receipts in the local handoff.
func (s *shiftResult) updateStatus(verify bool) {
	c := s.Counts
	coverage := s.Scope.Coverage
	s.Partial = coverage.Comparable == 0 || coverage.Unverified+coverage.ScopeChanged+coverage.PolicyChanged+coverage.Unpaired > 0 || s.Before.Partial || s.After.Partial || s.Scope.Unverified > 0 || s.Scope.Missing > 0 || len(s.Scope.MissingRules) > 0 ||
		c.Incomparable+c.Changed+c.Gaps+c.Conflicts > 0 || slices.ContainsFunc(s.all, func(r shiftRow) bool {
		return verify && r.PriorOpen && verificationStatus(r.Verification) == "partial"
	})
}

func (s *shiftResult) finish(proofs map[string]handoffProof, verify bool) {
	s.countRows(proofs, verify)
	if s.Scope.Coverage.Comparable == 0 && len(s.all) == 0 {
		s.note("", "scope", "no_comparable_checks", "review_scope")
	}
	s.updateStatus(verify)
	slices.SortFunc(s.all, compareShiftRow)
}

func (c *shiftCounts) add(r *shiftRow) {
	switch r.Transition {
	case "new":
		c.New++
	case "persistent":
		c.Persistent++
	case "observed_pass":
		c.Passed++
	case "waived":
		c.Waived++
	case "policy_changed":
		c.Changed++
	default:
		c.Incomparable++
	}
	if r.Open {
		c.Open++
	}
	if r.Conflict {
		c.Conflicts++
	}
	if r.PriorOpen {
		c.Prior++
		if r.Verification == "config_resolved" {
			c.Resolved++
		} else {
			c.Pending++
		}
	}
}

func (r *shiftRow) attach(p handoffProof, verify bool) {
	if r.PriorOpen {
		r.Verification = "pending"
		if verify {
			r.Verification = cmp.Or(p.State, "insufficient_evidence")
			r.Proof, r.Observed, r.Explanation = p.Evidence, p.ObservedAt, p.Reason
			if p.State == "" {
				r.Explanation = "source_unavailable"
			}
			r.Conflict = p.State == "config_resolved" && r.Open || p.State == "still_open" && r.Transition == "observed_pass"
			if p.State == "config_resolved" && (r.Transition != "observed_pass" || p.Evidence == "" || p.ObservedAt.IsZero()) {
				r.ObservedResult = p.State
				r.Verification = "pending"
				r.Explanation = "review_transition"
			}
		}
	}
	r.Next = r.nextStep()
	if r.Next == "verify_runtime" {
		r.planRuntime(p)
	}
}

func (r *shiftRow) nextStep() string {
	switch {
	case r.Conflict:
		return "review_conflict"
	case r.Verification == "config_resolved":
		return "verify_runtime"
	case r.Reason == "identity_unverified":
		return "review_identity"
	case r.Transition == "policy_changed" || r.Verification == "policy_changed":
		return "review_policy"
	case r.Transition == "waived" || r.Verification == "waived":
		return "review_waiver"
	case r.Reason == "device_unobserved" || r.Reason == "object_unobserved" || r.Verification == "object_missing" || r.Verification == "not_applicable":
		return "review_scope"
	case strings.HasPrefix(r.Reason, "before_"):
		return "verify_before_evidence"
	case r.Verification == "insufficient_evidence" || strings.HasPrefix(r.Reason, "after_"):
		return "verify_after_evidence"
	case r.Transition == "observed_pass":
		return "verify_configuration"
	case r.Transition == "incomparable":
		return "review_scope"
	default:
		return "diagnose"
	}
}

func (r *shiftRow) priority() int {
	switch {
	case r.Conflict:
		return 0
	case r.Transition == "new":
		return 1
	case r.Transition == "persistent":
		return 2
	case r.Verification == "config_resolved":
		return 5
	case r.Transition == "waived":
		return 6
	case r.Open:
		return 3
	default:
		return 4
	}
}

func compareShiftRow(a, b shiftRow) int {
	return cmp.Or(cmp.Compare(b.Rank, a.Rank), cmp.Compare(a.priority(), b.priority()), issues.CompareRisk(a.Risk, b.Risk), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Reason, b.Reason))
}

func (s *shiftResult) status() string {
	if s.Partial {
		return "partial"
	}
	if s.Counts.Pending > 0 || s.Counts.Open > 0 {
		return "findings"
	}
	return "ok"
}
