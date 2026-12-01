package report

import (
	"cmp"
	"maps"
	"slices"

	"github.com/gatework/netops/assess"
)

// Summary describes the selected devices and checks. PassRate is nil if
// no check could pass or fail. Its denominator counts device/check pairs.
type Summary struct {
	Checks         Health   `json:"checks"`
	PassRate       *float64 `json:"pass_rate"`
	Compliant      int      `json:"compliant"`
	Noncompliant   int      `json:"noncompliant"`
	Unavailable    int      `json:"unavailable"`
	Incomplete     int      `json:"incomplete"`
	Unassessed     int      `json:"unassessed"`
	WaivedDevices  int      `json:"waived_devices"`
	OpenFindings   int      `json:"open_findings"`
	WaivedFindings int      `json:"waived_findings"`
}

// Summary aggregates outcomes across the report without giving small devices
// or skipped checks extra weight.
func (r Report) Summary() Summary {
	var s Summary
	for _, d := range r.Devices {
		h := d.Health(r.Checks)
		s.Checks.Passed += h.Passed
		s.Checks.Failed += h.Failed
		s.Checks.Waived += h.Waived
		s.Checks.Unsupported += h.Unsupported
		s.Checks.Disabled += h.Disabled
		s.Checks.Errors += h.Errors
		s.Checks.MissingEvidence += h.MissingEvidence
		switch h.Status() {
		case HealthCompliant:
			s.Compliant++
		case HealthNoncompliant:
			s.Noncompliant++
		case HealthUnavailable:
			s.Unavailable++
		case HealthIncomplete:
			s.Incomplete++
		case HealthWaived:
			s.WaivedDevices++
		default:
			s.Unassessed++
		}
		for _, res := range d.Results {
			if res.Open() {
				s.OpenFindings++
			} else {
				s.WaivedFindings++
			}
		}
	}
	if rate, ok := s.Checks.Rate(); ok {
		s.PassRate = &rate
	}
	return s
}

// Priority counts open findings and affected devices for a check at its
// highest observed policy-adjusted severity.
type Priority struct {
	Check             Check
	Severity          assess.Severity
	Devices, Findings int
}

// Priorities orders open checks by severity, affected devices, and ID.
func (r Report) Priorities() []Priority {
	open := make(map[assess.RuleID]*Priority)
	for _, d := range r.Devices {
		seen := make(map[assess.RuleID]bool)
		for _, res := range d.Results {
			if !res.Open() {
				continue
			}
			id := res.Finding.Rule
			p := open[id]
			if p == nil {
				p = &Priority{}
				open[id] = p
			}
			p.Severity = max(p.Severity, res.Finding.Severity)
			p.Findings++
			if !seen[id] {
				p.Devices++
				seen[id] = true
			}
		}
	}
	for _, c := range r.Checks {
		if p := open[c.ID]; p != nil {
			p.Check = c
		}
	}
	out := make([]Priority, 0, len(open))
	for p := range maps.Values(open) {
		out = append(out, *p)
	}
	slices.SortFunc(out, func(x, y Priority) int {
		return cmp.Or(cmp.Compare(y.Severity, x.Severity), cmp.Compare(y.Devices, x.Devices), cmp.Compare(x.Check.ID, y.Check.ID))
	})
	return out
}
