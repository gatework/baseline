package report

import (
	"cmp"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline"
)

// Summary describes the selected devices and checks. PassRate is nil if
// no check could pass or fail. Its denominator counts device/check pairs.
type Summary struct {
	Wired          *WiredSummary `json:"wired,omitempty"`
	Checks         Health        `json:"checks"`
	PassRate       *float64      `json:"pass_rate"`
	Compliant      int           `json:"compliant"`
	Noncompliant   int           `json:"noncompliant"`
	Unavailable    int           `json:"unavailable"`
	Incomplete     int           `json:"incomplete"`
	Unassessed     int           `json:"unassessed"`
	WaivedDevices  int           `json:"waived_devices"`
	OpenFindings   int           `json:"open_findings"`
	WaivedFindings int           `json:"waived_findings"`
}

// WiredSummary counts the device-level observations even when a policy disables
// a rule. The first seven counters partition the complete selected inventory.
type WiredSummary struct {
	Off            int `json:"off"`
	GlobalOnly     int `json:"global_only"`
	InterfacesOnly int `json:"interfaces_only"`
	Configured     int `json:"configured"`
	Unknown        int `json:"unknown"`
	NotApplicable  int `json:"not_applicable"`
	Unavailable    int `json:"unavailable"`
	// ReadyDevices and ReadyPorts require both global and local configuration.
	ReadyDevices int `json:"ready_devices"`
	ReadyPorts   int `json:"ready_ports"`
}

func (s *WiredSummary) add(d Device) {
	w := d.WiredDeployment
	switch {
	case d.Error != "":
		s.Unavailable++
	case d.Wired == baseline.WiredOther:
		s.NotApplicable++
	case w == nil:
		s.Unknown++
	default:
		switch w.Configuration {
		case baseline.WiredOff:
			s.Off++
		case baseline.WiredGlobalOnly:
			s.GlobalOnly++
		case baseline.WiredInterfacesOnly:
			s.InterfacesOnly++
		case baseline.WiredConfigured:
			s.Configured++
			if w.LocalReadyPorts > 0 {
				s.ReadyDevices++
				s.ReadyPorts += w.LocalReadyPorts
			}
		case baseline.WiredNotApplicable:
			s.NotApplicable++
		case baseline.WiredIndeterminate, "":
			s.Unknown++
		default:
			s.Unknown++
		}
	}
}

// Summary aggregates outcomes across the report without giving small devices
// or skipped checks extra weight.
func (r Report) Summary() Summary {
	var s Summary
	if slices.ContainsFunc(r.Checks, func(c Check) bool { return c.ID == "nac.dot1x" || c.ID == "nac.ports" }) {
		s.Wired = &WiredSummary{}
	}
	for _, d := range r.Devices {
		if s.Wired != nil {
			s.Wired.add(d)
		}
		h := d.Health(r.Checks)
		s.Checks.Passed += h.Passed
		s.Checks.Failed += h.Failed
		s.Checks.Waived += h.Waived
		s.Checks.Unsupported += h.Unsupported
		s.Checks.NotApplicable += h.NotApplicable
		s.Checks.Disabled += h.Disabled
		s.Checks.Errors += h.Errors
		s.Checks.MissingEvidence += h.MissingEvidence
		s.Checks.PartialFailures += h.PartialFailures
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
