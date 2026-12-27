package report

import (
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

// Chinese returns the operator-facing status of one device/check pair.
func (s Status) Chinese() string {
	switch s {
	case StatusPass:
		return "通过"
	case StatusFail:
		return "未通过"
	case StatusWaived:
		return "已豁免"
	case StatusDisabled:
		return "停用"
	case StatusError:
		return "错误"
	case StatusIncomplete:
		return "检查不完整"
	case StatusNotApplicable:
		return "不适用"
	case StatusUnsupported:
		return "不支持"
	}
	return "未评估"
}

// Health counts checks once, even when a check finds several problems on a device.
type Health struct {
	Passed        int `json:"passed"`
	Failed        int `json:"failed"`
	Waived        int `json:"waived"`
	Unsupported   int `json:"unsupported"`
	NotApplicable int `json:"not_applicable"`
	Disabled      int `json:"disabled"`
	Errors        int `json:"errors"`
	// MissingEvidence counts checks without enough evidence to assign a verdict.
	MissingEvidence int `json:"missing_evidence"`
	// PartialFailures counts failed checks with additional unresolved evidence.
	// They remain in Failed and count only once in the rate.
	PartialFailures int `json:"partial_failures"`
	unavailable     bool
}

// Rate returns the fraction of passes among evaluated, unwaived checks.
func (h Health) Rate() (float64, bool) {
	if n := h.Passed + h.Failed; n > 0 {
		return float64(h.Passed) / float64(n), true
	}
	return 0, false
}

// Device compliance verdicts for operator reports.
const (
	HealthCompliant    = "合规"
	HealthNoncompliant = "不合规"
	HealthUnavailable  = "无法检查"
	HealthIncomplete   = "检查不完整"
	HealthWaived       = "已豁免"
	HealthUnassessed   = "未评估"
)

// Status gives the compliance conclusion within the selected checks.
func (h Health) Status() string {
	switch {
	case h.Failed > 0:
		return HealthNoncompliant
	case h.unavailable:
		return HealthUnavailable
	case h.Errors > 0 && h.Passed+h.Waived+h.Unsupported+h.NotApplicable+h.MissingEvidence+h.Disabled == 0:
		return HealthUnavailable
	case h.Errors > 0 || h.MissingEvidence > 0:
		return HealthIncomplete
	case h.Passed > 0:
		return HealthCompliant
	case h.Waived > 0:
		return HealthWaived
	default:
		return HealthUnassessed
	}
}

// Health returns the outcome counts of the selected checks on a device.
func (d Device) Health(checks []Check) Health {
	h := Health{unavailable: d.Error != ""}
	for id, status := range d.CheckStatuses(checks) {
		switch status {
		case StatusPass:
			h.Passed++
		case StatusFail:
			h.Failed++
			if d.RuleIncomplete(id) {
				h.PartialFailures++
			}
		case StatusWaived:
			h.Waived++
		case StatusDisabled:
			h.Disabled++
		case StatusError:
			h.Errors++
		case StatusIncomplete:
			h.MissingEvidence++
		case StatusNotApplicable:
			h.NotApplicable++
		case StatusUnsupported:
			h.Unsupported++
		}
	}
	return h
}

// RuleReason distinguishes a platform-specific rule that cannot apply from
// an applicable rule whose configuration evidence is missing or partial.
func (d Device) RuleReason(rule assess.RuleOutcome) string {
	if rule.State == assess.RuleRan && d.RuleIncomplete(rule.Rule) {
		return string(assess.ReasonInsufficientEvidence)
	}
	if rule.Reason == assess.ReasonInsufficientEvidence && slices.ContainsFunc(rule.Missing, func(dim evidence.Dimension) bool {
		dialect, isDialect := strings.CutPrefix(string(dim), "dialect.")
		return d.Coverage.Status(dim) == evidence.StatusUnsupported || isDialect && d.Vendor != "" && dialect != d.Vendor
	}) {
		return "unsupported"
	}
	return string(rule.Reason)
}
