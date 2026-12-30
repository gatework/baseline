package issues

import (
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

// EndpointDifference identifies the required association by its one-based
// policy position. Only a unique same-host peer allows attribute comparison.
type EndpointDifference struct {
	Position      int      `json:"position"`
	SameHostCount int      `json:"same_host_count"`
	Differences   []string `json:"differences,omitempty"`
}

// Match by the exact recorded identity. Never infer a member from a display
// string, a neighboring endpoint or the first row of an aggregate finding.
func endpointDifference(fields []evidence.Field, endpoint string) *EndpointDifference {
	start, end := -1, len(fields)
	for i, field := range fields {
		if field.Key != "endpoint" {
			continue
		}
		if start != -1 && end == len(fields) {
			end = i
		}
		if endpoint == "" || field.Value == endpoint {
			if start != -1 || field.Value == "" {
				return nil
			}
			start = i + 1
		}
	}
	if start < 0 || end-start < 2 {
		return nil
	}
	row := fields[start:end]
	if row[0].Key != "endpoint_position" || row[1].Key != "same_host_count" {
		return nil
	}
	position, ok := canonicalCount(row[0].Value)
	count, known := canonicalCount(row[1].Value)
	if !ok || position < 1 || !known || (count == 1) != (len(row) > 2) {
		return nil
	}
	out := &EndpointDifference{Position: position, SameHostCount: count}
	for _, field := range row[2:] {
		if field.Key != "endpoint_difference" || slices.Contains(out.Differences, field.Value) {
			return nil
		}
		switch field.Value {
		case "port", "vrf", "source":
			out.Differences = append(out.Differences, field.Value)
		default:
			return nil
		}
	}
	return out
}

func canonicalCount(raw string) (int, bool) {
	n, err := strconv.Atoi(raw)
	return n, err == nil && n >= 0 && strconv.Itoa(n) == raw
}

func domainMeasurement(f assess.Finding) *Fact {
	fact := reasonFact(f, "authentication_domain", "policy_match", "missing_or_mismatched", "missing", "mismatched")
	bindings := make(map[string]bool)
	for _, field := range f.Fields {
		if field.Key == "binding" && field.Value != "" {
			bindings[field.Value] = true
		}
	}
	fact.BindingCount = len(bindings)
	return fact
}

func methodMeasurement(f assess.Finding) *Fact {
	fact := newFact("authentication_method", "policy_match", "mismatched")
	reason := fieldValue(f, "reason")
	switch reason {
	case "missing":
		if f.Actual != "" {
			return fact
		}
		fact.Observed = reason
	case "mismatched":
		if f.Actual == "" || strings.EqualFold(f.Expected, f.Actual) {
			return fact
		}
		fact.Observed = approvedMethod(f.Actual, fact.Observed)
	default:
		return fact
	}
	fact.Expected = approvedMethod(f.Expected, fact.Expected)
	return fact
}

func approvedMethod(value, fallback string) string {
	switch method := strings.ToLower(value); method {
	case "eap", "pap", "chap":
		return method
	}
	return fallback
}
