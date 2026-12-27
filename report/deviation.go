package report

import (
	"net/netip"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/secret"
)

// Deviation identifies one reviewed member and problem, independently of
// display text, order and evidence line numbers.
type Deviation struct {
	ObjectKey string `json:"object_key"`
	Deviation string `json:"deviation,omitempty"`
	Port      string `json:"interface,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
	Binding   string `json:"binding,omitempty"`
}

// FindingObjectKey returns the device-relative identity of a finding.
// Use Result.Deviations for individual members of an aggregate finding.
func FindingObjectKey(f assess.Finding) string {
	sub := f.Subject
	switch f.Rule {
	case "snmp.default_community", "snmp.community_acl", "snmp.write_community":
		// A declaration's line is useful for waivers and reviewed edits only.
		// Credentials and their digests must never become tracking identities.
		return "snmp:communities"
	}
	if strings.HasPrefix(string(f.Rule), "text.") {
		return textObjectKey(sub)
	}
	if strings.HasPrefix(string(f.Rule), "aaa.") {
		for _, field := range f.Fields {
			switch field.Key {
			case "object_key":
				return field.Value
			case "function", "deviation":
				sub = sub.Child(field.Key, field.Value)
			}
		}
	}
	return sub.ObjectKey("device")
}

// A masked source locator identifies no individual block across revisions.
// Preserve the surrounding known path, for example the parent interface.
func textObjectKey(sub assess.Subject) string {
	parts := sub.Parts()
	if len(parts) < 2 {
		return "device"
	}
	key := assess.NewSubject("device", "")
	for _, part := range parts[1:] {
		if part.Kind == "block" && strings.HasPrefix(part.Key, secret.Mask+"-") {
			part.Key = secret.Mask
		}
		key = key.Child(part.Kind, part.Key)
	}
	return key.ObjectKey("device")
}

// Deviations splits a result into independently traceable objects. Historical
// observations without structured fields keep one aggregate identity.
func (r Result) Deviations() []Deviation {
	f := r.Finding
	part := Deviation{ObjectKey: FindingObjectKey(f)}
	for _, field := range f.Fields {
		switch field.Key {
		case "problem", "function", "deviation":
			part.Deviation = field.Key + "=" + field.Value
		case "kind":
			if !strings.HasPrefix(string(f.Rule), "text.") || field.Value != "missing" && field.Value != "unexpected" {
				continue
			}
			part.Deviation = "kind=" + field.Value
		default:
			continue
		}
		break
	}
	var parts []Deviation
	switch {
	case part.Deviation == "problem=missing":
		// Required members are named by policy. Unexpected members are
		// mutable evidence of a single list exclusivity violation.
		for _, endpoint := range missingEndpoints(f) {
			part.Endpoint = endpoint
			parts = append(parts, part)
		}
	case f.Rule == "nac.domain":
		for _, field := range f.Fields {
			if field.Key == "binding" {
				part.Binding, part.ObjectKey = field.Value, ObjectKey("binding", field.Value)
				parts = append(parts, part)
			}
		}
	case f.Rule == "nac.ports" || strings.HasPrefix(string(f.Rule), "iface."):
		for _, field := range f.Fields {
			if field.Key == "interface" {
				part.Port, part.ObjectKey = field.Value, ObjectKey("interface", field.Value)
				parts = append(parts, part)
			}
		}
	}
	if len(parts) == 0 {
		return []Deviation{part}
	}
	return parts
}

// Earlier reports store lists joined with " > ". Only recover an address
// difference when every token is an IP literal; other legacy forms keep one
// receipt for the problem with its remaining count.
func missingEndpoints(f assess.Finding) []string {
	var endpoints []string
	for _, field := range f.Fields {
		if field.Key == "endpoint" {
			endpoints = append(endpoints, field.Value)
		}
	}
	if len(endpoints) > 0 {
		return endpoints
	}
	want, have := f.Expected, f.Actual
	known := map[string]bool{}
	for item := range strings.SplitSeq(have, " > ") {
		if item == "" && have == "" {
			continue
		}
		if _, err := netip.ParseAddr(item); err != nil {
			return nil
		}
		known[item] = true
	}
	for item := range strings.SplitSeq(want, " > ") {
		if _, err := netip.ParseAddr(item); err != nil {
			return nil
		}
		if !known[item] {
			endpoints = append(endpoints, item)
			known[item] = true
		}
	}
	return endpoints
}
