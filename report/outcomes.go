package report

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/secret"
	"github.com/gatework/netops/store/environment"

	"github.com/gatework/baseline"
)

// Outcomes records explicit assessment objects for comparison. An object
// absent from the next check is never inferred to have passed.
func (r Report) Outcomes(collection string) ([]assess.Observation, error) {
	var out []assess.Observation
	for i := range r.Devices {
		d := &r.Devices[i]
		key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
		ref := ""
		if d.Source.Digest.Valid() {
			ref = environment.ObservationID(collection, key, 0)
		}
		statuses := d.CheckStatuses(r.Checks)
		findings := make(map[assess.RuleID][]Result)
		for _, v := range d.Results {
			findings[v.Finding.Rule] = append(findings[v.Finding.Rule], v)
		}
		for _, c := range r.Checks {
			policy, err := c.policyIdentity(*d, r.PolicyBasis, r.PolicyDigest)
			if err != nil {
				return nil, err
			}
			status := statuses[c.ID]
			objects := outcomeSubjects(d, c.ID, status, findings[c.ID])
			for _, subject := range slices.Sorted(maps.Keys(objects)) {
				result := objects[subject]
				if (result == StatusPass || result == StatusFail) && (ref == "" || d.Source.Cached || d.Source.Origin == cache.SourceFallback || d.Source.Origin == cache.SourceReused || d.Source.Origin == cache.SourceUnavailable || d.Error != "") {
					result = StatusIncomplete
				}
				out = append(out, assess.Observation{
					DeviceKey: key, Rule: string(c.ID), Subject: subject, Policy: policy,
					Status: string(result), Severity: c.EffectiveSeverity(*d).String(),
					ObservationID: ref, ObservedAt: d.Source.CapturedAt,
				})
			}
		}
	}
	return out, nil
}

// Policy comparison uses only the effective declaration, never any unmasked
// input. A masked parameter does not establish equivalence across runs.
func (c Check) policyIdentity(d Device, basis string, trial evidence.Digest) (string, error) {
	enabled, severity, params := c.Effective(d)
	for _, v := range params {
		if v == secret.Mask {
			return "", nil
		}
	}
	raw, err := json.Marshal([]any{"baseline/outcome/v1", c.ID, c.Definition, basis, trial, enabled, severity, params})
	if err != nil {
		return "", fmt.Errorf("report: invalid effective rule %s: %w", c.ID, err)
	}
	return string(evidence.DigestOf(raw)), nil
}

func outcomeSubjects(d *Device, id assess.RuleID, status Status, results []Result) map[string]Status {
	out := make(map[string]Status)
	eligible := status == StatusPass || status == StatusFail || status == StatusWaived || status == StatusIncomplete
	if id == "nac.ports" && d.PortAccess != nil && eligible {
		collectPortOutcomes(out, d.PortAccess, status)
		if len(out) > 0 {
			return out
		}
	}
	for _, v := range results {
		name := v.Finding.Subject.ObjectKey("device")
		if name == "device" {
			continue
		}
		if v.Open() {
			out[name] = StatusFail
		} else if out[name] != StatusFail {
			out[name] = StatusWaived
		}
	}
	if len(out) == 0 {
		out["device"] = status
	}
	return out
}

func collectPortOutcomes(out map[string]Status, ports *baseline.PortAssessment, status Status) {
	for _, port := range ports.Ports {
		if port.Name == "" {
			continue
		}
		name, _ := assess.NewSubject("interface", port.Name).MarshalText()
		state := StatusIncomplete
		switch port.State {
		case baseline.PortPass:
			if ports.Status == baseline.PortsEvaluated {
				state = StatusPass
			}
		case baseline.PortFail:
			state = StatusFail
			if status == StatusWaived {
				state = StatusWaived
			}
		case baseline.PortInterconnect, baseline.PortExcluded:
			state = StatusNotApplicable
		}
		if _, duplicate := out[string(name)]; duplicate {
			state = StatusIncomplete
		}
		out[string(name)] = state
	}
}
