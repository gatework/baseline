package report

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/secret"
)

// Outcomes records explicit assessment objects for comparison. An object
// absent from the next check is never inferred to have passed.
func (r Report) Outcomes(collection string) ([]assess.Observation, error) {
	return r.OutcomesAt(collection, time.Now())
}

// OutcomesAt evaluates each device against the same comparison time.
func (r Report) OutcomesAt(collection string, at time.Time) ([]assess.Observation, error) {
	var out []assess.Observation
	for i := range r.Devices {
		d := &r.Devices[i]
		key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
		ref := ""
		if d.Source.Digest.Valid() {
			ref = evidence.ObservationID(collection, key, 0)
		}
		verified := d.Source.VerifiedForClosureAt(at) && d.Error == ""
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
			canPass := verified && !d.RuleIncomplete(c.ID)
			for _, subject := range slices.Sorted(maps.Keys(objects)) {
				result := objects[subject]
				if result == StatusPass && !canPass || result == StatusFail && !verified {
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
	raw, err := json.Marshal([]any{"baseline/outcome/v2", c.ID, c.Definition, c.Requires, d.Vendor, d.Layers, d.EnabledBy[c.ID], basis, trial, enabled, severity, params})
	if err != nil {
		return "", fmt.Errorf("report: invalid effective rule %s: %w", c.ID, err)
	}
	return string(evidence.DigestOf(raw)), nil
}

func outcomeSubjects(d *Device, id assess.RuleID, status Status, results []Result) map[string]Status {
	out := make(map[string]Status)
	eligible := status == StatusPass || status == StatusFail || status == StatusWaived || status == StatusIncomplete
	if objects, ok := d.ObjectsFor(id); ok && (eligible || status == StatusNotApplicable) {
		for _, o := range objects {
			if _, duplicate := out[o.Subject]; duplicate {
				o.Status = StatusIncomplete
			}
			out[o.Subject] = o.Status
		}
		if len(out) > 0 {
			return out
		}
	}
	for _, v := range results {
		name := FindingObjectKey(v.Finding)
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
