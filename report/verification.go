package report

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
)

// Source describes the selected backup and the receipt used to verify it.
type Source struct {
	TimeBasis TimeBasis `json:"time_basis,omitempty"`
	Stale     bool      `json:"stale,omitempty"`
	// BatchID identifies the immutable environment collection, never a command session.
	BatchID     string               `json:"collection_id,omitempty"`
	Identity    cache.IdentityStatus `json:"identity,omitempty"`
	Snapshot    evidence.Digest      `json:"snapshot_id,omitempty"`
	Attempt     *cache.Status        `json:"attempt,omitempty"`
	Environment string               `json:"environment,omitempty"`
	Origin      cache.Source         `json:"origin,omitempty"`
	Cached      bool                 `json:"cached,omitempty"`
	File        string               `json:"file,omitempty"`
	Status      backup.Status        `json:"status"`
	Reason      string               `json:"reason,omitempty"`
	CapturedAt  time.Time            `json:"captured_at,omitzero"`
	Digest      evidence.Digest      `json:"sha256,omitempty"`
	Bytes       int64                `json:"bytes,omitempty"`
}

// VerifiedForClosure requires a verified live identity or a pinned snapshot.
// A configuration import proves what was stored, not a physical session.
func (s Source) VerifiedForClosure() bool {
	return s.VerifiedForClosureAt(time.Now())
}

// VerifiedForClosureAt evaluates the original observation against a single decision time.
func (s Source) VerifiedForClosureAt(at time.Time) bool {
	return s.RecommendationEligible(at) && (s.Origin == cache.SourceCollected || s.Snapshot.Valid())
}

// Incomplete reports a known gap in a source, including failed refreshes
// that still supplied readable history. Legacy local imports may have no
// origin or identity. Closing a finding requires stronger positive proof.
func (s Source) Incomplete() bool {
	if s.Stale || s.Reason != "" || s.Attempt != nil && s.Attempt.Failed() {
		return true
	}
	if s.Attempt != nil && s.Attempt.Receipt != nil {
		r := s.Attempt.Receipt
		if r.Failure != "" || r.CloseFailure != "" || r.StorageFailure != "" || r.IdentityConflict() {
			return true
		}
		if incompleteSource(r.Source) || slices.ContainsFunc(r.Dimensions, incompleteConfiguration) {
			return true
		}
	}
	if s.Status != "" && s.Status != backup.StatusAvailable || incompleteSource(s.Origin) {
		return true
	}
	return (s.Identity != "" || s.Origin == cache.SourceCollected) && s.Identity != cache.IdentityMatched
}

// A summary can predate command-level failures. Ignore other dimensions
// when assessing the configuration that supplied this report, after the
// caller has ruled out a device-wide identity conflict.
func incompleteConfiguration(d cache.DimensionReceipt) bool {
	if d.Dimension != "configuration" {
		return false
	}
	if !d.Status.Complete() || d.Identity == cache.IdentityMismatch || incompleteSource(d.Source) {
		return true
	}
	return slices.ContainsFunc(d.Commands, func(c cache.CommandReceipt) bool {
		return c.Failure != "" || c.Identity == cache.IdentityMismatch || incompleteSource(c.Source)
	})
}

func incompleteSource(s cache.Source) bool {
	return s != "" && (!s.Available() || s == cache.SourceFallback)
}

// Verification distinguishes a known violation from an incomplete inspection.
type Verification struct {
	Compliance string `json:"compliance"`
	Complete   bool   `json:"complete"`
}

// Verification outcomes.
const (
	Compliant     = "compliant"
	Noncompliant  = "noncompliant"
	Waived        = "waived"
	Unknown       = "unknown"
	NotApplicable = "not_applicable"
)

func (d Device) verification(checks []Check) Verification {
	h := d.Health(checks)
	v := Verification{Compliance: NotApplicable, Complete: d.Error == "" && !d.Source.Incomplete() && h.Errors == 0 && h.MissingEvidence == 0 && h.PartialFailures == 0}
	// A report may include outcomes outside the displayed check selection.
	for _, o := range d.Rules {
		if status := d.outcome(o); status == StatusIncomplete || status == StatusError {
			v.Complete = false
			break
		}
	}
	switch {
	case slices.ContainsFunc(d.Results, Result.Open):
		v.Compliance = Noncompliant
	case !v.Complete:
		v.Compliance = Unknown
	case h.Passed != 0:
		v.Compliance = Compliant
	case h.Waived != 0:
		v.Compliance = Waived
	}
	return v
}

func (d Device) outcome(o assess.RuleOutcome) Status {
	switch o.State {
	case assess.RuleRan:
		switch {
		case d.RuleIncomplete(o.Rule):
			return StatusIncomplete
		case d.outsideScope(o.Rule):
			return StatusNotApplicable
		case o.Rule == "nac.dot1x" && d.WiredDeployment != nil && d.WiredDeployment.Status == baseline.PortsNotApplicable:
			return StatusNotApplicable
		case o.Rule == "nac.dot1x" && d.Wired == baseline.WiredOther:
			return StatusNotApplicable
		case o.Rule == "nac.ports" && d.PortAccess != nil && d.PortAccess.Status == baseline.PortsNotApplicable:
			return StatusNotApplicable
		}
		return StatusPass
	case assess.RuleDisabled:
		return StatusDisabled
	case assess.RuleFailed:
		return StatusError
	case assess.RuleSkipped:
		if d.RuleReason(o) == "unsupported" {
			return StatusUnsupported
		}
		if d.Error != "" {
			return StatusError
		}
		return StatusIncomplete
	}
	return StatusError
}

// Parameter describes a rule's declared type and safe display value.
type Parameter struct {
	Kind    assess.ParamKind `json:"kind"`
	Default any              `json:"default"`
}

// Declaration retains everything needed to explain the check offline.
func Declaration(m assess.Meta, sensitive func(string, string) bool) Check {
	c := Check{ID: m.ID, Title: m.Title, Severity: m.Severity, Category: m.Category, Requires: m.Requires}
	if len(m.Params) != 0 {
		c.Params = make(map[string]Parameter, len(m.Params))
	}
	for _, param := range m.Params {
		value := param.DefaultValue()
		if sensitive != nil && sensitive(string(m.ID), param.Name()) {
			value = secret.Mask
		}
		c.Params[param.Name()] = Parameter{Kind: param.Kind(), Default: value}
	}
	return c
}

// SafePolicy copies effective overrides, masking sensitive values before storage.
func SafePolicy(p assess.Policy, sensitive func(string, string) bool) map[assess.RuleID]assess.RulePolicy {
	out := maps.Clone(p.Rules)
	for id, rp := range out {
		if rp.Enabled != nil {
			rp.Enabled = new(*rp.Enabled)
		}
		rp.Params = maps.Clone(rp.Params)
		for name, value := range rp.Params {
			if sensitive != nil && sensitive(string(id), name) {
				rp.Params[name] = secret.Mask
			} else {
				rp.Params[name] = cloneParameter(value)
			}
		}
		out[id] = rp
	}
	return out
}

// cloneParameter handles typed lists as well as the containers produced
// when policies or saved reports are decoded from YAML or JSON.
func cloneParameter(value any) any {
	switch v := value.(type) {
	case []string:
		return slices.Clone(v)
	case []any:
		list := slices.Clone(v)
		for i, item := range list {
			list[i] = cloneParameter(item)
		}
		return list
	case map[string]any:
		out := maps.Clone(v)
		for key, item := range out {
			out[key] = cloneParameter(item)
		}
		return out
	default:
		return v
	}
}

// Effective returns the applied settings, including declared defaults.
func (c Check) Effective(d Device) (enabled bool, severity assess.Severity, params map[string]any) {
	rp := d.Policy[c.ID]
	params = make(map[string]any, len(c.Params))
	for name, param := range c.Params {
		params[name] = cloneParameter(param.Default)
	}
	for name, value := range rp.Params {
		params[name] = cloneParameter(value)
	}
	return rp.Enabled == nil || *rp.Enabled, c.EffectiveSeverity(d), params
}

// EffectiveSeverity returns the severity applied to this device without
// materializing the parameter map.
func (c Check) EffectiveSeverity(d Device) assess.Severity {
	if severity := d.Policy[c.ID].Severity; severity.Valid() {
		return severity
	}
	return c.Severity
}

// Observations summarizes the configuration bytes already inspected on each device.
func Observations(path string, checked []Device) backup.Observations {
	out := backup.Observations{Path: path, Records: []backup.Record{}}
	for _, d := range checked {
		src := d.Source
		record := backup.Record{
			Host: d.Device.Mgmt, Name: d.Device.Name, Vendor: cmp.Or(d.Device.Vendor, d.Device.Platform), File: src.File,
			Status: src.Status, Reason: src.Reason, TimeBasis: string(src.TimeBasis), CapturedAt: src.CapturedAt, Digest: string(src.Digest), Bytes: src.Bytes,
			Source: cache.SourceUnavailable, SessionIdentity: src.Identity,
		}
		if src.Status == backup.StatusAvailable {
			record.Source = cache.SourceCollected
			if src.File != "" {
				record.Source = cache.SourceStored
			}
			if src.Origin != "" {
				record.Source = src.Origin
			} else if src.Cached {
				record.Source = cache.SourceStored
			}
			if at := src.CapturedAt; !at.IsZero() {
				if out.Oldest.IsZero() || at.Before(out.Oldest) {
					out.Oldest = at
				}
				if at.After(out.Newest) {
					out.Newest = at
				}
			}
		}
		out.Counts.Add(record.Status)
		out.Records = append(out.Records, record)
	}
	return out
}

// RuleIncomplete reports incomplete observations for an executed check even
// when a separate binding on the same device proves a violation.
func (d Device) RuleIncomplete(id assess.RuleID) bool {
	if d.Source.Incomplete() || slices.ContainsFunc(d.Objects[id], func(o Object) bool { return o.Status == StatusIncomplete }) {
		return true
	}
	switch id {
	case "aaa.login_fallback":
		return d.Coverage.Status(baseline.FacetAAACommandAuthorization) == evidence.StatusPartial
	case "service.ssh_acl":
		return d.Coverage.Status(baseline.FacetSSHACLSources) == evidence.StatusPartial
	case "snmp.community_acl":
		return d.Coverage.Status(baseline.FacetSNMPACLSources) == evidence.StatusPartial
	case "line.vty_ssh_only":
		return d.Coverage.Status(baseline.FacetLine) == evidence.StatusPartial
	case "nac.dot1x":
		if d.WiredDeployment != nil {
			return d.WiredDeployment.Status == baseline.PortsUnknown
		}
		return d.Wired == baseline.WiredUnknown
	case "nac.ports":
		if d.PortAccess != nil && d.PortAccess.Status == baseline.PortsNotApplicable && d.PortAccess.Reason == "deployment_expected_off" {
			return false
		}
		return !d.PortEvidenceComplete() || d.PortAccess.Incomplete()
	}
	return false
}
