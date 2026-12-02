package report

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/secret"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline"
)

// Source describes the selected backup and the receipt used to verify it.
type Source struct {
	Attempt     *cache.Status   `json:"attempt,omitempty"`
	Environment string          `json:"environment,omitempty"`
	Origin      cache.Source    `json:"origin,omitempty"`
	Cached      bool            `json:"cached,omitempty"`
	File        string          `json:"file,omitempty"`
	Status      backup.Status   `json:"status"`
	Reason      string          `json:"reason,omitempty"`
	CapturedAt  time.Time       `json:"captured_at,omitzero"`
	Digest      evidence.Digest `json:"sha256,omitempty"`
	Bytes       int64           `json:"bytes,omitempty"`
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
	Unknown       = "unknown"
	NotApplicable = "not_applicable"
)

func (d Device) verification() Verification {
	v := Verification{Compliance: NotApplicable, Complete: d.Error == ""}
	ran := false
	for _, o := range d.Rules {
		switch d.outcome(o) {
		case StatusPass:
			ran = true
		case StatusIncomplete, StatusError:
			v.Complete = false
		case StatusUnsupported, StatusDisabled, StatusNotApplicable, StatusFail, StatusWaived:
		}
	}
	switch {
	case slices.ContainsFunc(d.Results, Result.Open):
		v.Compliance = Noncompliant
	case !v.Complete:
		v.Compliance = Unknown
	case ran:
		v.Compliance = Compliant
	}
	return v
}

func (d Device) outcome(o assess.RuleOutcome) Status {
	switch o.State {
	case assess.RuleRan:
		switch {
		case d.RuleIncomplete(o.Rule):
			return StatusIncomplete
		case o.Rule == "line.vty_ssh_only" && d.Coverage.Status(baseline.FacetLine) == evidence.StatusPartial:
			return StatusIncomplete
		case o.Rule == "nac.dot1x" && d.WiredDeployment != nil:
			switch d.WiredDeployment.Status {
			case baseline.PortsNotApplicable:
				return StatusNotApplicable
			case baseline.PortsUnknown:
				return StatusIncomplete
			}
		case o.Rule == "nac.dot1x" && d.Wired == baseline.WiredOther:
			return StatusNotApplicable
		case o.Rule == "nac.dot1x" && d.Wired == baseline.WiredUnknown:
			return StatusIncomplete
		case o.Rule == "nac.ports" && d.PortAccess != nil:
			if d.PortAccess.Incomplete() {
				return StatusIncomplete
			}
			if d.PortAccess.Status == baseline.PortsNotApplicable {
				return StatusNotApplicable
			}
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
		rp.Params = maps.Clone(rp.Params)
		for name := range rp.Params {
			if sensitive != nil && sensitive(string(id), name) {
				rp.Params[name] = secret.Mask
			}
		}
		out[id] = rp
	}
	return out
}

// Effective returns the applied settings, including declared defaults.
func (c Check) Effective(d Device) (enabled bool, severity assess.Severity, params map[string]any) {
	rp := d.Policy[c.ID]
	params = make(map[string]any, len(c.Params))
	for name, param := range c.Params {
		params[name] = param.Default
	}
	maps.Copy(params, rp.Params)
	severity = c.Severity
	if rp.Severity.Valid() {
		severity = rp.Severity
	}
	return rp.Enabled == nil || *rp.Enabled, severity, params
}

// Observations summarizes the configuration bytes already inspected on each device.
func Observations(path string, checked []Device) backup.Observations {
	out := backup.Observations{Path: path, Records: []backup.Record{}}
	for _, d := range checked {
		src := d.Source
		record := backup.Record{
			Entry:  backup.Entry{Host: d.Device.Mgmt, Name: d.Device.Name, Vendor: cmp.Or(d.Device.Vendor, d.Device.Platform), File: src.File},
			Status: src.Status, Reason: src.Reason, CapturedAt: src.CapturedAt, Digest: string(src.Digest), Bytes: src.Bytes,
			Source: cache.SourceUnavailable,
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

// RuleIncomplete reports a partial source-range assessment even when another
// binding on the same device has a confirmed violation.
func (d Device) RuleIncomplete(id assess.RuleID) bool {
	switch id {
	case "service.ssh_acl":
		return d.Coverage.Status(baseline.FacetSSHACLSources) == evidence.StatusPartial
	case "snmp.community_acl":
		return d.Coverage.Status(baseline.FacetSNMPACLSources) == evidence.StatusPartial
	}
	return false
}
