package remediate

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

// EvidenceRef retains the inputs to a closure decision without any raw
// configuration, local pathname or command receipt.
type EvidenceRef struct {
	TimeBasis    report.TimeBasis     `json:"time_basis,omitempty"`
	CollectionID string               `json:"collection_id,omitempty"`
	Snapshot     evidence.Digest      `json:"snapshot_id,omitempty"`
	ObservedAt   time.Time            `json:"observed_at,omitzero"`
	Origin       cache.Source         `json:"origin,omitempty"`
	Identity     cache.IdentityStatus `json:"identity,omitempty"`
	Environment  string               `json:"environment,omitempty"`
	PolicyDigest evidence.Digest      `json:"policy_digest,omitempty"`
}

func evidenceRef(src report.Source, policy evidence.Digest) EvidenceRef {
	return EvidenceRef{TimeBasis: report.ParseTimeBasis(string(src.TimeBasis)), CollectionID: src.BatchID, Snapshot: src.Snapshot, ObservedAt: src.CapturedAt, Origin: src.Origin,
		Identity: src.Identity, Environment: src.Environment, PolicyDigest: policy}
}

// RecheckReceipt is the configuration evidence for one previously open object.
type RecheckReceipt struct {
	ObjectKey      string          `json:"object_key"`
	BeforeEvidence EvidenceRef     `json:"before_evidence"`
	AfterEvidence  EvidenceRef     `json:"after_evidence"`
	CollectionID   string          `json:"collection_id,omitempty"`
	Device         string          `json:"device"`
	Rule           assess.RuleID   `json:"rule"`
	Subject        assess.Subject  `json:"subject"`
	Port           string          `json:"interface,omitempty"`
	Binding        string          `json:"binding,omitempty"`
	Before         evidence.Digest `json:"before,omitempty"`
	After          evidence.Digest `json:"after,omitempty"`
	State          string          `json:"state"`
	Deviation      string          `json:"deviation,omitempty"`
	Endpoint       string          `json:"endpoint,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	PriorCount     int             `json:"prior_count"`
	OpenCount      int             `json:"open_count,omitempty"`
	WaivedCount    int             `json:"waived_count,omitempty"`
}

// Recheck compares old findings with a fresh assessment. A nil current catalog
// denotes unavailable evidence. A loaded catalog may have retired a rule.
func Recheck(old, now report.Device, p *baseline.Posture, before, after []report.Check) []RecheckReceipt {
	rows, _ := RecheckContext(context.Background(), old, now, p, before, after)
	return rows
}

// RecheckContext checks each distinct previously open deviation in report order.
func RecheckContext(ctx context.Context, old, now report.Device, p *baseline.Posture, before, after []report.Check) ([]RecheckReceipt, error) {
	return RecheckAt(ctx, old, now, p, before, after, time.Now())
}

// RecheckAt binds the decision to the same instant used by the evidence links.
func RecheckAt(ctx context.Context, old, now report.Device, p *baseline.Posture, before, after []report.Check, at time.Time) ([]RecheckReceipt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	current := make(map[assess.RuleID]report.Check, len(after))
	for _, c := range after {
		current[c.ID] = c
	}
	statuses := now.CheckStatuses(after)
	index, err := indexDeviations(ctx, old, now)
	if err != nil {
		return nil, err
	}
	conflict := evidenceConflict(old.Source, now, p, at)
	gap := closureGap(old.Source, now, p, at)
	var rows []RecheckReceipt
	for _, c := range before {
		if len(index.keys[c.ID]) == 0 {
			continue
		}
		fresh, found := current[c.ID]
		review := compareRule(old, now, c, fresh, statuses[c.ID], after != nil && !found, conflict, gap)
		members := objectStatuses(now, c.ID)
		for _, key := range index.keys[c.ID] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			receipt := review
			receipt.Subject, receipt.PriorCount = index.subjects[key], index.prior[key]
			receipt.Port, receipt.Binding, receipt.Deviation, receipt.Endpoint = key.part.Port, key.part.Binding, key.part.Deviation, key.part.Endpoint
			receipt.ObjectKey = key.part.ObjectKey
			if receipt.State == "evaluated" || receipt.State == "not_applicable" {
				counts := index.observed[key]
				receipt.OpenCount, receipt.WaivedCount = counts.open, counts.waived
				if key.part.Deviation == "problem=order" && index.hasMissingMember(key) {
					// Comparison skips order if a required member is missing.
					// A surviving list, even with a waived omission, proves no order.
					receipt.Reason = cmp.Or(receipt.Reason, "order_unverified")
				}
				receipt.resolve(members, now, p, gap, missingIdentity(key, index.ambiguous))
			}
			rows = append(rows, receipt)
		}
	}
	return rows, nil
}

type deviationKey struct {
	rule assess.RuleID
	part report.Deviation
}
type deviationCounts struct{ open, waived int }

func (idx deviationIndex) hasMissingMember(key deviationKey) bool {
	key.part.Deviation = "problem=missing"
	_, found := idx.observed[key]
	return found
}

func tallyFinding(index map[deviationKey]deviationCounts, key deviationKey, open bool) {
	count := index[key]
	if open {
		count.open++
	} else {
		count.waived++
	}
	index[key] = count
}

// objectStatuses indexes the positive observations once per rule. Repeated
// identities cannot establish which previous object was examined.
func objectStatuses(d report.Device, id assess.RuleID) map[string]report.Status {
	objects, ok := d.ObjectsFor(id)
	if !ok {
		return nil
	}
	members := make(map[string]report.Status, len(objects))
	for _, o := range objects {
		if _, exists := members[o.Subject]; exists {
			o.Status = report.StatusIncomplete
		}
		members[o.Subject] = o.Status
	}
	return members
}

func (r *RecheckReceipt) resolve(members map[string]report.Status, d report.Device, p *baseline.Posture, gap string, ambiguous bool) {
	switch {
	case r.OpenCount > 0:
		r.State, r.Reason = "still_open", ""
	case r.WaivedCount > 0:
		r.State, r.Reason = "waived", ""
	case gap != "" || r.Reason != "":
		r.State, r.Reason = "insufficient_evidence", cmp.Or(gap, r.Reason)
	case ambiguous:
		r.State, r.Reason = "insufficient_evidence", "ambiguous_object"
	default:
		r.State, r.Reason = r.objectResolution(members, d, p)
	}
}

func (r *RecheckReceipt) objectResolution(members map[string]report.Status, d report.Device, p *baseline.Posture) (string, string) {
	port := r.Rule == "nac.ports" || strings.HasPrefix(string(r.Rule), "iface.")
	if port && r.Port == "" || r.Rule == "nac.domain" && r.Binding == "" {
		return "insufficient_evidence", "missing_identity"
	}
	if r.Rule == "nac.ports" && r.State == "not_applicable" {
		return r.State, "outside_scope"
	}
	if members == nil {
		if port || r.Rule == "nac.domain" || strings.HasPrefix(string(r.Rule), "aaa.") {
			return "insufficient_evidence", "unrecorded_scope"
		}
		if r.State == "not_applicable" {
			return r.State, "outside_scope"
		}
		if objectPresent(*r, d, p) {
			return "config_resolved", ""
		}
		return "insufficient_evidence", "object_unverified"
	}
	status, present := members[r.ObjectKey]
	switch {
	case !present:
		return "object_missing", "object_unobserved"
	case status == report.StatusNotApplicable:
		return "not_applicable", "outside_scope"
	case status == report.StatusPass && r.State == "evaluated":
		return "config_resolved", ""
	case listProblem(r.Deviation) && (status == report.StatusFail || status == report.StatusWaived) && objectPresent(*r, d, p):
		// Other independent properties of the same list may still fail.
		return "config_resolved", ""
	default:
		return "insufficient_evidence", "object_unverified"
	}
}

func listProblem(deviation string) bool {
	switch deviation {
	case "problem=missing", "problem=unexpected", "problem=order", "problem=too_few":
		return true
	}
	return false
}

func objectPresent(r RecheckReceipt, d report.Device, p *baseline.Posture) bool {
	parts := r.Subject.Parts()
	if len(parts) == 0 || parts[0].Kind != "device" || parts[0].Key != d.Device.Label() {
		return false
	}
	obj := parts[len(parts)-1]
	if r.Deviation == "problem=unexpected" {
		// The absence of an unexpected address proves nothing if the
		// entire managed list was deleted.
		switch r.Rule {
		case "ntp.servers":
			return len(p.Time.NTP) > 0
		case "logging.hosts":
			return len(p.Logging.Hosts) > 0
		case "snmp.trap_hosts":
			return p.SNMP.State.Enabled() && len(p.SNMP.TrapHosts) > 0
		case "aaa.servers":
			m, ok := activeMethod(p, obj.Key, r.Rule, r.Deviation)
			return ok && len(p.AAA.Servers(m.Login, "authentication")) > 0
		default:
			return false
		}
	}
	switch obj.Kind {
	case "clock", "logging", "feature", "device":
		return true
	case "block":
		return blockPresent(p, parts[1:])
	case "ntp":
		return obj.Key != "auth" || p.Time.NTPState.Enabled()
	case "snmp", "snmp-trap":
		return p.SNMP.State.Enabled()
	case "nac":
		return obj.Key == "dot1x" || p.NAC.Dot1x
	case "peer":
		return slices.ContainsFunc(p.Time.NTP, func(s baseline.Server) bool { return s.Host == obj.Key })
	case "account":
		return slices.ContainsFunc(p.Accounts, func(s baseline.Account) bool { return s.Name == obj.Key })
	case "aaa":
		_, ok := activeMethod(p, obj.Key, r.Rule, r.Deviation)
		return ok
	case "aaa-group":
		_, ok := p.AAA.Group(obj.Key)
		return ok
	case "line":
		return slices.ContainsFunc(p.Lines, func(l baseline.Line) bool {
			return strings.TrimSpace(string(l.Kind)+" "+l.Range) == obj.Key && l.Usable()
		})
	case "snmp-user":
		return slices.ContainsFunc(p.SNMP.Users, func(s baseline.SNMPUser) bool { return s.Name == obj.Key })
	case "service":
		return r.Rule != "service.ssh_acl" || p.Services.SSH.State.Enabled()
	}
	return false
}

func usableSource(src report.Source) bool {
	return src.Status == backup.StatusAvailable && src.Digest.Valid() && !src.Incomplete()
}

// A contradictory source cannot establish even a continuing deviation or
// waiver. Missing proof, by contrast, can preclude just the closure.
func evidenceConflict(before report.Source, now report.Device, p *baseline.Posture, observed time.Time) string {
	after := now.Source

	switch {
	case before.Identity == cache.IdentityMismatch || after.Identity == cache.IdentityMismatch:
		return "identity_unverified"
	case before.CapturedAt.After(observed) || after.CapturedAt.After(observed):
		return "future_evidence"
	case p != nil && p.Config != nil && (!sameDevice(p.Device, now.Device) || p.Config.RawDigest() != after.Digest):
		return "source_model_mismatch"
	}
	return ""
}

// An earlier observation may confirm an open deviation. Only independent,
// strictly newer evidence can confirm its resolution.
func closureGap(before report.Source, now report.Device, p *baseline.Posture, observed time.Time) string {
	after := now.Source
	switch {
	case after.Origin == cache.SourceFallback:
		return "source_fallback"
	case after.Cached || after.Origin == cache.SourceReused:
		return "source_reused"
	case before.Identity != "" && before.Identity != cache.IdentityMatched || after.Identity != "" && after.Identity != cache.IdentityMatched:
		return "identity_unverified"
	case before.Snapshot.Valid() && after.Snapshot == before.Snapshot:
		return "same_snapshot"
	case before.BatchID != "" && before.BatchID == after.BatchID:
		return "same_collection"
	case before.CapturedAt.IsZero() || after.CapturedAt.IsZero():
		return "missing_time"
	case !after.CapturedAt.After(before.CapturedAt):
		return "not_newer"
	case before.TimeBasis != report.TimeObservation || after.TimeBasis != report.TimeObservation:
		return "observation_time_unverified"
	case !before.VerifiedForClosureAt(observed) || !after.VerifiedForClosureAt(observed):
		return "source_unverified"
	case p == nil || p.Config == nil:
		return "source_model_mismatch"
	}
	return ""
}

// Policy selectors may change even when the selected rule happens to
// retain the same parameters. Distinguish this from a replaced device.
func policyScopeChanged(old, now report.Device) bool {
	a, b := old.Device, now.Device
	if a.Site == b.Site && a.Role == b.Role && maps.Equal(a.Labels, b.Labels) {
		return false
	}
	return old.Source.Environment == now.Source.Environment && a.ID == b.ID && a.Mgmt == b.Mgmt &&
		a.Platform == b.Platform && a.Vendor == b.Vendor && a.Model == b.Model && a.Name == b.Name &&
		a.Labels["view"] == b.Labels["view"]
}

func compareRule(old, now report.Device, c, current report.Check, status report.Status, retired bool, conflict, gap string) RecheckReceipt {
	before, err := PolicyFingerprint(old, []report.Check{c})
	r := RecheckReceipt{CollectionID: now.Source.BatchID, Device: old.Device.ID, Rule: c.ID, Before: old.Source.Digest, After: now.Source.Digest,
		BeforeEvidence: evidenceRef(old.Source, before), AfterEvidence: evidenceRef(now.Source, ""), State: "insufficient_evidence"}
	if old.Source.Reason == "scope_changed" || now.Source.Reason == "scope_changed" {
		r.State, r.Reason = "policy_changed", "scope_changed"
		return r
	}
	if retired {
		r.State, r.Reason = "policy_changed", "rule_retired"
		return r
	}
	if current.ID == "" {
		r.Reason = "check_unavailable"
		return r
	}
	after, afterErr := PolicyFingerprint(now, []report.Check{current})
	r.AfterEvidence.PolicyDigest = after
	switch {
	case err != nil || afterErr != nil:
		r.Reason = "policy_unverified"
	case now.Error != "" || !old.Source.Digest.Valid() || now.Source.Status != backup.StatusAvailable || !now.Source.Digest.Valid():
		r.Reason = "source_unavailable"
	case policyScopeChanged(old, now):
		r.State, r.Reason = "policy_changed", "scope_changed"
	case !sameDevice(old.Device, now.Device) || old.Source.Environment != now.Source.Environment || now.Vendor != old.Vendor:
		r.Reason = "device_mismatch"
	case conflict != "":
		r.Reason = conflict
	case !now.Source.CapturedAt.IsZero() && now.Source.CapturedAt.Before(old.Source.CapturedAt):
		r.Reason = "not_newer"
	case before != after && !legacyPolicyMatches(old, now, c, current):
		r.State, r.Reason = "policy_changed", "effective_policy_changed"
	case !now.Coverage.Complete(current.Requires...):
		r.Reason = "incomplete_coverage"
	case status == report.StatusPass || status == report.StatusFail || status == report.StatusWaived || status == report.StatusNotApplicable:
		r.State = "evaluated"
		if status == report.StatusNotApplicable {
			r.State = "not_applicable"
		}
		if now.RuleIncomplete(c.ID) {
			r.Reason = "incomplete_rule"
		} else if current.Definition.Valid() && !c.Definition.Valid() {
			r.Reason = "missing_definition"
		}
	default:
		r.Reason = cmp.Or(gap, unevaluatedReason(status))
	}
	return r
}

// Keep receipt reasons independent of input strings and future status names.
func unevaluatedReason(status report.Status) string {
	switch status {
	case report.StatusIncomplete:
		return "rule_incomplete"
	case report.StatusError:
		return "rule_error"
	case report.StatusUnsupported:
		return "rule_unsupported"
	case report.StatusDisabled:
		return "rule_disabled"
	case report.StatusPass, report.StatusFail, report.StatusWaived, report.StatusNotApplicable:
		// These states have no gap reason.
	}
	return "rule_unavailable"
}

func legacyPolicyMatches(old, now report.Device, c, current report.Check) bool {
	// An omitted endpoint policy in pre-endpoint reports has the same default.
	if _, exists := c.Params["endpoints"]; !exists && (c.ID == "ntp.servers" || c.ID == "logging.hosts") {
		if e, ok := current.Params["endpoints"]; ok {
			c.Params = maps.Clone(c.Params)
			if c.Params == nil {
				c.Params = map[string]report.Parameter{}
			}
			c.Params["endpoints"] = e
		}
	}
	// Older observations can still establish an open deviation. The caller
	// requires a reviewed definition before accepting its disappearance.
	if !c.Definition.Valid() {
		current.Definition = ""
	}
	a, err := PolicyFingerprint(old, []report.Check{c})
	b, err2 := PolicyFingerprint(now, []report.Check{current})
	return err == nil && err2 == nil && a == b
}

func blockPresent(p *baseline.Posture, parts []assess.SubjectPart) bool {
	if p.Config == nil {
		return false
	}
	parent := p.Config.Root()
	for _, part := range parts {
		if part.Kind != "block" {
			return false
		}
		var match *parse.Node
		for node := range parent.Children() {
			if node.Text() == part.Key && p.Config.Dialect().Mask(node.Text()) == node.Text() {
				if match != nil {
					return false
				}
				match = node
			}
		}
		if match == nil {
			return false
		}
		parent = match
	}
	return true
}

func missingIdentity(key deviationKey, ambiguous map[deviationKey]bool) bool {
	if key.part.Deviation == "" {
		return false
	}
	if key.part.Endpoint != "" {
		key.part.Endpoint = ""
		if ambiguous[key] {
			return true
		}
	}
	key.part.Deviation = ""
	return ambiguous[key]
}

type deviationIndex struct {
	observed  map[deviationKey]deviationCounts
	ambiguous map[deviationKey]bool
	prior     map[deviationKey]int
	keys      map[assess.RuleID][]deviationKey
	subjects  map[deviationKey]assess.Subject
}

func indexDeviations(ctx context.Context, old, now report.Device) (deviationIndex, error) {
	observed := make(map[deviationKey]deviationCounts)
	ambiguous := make(map[deviationKey]bool)
	for _, r := range now.Results {
		if err := ctx.Err(); err != nil {
			return deviationIndex{}, err
		}
		for _, part := range r.Deviations() {
			key := deviationKey{rule: r.Finding.Rule, part: part}
			tallyFinding(observed, key, r.Open())
			if key.part.Endpoint != "" {
				key.part.Endpoint = ""
				tallyFinding(observed, key, r.Open())
			} else if key.part.Deviation == "problem=missing" {
				ambiguous[key] = true
			}
			if key.part.Deviation != "" {
				key.part.Deviation = ""
				key.part.ObjectKey = r.Finding.Subject.ObjectKey("device")
				tallyFinding(observed, key, r.Open())
			} else {
				ambiguous[key] = true
			}
		}
	}
	groups := make(map[deviationKey]int)
	keys := make(map[assess.RuleID][]deviationKey)
	subjects := make(map[deviationKey]assess.Subject)
	for _, r := range old.Results {
		if err := ctx.Err(); err != nil {
			return deviationIndex{}, err
		}
		if !r.Open() {
			continue
		}
		for _, part := range r.Deviations() {
			key := deviationKey{rule: r.Finding.Rule, part: part}
			if groups[key] == 0 {
				keys[key.rule] = append(keys[key.rule], key)
				subjects[key] = r.Finding.Subject
			}
			groups[key]++
		}
	}

	return deviationIndex{observed: observed, ambiguous: ambiguous, prior: groups, keys: keys, subjects: subjects}, nil
}
