package operator

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/baseline"
	app "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
)

const privatePrefix = "custom."

// Only public, built-in IDs or stable opaque selectors cross the wire.
// Rule identity survives definition changes. The definition digest does not.
func exportedRule(id string) (string, error) {
	name, err := PublicRule(id)
	if err != nil || name != "custom" {
		return name, err
	}
	return privatePrefix + string(evidence.NewHasher("baseline/rule/v1").String("id", id).Sum()), nil
}
func validSelector(id string) bool {
	if digest, ok := strings.CutPrefix(id, privatePrefix); ok {
		return evidence.Digest(digest).Valid()
	}
	name, err := PublicRule(id)
	return err == nil && name == id && name != "custom"
}
func (r *assessmentRun) resolveRule(ctx context.Context) (assess.RuleID, error) {
	if !strings.HasPrefix(r.Rule, privatePrefix) {
		return assess.RuleID(r.Rule), nil
	}
	catalog, err := r.cfg.CheckCatalog(ctx)
	if err != nil {
		return "", op.ErrArguments
	}
	for rule := range catalog.Rules() {
		id := rule.Meta().ID
		name, err := exportedRule(string(id))
		if err != nil {
			return "", err
		}
		if name == r.Rule {
			return id, nil
		}
	}
	return "", op.ErrArguments
}

type ruleRow struct {
	Rule       string               `json:"rule"`
	Title      string               `json:"title,omitempty"`
	Topic      string               `json:"topic"`
	Severity   string               `json:"severity"`
	Requires   []evidence.Dimension `json:"requires,omitempty"`
	Definition evidence.Digest      `json:"definition_sha256,omitempty"`
	Platform   string               `json:"platform,omitempty"`
	Audit      bool                 `json:"audit,omitempty"`
	Script     bool                 `json:"script,omitempty"`
	Readback   bool                 `json:"readback,omitempty"`
}

func (r *assessmentRun) rules(ctx context.Context) ([]ruleRow, error) {
	cat, err := r.cfg.CheckCatalog(ctx)
	if err != nil {
		return nil, op.ErrArguments
	}
	var capabilities map[assess.RuleID]app.RepairCapability
	if r.Platform != "" {
		capabilities = make(map[assess.RuleID]app.RepairCapability)
		for _, c := range app.RepairCapabilities(cat.Metas()) {
			if c.Platform == r.Platform && c.Audit {
				capabilities[c.Rule] = c
			}
		}
	}
	out := []ruleRow{}
	for entry := range cat.Rules() {
		m := entry.Meta()
		id, err := exportedRule(string(m.ID))
		if err != nil {
			return nil, err
		}
		if r.Rule != "" && id != r.Rule {
			continue
		}
		row := ruleRow{Rule: id, Severity: m.Severity.String(), Topic: report.Topic(m.ID), Title: m.Title, Requires: m.Requires}
		if strings.HasPrefix(id, privatePrefix) {
			row.Title, row.Topic, row.Requires = "", "custom", nil
		}
		if x, ok := entry.(interface{ DefinitionDigest() evidence.Digest }); ok {
			row.Definition = x.DefinitionDigest()
		}
		if r.Topic != "" && r.Topic != row.Topic {
			continue
		}
		if capabilities != nil {
			c, ok := capabilities[m.ID]
			if !ok {
				continue
			}
			row.Platform, row.Audit, row.Script, row.Readback = c.Platform, c.Audit, c.Script, c.Readback
		}
		out = append(out, row)
	}
	if len(out) == 0 && (r.Rule != "" || r.Platform != "" || r.Topic != "") {
		return nil, op.ErrArguments
	}
	return out, ctx.Err()
}

type ruleState struct {
	Rule     string        `json:"rule"`
	Severity string        `json:"severity"`
	Status   report.Status `json:"status"`
	Complete bool          `json:"complete"`
	Objects  int           `json:"objects"`
}

type assessmentRow struct {
	Rule       string          `json:"rule"`
	Severity   string          `json:"severity"`
	Status     report.Status   `json:"status"`
	Complete   bool            `json:"complete"`
	Objects    int             `json:"objects"`
	Scope      string          `json:"scope"`
	Object     string          `json:"object_key,omitempty"`
	Kind       string          `json:"object_kind,omitempty"`
	Evidence   string          `json:"evidence_ref"`
	Line       int             `json:"line,omitempty"`
	Policy     evidence.Digest `json:"policy_sha256,omitempty"`
	Definition evidence.Digest `json:"definition_sha256,omitempty"`
}

func objectKind(subject string) string {
	if subject == "device" {
		return "device"
	}
	var subj assess.Subject
	if subj.UnmarshalText([]byte(subject)) != nil {
		return "other"
	}
	// Function, deviation, port and VRF may qualify an object. Prefer the
	// most specific reviewed business entity, not an arbitrary suffix.
	parts := subj.Parts()
	for i, part := range slices.Backward(parts) {
		switch part.Kind {
		case "snmp":
			if part.Key == "communities" {
				return "snmp-community"
			}
			return "snmp"
		case "feature", "snmp-trap", "snmp-community", "slot", "account", "interface", "binding", "line",
			"aaa", "aaa-group", "peer", "server", "service", "ntp", "nac", "snmp-user", "clock", "logging",
			"device", "block", "endpoint":
			return part.Kind
		case "vrf", "port":
			if i == 0 {
				return part.Kind
			}
		}
	}
	return "other"
}

func (r *assessmentRun) assessments(ctx context.Context, v *assessmentView) ([]assessmentRow, error) {
	if len(r.current.Devices) != 1 {
		return nil, op.ErrResult
	}
	d := &r.current.Devices[0]
	ref := evidenceID(d.Source, r.Device)
	checks, err := publicChecks(r.current.Checks)
	if err != nil {
		return nil, err
	}
	rows := make([]assessmentRow, 0, len(v.states))
	for _, st := range v.states {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c, ok := checks[st.Rule]
		if !ok {
			return nil, op.ErrResult
		}
		policy, err := remediate.PolicyFingerprint(*d, []report.Check{c})
		if err != nil {
			return nil, op.ErrResult
		}
		row := assessmentRow{Rule: st.Rule, Severity: st.Severity, Complete: st.Complete, Status: st.Status, Objects: st.Objects, Scope: "rule", Evidence: ref, Policy: policy, Definition: c.Definition}
		if r.Objects && st.Objects > 0 {
			objects, _ := d.ObjectsFor(c.ID)
			for _, o := range objects {
				item := row
				item.Scope, item.Object, item.Kind = "object", objectID(r.Environment, r.Device, o.Subject), objectKind(o.Subject)
				item.Status, item.Line = o.Status, o.Line
				item.Complete = st.Complete && o.Status != report.StatusIncomplete && o.Status != report.StatusUnsupported && o.Status != report.StatusError
				rows = append(rows, item)
			}
		} else {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

type gapRow struct {
	Device      string               `json:"device_key"`
	Rule        string               `json:"rule,omitempty"`
	Object      string               `json:"object_key,omitempty"`
	Code        string               `json:"reason_code"`
	Next        string               `json:"next_step"`
	Recoverable bool                 `json:"recoverable"`
	Recovery    string               `json:"recovery"`
	Dimensions  []evidence.Dimension `json:"dimensions"`
	Evidence    string               `json:"evidence_ref,omitempty"`
}

func (v *assessmentView) gap(key, rule, obj, reason, next string) {
	v.Gaps++
	v.gaps = append(v.gaps, gapRow{Device: key, Rule: rule, Object: obj, Code: reason, Next: next})
}

func publicChecks(checks []report.Check) (map[string]report.Check, error) {
	out := make(map[string]report.Check, len(checks))
	for _, c := range checks {
		name, err := exportedRule(string(c.ID))
		if err != nil {
			return nil, err
		}
		out[name] = c
	}
	return out, nil
}

func describeGaps(rows []gapRow, d *report.Device, checks []report.Check) error {
	if len(rows) == 0 {
		return nil
	}
	byName, err := publicChecks(checks)
	if err != nil {
		return err
	}
	facets := baseline.Facets()
	for i := range rows {
		row := &rows[i]
		row.Evidence = evidenceID(d.Source, row.Device)
		row.Recovery = "manual_review"
		switch row.Code {
		case "unsupported_rule":
			row.Recovery = "platform_support_required"
		case "evidence_incomplete", "stale_evidence":
			row.Recovery = "new_evidence_required"
			row.Recoverable = true
		}
		// Imported reports may contain free-form dimensions. Limit output to
		// known facets. For object-level gaps identify the affected rule scope.
		req := byName[row.Rule].Requires
		missing := d.Coverage.Missing(req...)
		if len(missing) == 0 {
			missing = req
		}
		for _, dim := range missing {
			if slices.Contains(facets, dim) && !slices.Contains(row.Dimensions, dim) {
				row.Dimensions = append(row.Dimensions, dim)
			}
		}
		if len(row.Dimensions) == 0 {
			row.Dimensions = []evidence.Dimension{"configuration"}
		}
	}
	return nil
}
