package operator

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
)

// Only these projections cross the assistant boundary. In particular, neither
// report templates nor imported titles, names, field values or excerpt text
// are part of the wire contract.
type riskRow struct {
	Device   string `json:"device_key"`
	Rule     string `json:"rule"`
	Object   string `json:"object_key"`
	Finding  string `json:"finding_id"`
	Severity string `json:"severity"`
	Open     bool   `json:"open"`
	Code     string `json:"reason_code"`
	Line     int    `json:"line,omitempty"`
	Evidence string `json:"evidence_ref"`
	rank     assess.Severity
}

type diagnosis struct {
	Fact             *ruleFact `json:"fact,omitempty"`
	Risk             riskRow   `json:"finding"`
	Policy           string    `json:"policy_sha256,omitempty"`
	Observed         time.Time `json:"observed_at,omitzero"`
	EvidenceComplete bool      `json:"evidence_complete"`
	Lines            []int     `json:"lines"`
	AdditionalLines  int       `json:"additional_lines,omitempty"`
	ObjectKind       string    `json:"object_kind"`
}
type delta struct {
	Rule   string `json:"rule"`
	Object string `json:"object_key"`
	State  string `json:"state"`
	Reason string `json:"reason_code,omitempty"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}
type verification struct {
	Rule         string          `json:"rule"`
	Object       string          `json:"object_key"`
	Finding      string          `json:"finding_id"`
	State        string          `json:"state"`
	Reason       string          `json:"reason_code,omitempty"`
	BeforePolicy evidence.Digest `json:"before_policy,omitempty"`
	AfterPolicy  evidence.Digest `json:"after_policy,omitempty"`
	Service      string          `json:"service_recovery"`
}
type totals struct {
	Devices int `json:"devices"`
	Open    int `json:"open"`
	Waived  int `json:"waived"`
	Gaps    int `json:"gaps"`
}
type assessmentView struct {
	totals
	states []ruleState
	risks  []riskRow
	gaps   []gapRow
	detail []diagnosis
}

func objectID(env, key, object string) string {
	return string(evidence.NewHasher("baseline/object/v1").String("environment", env).String("device", key).String("subject", object).Sum())
}
func findingID(object string, rule assess.RuleID, part report.Deviation) string {
	return string(evidence.NewHasher("baseline/finding/v1").String("object", object).String("rule", string(rule)).String("deviation", part.Deviation).String("endpoint", part.Endpoint).String("binding", part.Binding).String("port", part.Port).Sum())
}
func evidenceID(src report.Source, key string) string {
	if src.BatchID != "" {
		return evidence.ObservationID(src.BatchID, key, 0)
	}
	if !src.Digest.Valid() {
		return ""
	}
	return string(evidence.NewHasher("baseline/configuration/v1").String("snapshot", string(src.Snapshot)).String("device", key).String("sha256", string(src.Digest)).Sum())
}

func reasonCode(p report.Deviation) string {
	switch p.Deviation {
	case "kind=missing":
		return "required_statement_missing"
	case "kind=unexpected":
		return "forbidden_statement_present"
	case "problem=order":
		return "endpoint_order"
	case "problem=too_few":
		return "insufficient_endpoints"
	case "deviation=local_fallback":
		return "local_fallback_missing"
	case "deviation=method_none.login":
		return "login_method_none"
	case "deviation=method_none.command":
		return "command_method_none"
	case "deviation=method_none.authorization":
		return "authorization_method_none"
	case "function=command":
		return "command_authorization"
	case "function=command accounting":
		return "command_accounting"
	case "problem=missing":
		return "missing_endpoint"
	case "problem=unexpected":
		return "unexpected_endpoint"
	case "function=login":
		return "login_method"
	case "function=authorization":
		return "authorization_method"
	case "function=accounting":
		return "accounting_method"
	}
	if strings.HasPrefix(p.Deviation, "deviation=server_key.") {
		return "server_key_missing"
	}
	if p.Binding != "" {
		return "binding_mismatch"
	}
	if p.Port != "" {
		return "interface_mismatch"
	}
	return "policy_mismatch"
}

func compareRisk(a, b riskRow) int {
	if a.rank != b.rank {
		return cmp.Compare(b.rank, a.rank)
	}
	if a.Open != b.Open {
		if a.Open {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(a.Device, b.Device), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Object, b.Object), cmp.Compare(a.Finding, b.Finding))
}

// Device, rule and deviation projections deliberately keep evidence gaps
// independent from violations. A partial rule can still expose an open risk.
type deviceView struct {
	d                              *report.Device
	key, ref, env, action, finding string
	unavailable                    bool
}

func (r *assessmentRun) project(ctx context.Context, action string) (assessmentView, error) {
	var v assessmentView
	v.Devices = len(r.current.Devices)
	rules := make(map[assess.RuleID]string, len(r.current.Checks))
	for _, c := range r.current.Checks {
		id, err := exportedRule(string(c.ID))
		if err != nil {
			return v, err
		}
		if r.Rule == "" || r.Rule == id {
			rules[c.ID] = id
		}
	}
	if len(rules) == 0 {
		return v, op.ErrArguments
	}
	for i := range r.current.Devices {
		if err := ctx.Err(); err != nil {
			return v, err
		}
		d := &r.current.Devices[i]
		key := deviceKey(d.Device)
		dv := deviceView{d: d, key: key, ref: evidenceID(d.Source, key), env: r.Environment, action: action, finding: r.Finding}
		dv.addDevice(&v, r.current.Checks, rules)
	}
	if action == "diagnose" && len(v.detail) != 1 {
		return v, op.ErrArguments
	}
	slices.SortFunc(v.risks, compareRisk)
	return v, nil
}

func (dv deviceView) addDevice(v *assessmentView, checks []report.Check, rules map[assess.RuleID]string) {
	d := dv.d
	results := make(map[assess.RuleID][]report.Result)
	for _, res := range d.Results {
		results[res.Finding.Rule] = append(results[res.Finding.Rule], res)
	}
	status := d.CheckStatuses(checks)
	dv.unavailable = d.Error != "" || d.Source.Incomplete() || dv.ref == "" || d.Source.CapturedAt.IsZero() || d.Source.CapturedAt.After(time.Now())
	if dv.unavailable {
		code := "evidence_incomplete"
		if d.Source.Stale {
			code = "stale_evidence"
		}
		v.gap(dv.key, "", "", code, "select_verified_configuration")
	}
	for _, c := range checks {
		if rule, ok := rules[c.ID]; ok {
			dv.addRule(v, c, rule, status[c.ID], results[c.ID])
		}
	}
}

func (dv deviceView) addRule(v *assessmentView, c report.Check, rule string, st report.Status, results []report.Result) {
	d := dv.d
	objects, _ := d.ObjectsFor(c.ID)
	incomplete := dv.unavailable || st == report.StatusError || st == report.StatusIncomplete || st == report.StatusUnsupported ||
		st != report.StatusDisabled && st != report.StatusNotApplicable && d.RuleIncomplete(c.ID)
	count := v.Gaps
	var lines map[string]int
	if len(results) > 0 && (dv.action == "findings" || dv.action == "diagnose") {
		lines = make(map[string]int)
	}
	for _, obj := range objects {
		if lines != nil && obj.Line > 0 {
			lines[obj.Subject] = obj.Line
		}
		if obj.Status == report.StatusIncomplete {
			incomplete = true
			v.gap(dv.key, rule, objectID(dv.env, dv.key, obj.Subject), "object_unverified", "review_object_coverage")
		}
	}
	if incomplete && !dv.unavailable && v.Gaps == count {
		code := "incomplete_coverage"
		if st == report.StatusUnsupported {
			code = "unsupported_rule"
		}
		v.gap(dv.key, rule, "", code, "review_rule_coverage")
	}
	severity := c.EffectiveSeverity(*d)
	if dv.action == "assess" {
		v.states = append(v.states, ruleState{rule, severity.String(), st, !incomplete, len(objects)})
	}
	dv.addResults(v, c, rule, results, lines, !incomplete)
}
func (dv deviceView) addResults(v *assessmentView, c report.Check, rule string, results []report.Result, lines map[string]int, complete bool) {
	d := dv.d
	severity := c.EffectiveSeverity(*d)
	for _, issue := range groupedFindings(results) {
		if issue.open {
			v.Open++
		} else {
			v.Waived++
		}
		if lines == nil {
			continue
		}
		part := issue.part
		obj := objectID(dv.env, dv.key, part.ObjectKey)
		id := findingID(obj, c.ID, part)
		if dv.finding != "" && dv.finding != id {
			continue
		}
		line := lines[part.ObjectKey]
		if line == 0 && len(issue.refs) > 0 {
			line = max(0, issue.refs[0].Line)
		}
		row := riskRow{dv.key, rule, obj, id, severity.String(), issue.open, reasonCode(part), line, dv.ref, severity}
		if dv.action == "diagnose" {
			v.detail = append(v.detail, issue.detail(row, *d, c, complete))
		} else {
			v.risks = append(v.risks, row)
		}
	}
}

func (r *assessmentRun) compare() ([]delta, error) {
	before, err := r.saved.Outcomes(r.saved.Devices[0].Source.BatchID)
	if err != nil {
		return nil, err
	}
	after, err := r.current.Outcomes(r.Batch)
	if err != nil {
		return nil, err
	}
	var out []delta
	for _, t := range assess.Compare(before, after) {
		obs := cmp.Or(t.Before, t.After)
		rule, err := exportedRule(obs.Rule)
		if err != nil {
			return nil, err
		}
		d := delta{Rule: rule, Object: objectID(r.Environment, r.Device, obs.Subject), State: t.State, Reason: t.Reason}
		if d.State == "resolved" {
			d.State = "observed_pass"
		} // Only recheck issues closure receipts.
		if t.Before != nil {
			d.Before = t.Before.Status
		}
		if t.After != nil {
			d.After = t.After.Status
		}
		out = append(out, d)
	}
	return out, nil
}

func (r *assessmentRun) recheck(ctx context.Context) ([]verification, error) {
	receipts, err := remediate.RecheckContext(ctx, r.saved.Devices[0], r.current.Devices[0], r.posture, r.saved.Checks, r.current.Checks)
	if err != nil {
		return nil, err
	}
	var out []verification
	for _, item := range receipts {
		obj := objectID(r.Environment, r.Device, item.ObjectKey)
		id := findingID(obj, item.Rule, report.Deviation{ObjectKey: item.ObjectKey, Port: item.Port, Binding: item.Binding, Endpoint: item.Endpoint, Deviation: item.Deviation})
		if r.Finding != "" && id != r.Finding {
			continue
		}
		rule, err := exportedRule(string(item.Rule))
		if err != nil {
			return nil, err
		}
		out = append(out, verification{rule, obj, id, item.State, item.Reason, item.BeforeEvidence.PolicyDigest, item.AfterEvidence.PolicyDigest, "not_verified"})
	}
	if r.Finding != "" && len(out) != 1 {
		return nil, op.ErrArguments
	}
	return out, nil
}
