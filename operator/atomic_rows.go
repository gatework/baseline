package operator

import (
	"cmp"
	"context"
	"slices"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
)

type riskRow = issues.Risk
type diagnosis struct {
	issues.Diagnosis
	Guidance issues.Guidance `json:"guidance"`
	Runtime  runtimeReview   `json:"runtime_review"`
}

type runtimeReview struct {
	issues.RuntimeReview
	Inputs []string `json:"required_inputs,omitempty"`
}

func runtimeFor(rule string) runtimeReview {
	v := runtimeReview{RuntimeReview: issues.RuntimeFor(rule)}
	if v.Operation != "" {
		v.Inputs = []string{"device_key", "configuration_id", "runtime_id"}
		if v.NeedsPort {
			v.Inputs = append(v.Inputs, "object_key")
		}
	}
	return v
}

type gapRow = issues.Gap
type ruleState = issues.RuleState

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
	Runtime      runtimeReview   `json:"runtime_review"`
}
type totals struct {
	Comparison *issues.ShiftCoverage `json:"device_rules,omitempty"`
	Coverage   *issues.Coverage      `json:"coverage,omitempty"`
	Devices    int                   `json:"devices"`
	Open       int                   `json:"open"`
	Waived     int                   `json:"waived"`
	Gaps       int                   `json:"gaps"`
}
type assessmentView struct {
	totals
	groups []issues.Group
	states []ruleState
	risks  []riskRow
	gaps   []gapRow
	detail []diagnosis
}

func (r *assessmentRun) project(ctx context.Context, action string) (assessmentView, error) {
	var v assessmentView
	at := r.decisionTime()
	v.Devices = len(r.current.Devices)
	rules := make(map[assess.RuleID]string, len(r.current.Checks))
	for _, c := range r.current.Checks {
		id, err := exportedRule(string(c.ID))
		if err != nil {
			return v, err
		}
		if (r.Rule == "" || r.Rule == id) && (r.group.rule == "" || r.group.rule == id) {
			rules[c.ID] = id
		}
	}
	if len(rules) == 0 && r.group.rule != "unattributed" {
		return v, op.ErrArguments
	}
	q := issues.Query{Names: rules, IncludeStates: true}
	switch action {
	case "findings":
		q.List = func(row issues.Risk, _ report.Deviation) {
			if r.Finding == "" || row.Finding == r.Finding {
				v.risks = append(v.risks, row)
			}
		}
	case "diagnose":
		q.Visit = func(row issues.Risk, _ report.Deviation, detail func() issues.Diagnosis) {
			if r.Finding == "" || row.Finding == r.Finding {
				d := detail()
				if r.current.StandardDigest.Valid() {
					d.Standard = r.current.StandardDigest
				}
				v.detail = append(v.detail, diagnosis{Diagnosis: d, Guidance: issues.Explain(row.Rule, row.Code), Runtime: runtimeFor(row.Rule)})
			}
		}
	}
	v.Coverage = new(issues.Coverage)
	for i := range r.current.Devices {
		p, err := q.Project(ctx, r.Environment, &r.current.Devices[i], r.current.Checks, at)
		if err != nil {
			return assessmentView{}, err
		}
		p.Gaps = r.group.filterGaps(p.Gaps)
		v.Coverage.Count(&r.current.Devices[i], p, at, r.Report != "" && r.Batch == "" && r.Snapshot == "")
		v.Open += p.Open
		v.Waived += p.Waived
		v.Gaps += len(p.Gaps)
		v.gaps = append(v.gaps, p.Gaps...)
		v.states = append(v.states, p.States...)
	}
	if action == "diagnose" && len(v.detail) != 1 {
		return v, op.ErrArguments
	}
	v.risks = r.filterRisks(v.risks)
	slices.SortFunc(v.risks, issues.CompareRisk)
	return v, nil
}

func (s groupSelection) filterGaps(rows []gapRow) []gapRow {
	if s.rule == "" {
		return rows
	}
	rule := s.rule
	if rule == "unattributed" {
		rule = ""
	}
	return slices.DeleteFunc(rows, func(g gapRow) bool { return g.Rule != rule })
}

func (r *assessmentRun) compare() ([]delta, error) {
	before, err := r.saved.OutcomesAt(r.saved.Devices[0].Source.BatchID, r.decisionTime())
	if err != nil {
		return nil, err
	}
	after, err := r.current.OutcomesAt(r.Batch, r.decisionTime())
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
		d := delta{Rule: rule, Object: issues.ObjectID(r.Environment, r.Device, obs.Subject), State: t.State, Reason: t.Reason}
		if r.saved.Devices[0].Source.Reason == "scope_changed" || r.current.Devices[0].Source.Reason == "scope_changed" {
			d.State, d.Reason = "incomparable", "scope_changed"
		} else if d.State == "resolved" {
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
	receipts, err := remediate.RecheckAt(ctx, r.saved.Devices[0], r.current.Devices[0], r.posture, r.saved.Checks, r.current.Checks, r.decisionTime())
	if err != nil {
		return nil, err
	}
	var out []verification
	for _, item := range receipts {
		obj := issues.ObjectID(r.Environment, r.Device, item.ObjectKey)
		id := issues.FindingID(obj, item.Rule, report.Deviation{ObjectKey: item.ObjectKey, Port: item.Port, Binding: item.Binding, Endpoint: item.Endpoint, Deviation: item.Deviation})
		if r.Finding != "" && id != r.Finding {
			continue
		}
		rule, err := exportedRule(string(item.Rule))
		if err != nil {
			return nil, err
		}
		out = append(out, verification{rule, obj, id, item.State, item.Reason, item.BeforeEvidence.PolicyDigest, item.AfterEvidence.PolicyDigest, "not_verified", runtimeFor(rule)})
	}
	if r.Finding != "" && len(out) != 1 {
		return nil, op.ErrArguments
	}
	return out, nil
}
