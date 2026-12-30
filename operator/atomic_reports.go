package operator

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"strings"

	app "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/cli"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

type reportPage struct {
	Revision string             `json:"revision"`
	Invalid  int                `json:"invalid"`
	Offset   int                `json:"offset"`
	Next     int                `json:"next_offset,omitempty"`
	Total    int                `json:"total"`
	Rows     []cli.ReportHeader `json:"rows"`
}

// Catalog-local admission keeps two large report scans from competing for
// memory. Independent device questions never wait on this queue.
func reportOperations(s scope) []op.Operation {
	gate := make(chan struct{}, 1)
	list := inputSchema(s, "latest limit offset revision", "")
	compare := inputSchema(s, "before_ref after_ref device_key rule state severity limit offset revision", "before_ref after_ref")
	props, _ := compare["properties"].(fields)
	props["state"] = fields{"type": "string", "default": "all", "description": "筛选问题变化、未复验问题或缺证与范围变化，汇总保留全部匹配范围",
		"enum": []string{"all", "new", "persistent", "observed_pass", "policy_changed", "waived", "incomparable", "pending", "gaps", "scope"}}
	compare["not"] = fields{"required": []string{"state", "severity"}, "properties": fields{"state": fields{"enum": []string{"gaps", "scope"}}}}
	return []op.Operation{
		s.reportOperation(gate, op.Operation{ID: "baseline.report.list", Effect: "read", InputSchema: list, OutputSchema: op.ResultSchemaFor[reportPage](),
			Description: "列出当前环境的正式基线巡检报告和范围摘要。仅在明确要求最近两份时传 latest=true，同范围且顺序唯一才建议比较。报告生成时间不能用于销项。"}, s.reportList),
		s.reportOperation(gate, op.Operation{ID: "baseline.risk.compare", Effect: "read", InputSchema: compare, OutputSchema: op.ResultSchemaFor[cli.Comparison](),
			Description: "值班交接，按问题比较两份正式报告。before_ref 与 after_ref 来自 report.list。区分新增、持续、豁免、范围变化和缺证。observed_pass 仅是后次观测通过，销项另用 finding.recheck。"}, s.riskComparison),
	}
}

type reportQuery func(context.Context, *assessmentRun, fields) (fields, error)

func (s scope) reportOperation(gate chan struct{}, item op.Operation, query reportQuery) op.Operation {
	validate := op.InputValidator(item.InputSchema)
	item.Invoke = func(ctx context.Context, args fields) (fields, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		var in assessmentInput
		if decodeInput(args, &in) != nil || !validSelector(in.Rule) || in.Offset > 0 && in.Revision == "" {
			return nil, op.ErrArguments
		}
		if in.BeforeRef != "" && in.BeforeRef == in.AfterRef {
			return nil, term.WithIssue(op.ErrArguments, term.Issue{Code: "invalid_arguments", Field: "after_ref", Reason: "constraint"})
		}
		select {
		case gate <- struct{}{}:
			defer func() { <-gate }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		r, err := s.prepareRun(ctx, in, "reports")
		if err != nil {
			return nil, err
		}
		doc, err := query(ctx, r, args)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return doc, err
	}
	return item.WithResultVersions(1)
}

func reportResponse(id, status, notice string, result any, args fields, revision string, next int, actions []fields) (fields, error) {
	notes := []fields{}
	if notice != "" {
		notes = append(notes, fields{"code": notice})
	}
	if next > 0 {
		params := maps.Clone(args)
		if params == nil {
			params = fields{}
		}
		params["offset"], params["revision"] = next, revision
		actions = append(actions, fields{"operation": id, "arguments": params})
	}
	doc := fields{"schema": id + ".v1", "status": status, "result": result, "issues": notes, "evidence": []any{}, "next_actions": actions}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, op.ErrResult
	}
	if len(raw) > maxDocument {
		return nil, term.ErrResultLimit
	}
	return doc, nil
}

func (s scope) reportList(ctx context.Context, r *assessmentRun, args fields) (fields, error) {
	history := app.History{Environment: r.Environment, Members: r.members}
	rows, invalid, err := cli.ListReports(ctx, s.reportRoot(r), history, r.decisionTime())
	if err != nil {
		return nil, op.ErrResult
	}
	hash := sha256.New()
	if json.NewEncoder(hash).Encode([]any{"baseline/report/list/v1", r.Environment, r.Latest, invalid, rows}) != nil {
		return nil, op.ErrResult
	}
	rev := hex.EncodeToString(hash.Sum(nil))
	if r.Revision != "" && r.Revision != rev {
		return nil, op.RevisionChanged()
	}
	if r.Offset > len(rows) {
		return nil, op.ErrArguments
	}
	end := min(r.Offset+cmp.Or(r.Limit, defaultRows), len(rows))
	page := reportPage{Revision: rev, Invalid: invalid, Offset: r.Offset, Total: len(rows), Rows: rows[r.Offset:end]}
	if end < len(rows) {
		page.Next = end
	}
	status, notice := "ok", ""
	actions := []fields{}
	env := environmentArg(args)
	switch {
	case invalid > 0:
		notice = "invalid_reports"
	case len(rows) == 0:
		notice = "no_formal_reports"
	case r.Latest:
		notice = latestReportPair(rows)
	}
	if notice != "" {
		status = "partial"
	}
	if r.Latest && notice == "" && r.Offset == 0 {
		actions = append(actions, readAction("risk.compare", env, fields{"before_ref": string(rows[1].Ref), "after_ref": string(rows[0].Ref)}))
	}
	if !r.Latest {
		for _, row := range page.Rows[:min(4, len(page.Rows))] {
			actions = append(actions, readAction("findings", env, fields{"report_ref": string(row.Ref), "group_by": "rule"}))
		}
	}
	return reportResponse("baseline.report.list", status, notice, page, args, rev, page.Next, actions)
}

func latestReportPair(rows []cli.ReportHeader) string {
	switch {
	case len(rows) < 2:
		return "two_reports_required"
	case rows[0].Generated.Equal(rows[1].Generated) || len(rows) > 2 && rows[1].Generated.Equal(rows[2].Generated):
		return "ambiguous_reports"
	case rows[0].Scope != rows[1].Scope:
		return "report_scope_changed"
	default:
		return ""
	}
}

func (s scope) riskComparison(ctx context.Context, r *assessmentRun, args fields) (fields, error) {
	history := app.History{Environment: r.Environment, Members: r.members, Snapshots: r.snapshotsDir, DatabaseRoot: r.layout.DatabaseTarget(r.Environment)}
	history, err := history.WithNaming(r.cfg)
	if err != nil {
		return nil, metadataError(err)
	}
	comparison, err := cli.CompareReports(ctx, s.reportRoot(r), history, r.decisionTime(), cli.ComparisonRequest{
		Before: r.BeforeRef, After: r.AfterRef, Device: r.Device, Rule: r.Rule, State: r.State, Severity: r.Severity, Offset: r.Offset, Limit: cmp.Or(r.Limit, defaultRows),
	})
	if err != nil {
		return nil, op.ErrArguments
	}
	if r.Revision != "" && comparison.Revision != r.Revision {
		return nil, op.RevisionChanged()
	}
	notice := ""
	if comparison.Scope.Coverage.Comparable == 0 {
		notice = "no_comparable_checks"
	} else if comparison.Status == "partial" {
		notice = "incomplete_comparison"
	}
	// Shrink the window in memory. Never decode the pair again to fit the wire.
	for {
		next := comparison.Next
		actions := comparisonActions(comparison, environmentArg(args))
		doc, err := reportResponse("baseline.risk.compare", comparison.Status, notice, comparison, args, comparison.Revision, next, actions)
		if !errors.Is(err, term.ErrResultLimit) || len(comparison.Rows) <= 1 {
			return doc, err
		}
		comparison.Rows = comparison.Rows[:len(comparison.Rows)/2]
		comparison.Next = comparison.Offset + len(comparison.Rows)
	}
}

func comparisonActions(c cli.Comparison, env string) []fields {
	actions := []fields{}
	for _, row := range c.Rows {
		ref := c.After
		switch row.Kind {
		case "finding":
			if !row.Present {
				ref = c.Before
			}
			actions = append(actions, readAction("diagnose", env, fields{"device_key": row.Device, "report_ref": ref, "finding_id": row.Finding}))
			if row.PriorOpen && row.Transition == "observed_pass" {
				actions = append(actions, readAction("sources", env, fields{"device_key": row.Device, "report_ref": c.Before, "finding_id": row.Finding}))
			}
			return actions
		case "gaps":
			if strings.HasPrefix(row.Reason, "before_") {
				ref = c.Before
			}
			if row.Device != "" {
				actions = append(actions, readAction("gaps", env, fields{"device_key": row.Device, "report_ref": ref}))
				return actions
			}
		}
	}
	return actions
}
