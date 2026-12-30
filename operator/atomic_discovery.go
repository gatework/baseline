package operator

import (
	"context"
	"slices"
	"time"

	app "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	op "github.com/gatework/netops/v2/operator"
)

func resolveOperation(s scope) op.Operation {
	schema := inputSchema(s, "target", "target")
	validate := op.InputValidator(schema)
	item := op.Operation{ID: "baseline.device.resolve", Effect: "read", Description: "按环境内准确的资产 ID、设备名或管理地址查设备键。未命中或重名时请用户补充，不猜测。", InputSchema: schema, OutputSchema: op.ResultSchemaFor[app.Resolution]()}
	item.Invoke = func(ctx context.Context, args fields) (fields, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		var in assessmentInput
		if err := decodeInput(args, &in); err != nil {
			return nil, err
		}
		r, err := s.prepareRun(ctx, in, "device.resolve")
		if err != nil {
			return nil, err
		}
		res, err := app.ResolveDevice(ctx, r.members, in.Target)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, op.ErrArguments
		}
		status := "ok"
		actions, notes := []fields{}, []fields{}
		if res.Status == "resolved" {
			actions = append(actions, readAction("sources", in.Environment, fields{"device_key": res.DeviceKey}))
		} else {
			status = "partial"
			notes = append(notes, fields{"code": "device_" + res.Status, "required_inputs": []string{"target"}})
		}
		return fields{"schema": item.ID + ".v1", "status": status, "result": res, "issues": notes, "evidence": []any{}, "next_actions": actions}, nil
	}
	return item.WithResultVersions(1)
}

type sourceRow struct {
	app.SourceCandidate
	Purpose        string `json:"purpose"`
	RequiresChoice bool   `json:"requires_choice"`
}

func sourceChoices(rows []app.SourceCandidate, recheck bool) []sourceRow {
	choices := make([]sourceRow, 0, len(rows))
	candidates := 0
	for _, row := range rows {
		purpose := "reference_only"
		switch {
		case row.Status == "gap":
			purpose = "unavailable"
		case row.ReportRef != "":
			purpose = "report"
		case row.Eligible && recheck:
			purpose = "recheck_candidate"
		case row.Eligible:
			purpose = "assessment"
		}
		if row.Eligible || !recheck && row.Status != "gap" {
			candidates++
		}
		choices = append(choices, sourceRow{row, purpose, false})
	}
	// Preserve time ordering within each tier. Only explicit latest selects one.
	rank := func(c sourceRow) int {
		switch c.Purpose {
		case "recheck_candidate", "assessment":
			return 0
		case "report":
			return 1
		case "reference_only":
			return 2
		default:
			return 3
		}
	}
	for i := range choices {
		choices[i].RequiresChoice = candidates > 1
	}
	slices.SortStableFunc(choices, func(a, b sourceRow) int { return rank(a) - rank(b) })
	return choices
}

func sourceOperation(s scope) op.Operation {
	return query(s, "sources", "列出单台设备已有报告、快照和配置采集。明确要求最近可信证据时传 latest=true。指定 report_ref 和 finding_id 筛查复验资格。", "device_key latest report_ref finding_id", "device_key", func(ctx context.Context, r *assessmentRun, v *assessmentView) ([]sourceRow, error) {
		if _, err := r.readers.member(ctx, r.members, r.Device); err != nil {
			return nil, err
		}
		history := app.History{Environment: r.Environment, Snapshots: r.snapshotsDir, DatabaseRoot: r.layout.DatabaseTarget(r.Environment), Members: r.members}
		history, err := history.WithNaming(r.cfg)
		if err != nil {
			return nil, metadataError(err)
		}
		rows, err := r.readers.reports.DiscoverSources(ctx, s.reportRoot(r), history, r.Device, r.at)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, op.ErrResult
		}
		v.Devices = 1
		if r.ReportRef != "" {
			if err := r.filterSources(ctx, history, rows); err != nil {
				return nil, err
			}
		}
		if len(rows) == 0 {
			r.notice = "evidence_unavailable"
		} else if r.Latest && r.notice == "" {
			idx, why := latestSource(rows)
			if why != "" {
				r.notice = why
			} else {
				rows = rows[idx : idx+1]
			}
		}
		for _, row := range rows {
			if row.Status == "gap" {
				v.Gaps++
			}
		}
		return sourceChoices(rows, r.Finding != ""), nil
	})
}

// Report generation, file and batch times never take part in this choice.
func latestSource(rows []app.SourceCandidate) (int, string) {
	var newest time.Time
	winner := -1
	tied := false
	for i, c := range rows {
		if !c.Eligible || c.ObservedAt.IsZero() {
			continue
		}
		if c.ObservedAt.After(newest) {
			winner, newest, tied = i, c.ObservedAt, false
		} else if c.ObservedAt.Equal(newest) {
			tied = true
		}
	}
	switch {
	case winner < 0:
		return -1, "no_verified_observation"
	case tied:
		return -1, "ambiguous_observation"
	default:
		return winner, ""
	}
}

// Findings retain their original row schema unless grouping was requested.
func allowGroupRows(output fields) {
	result := func(out fields) fields {
		props, _ := out["properties"].(fields)
		shape, _ := props["result"].(fields)
		return shape
	}
	shape := result(output)
	grouped := result(op.ResultSchemaFor[page[issues.Group]]())
	a, _ := shape["anyOf"].([]any)
	b, _ := grouped["anyOf"].([]any)
	shape["anyOf"] = append(a, b[0])
}

func (r *assessmentRun) filterSources(ctx context.Context, history app.History, rows []app.SourceCandidate) error {
	if !slices.ContainsFunc(rows, func(c app.SourceCandidate) bool { return c.ReportRef == r.ReportRef }) {
		return op.RevisionChanged()
	}
	detail, err := r.project(ctx, "diagnose")
	if err != nil || len(detail.detail) != 1 || !detail.detail[0].Risk.Open {
		return op.ErrArguments
	}
	r.notice = history.FilterRecheckSources(rows, r.saved.Devices[0], r.at)
	if r.notice == "" && !slices.ContainsFunc(rows, func(c app.SourceCandidate) bool { return c.Eligible }) {
		r.notice = "new_observation_required"
	}
	return nil
}
