package operator

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"

	app "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
)

// Keep the original per-finding response and its typed page for existing readers.
func withBatchPreview(s scope, single op.Operation) op.Operation {
	item := single
	item.Description = "只读预览正式报告的一项偏差、同组未结偏差或明确选区。核对整组关联项、处置条件后才可确认计划。"
	schema := inputSchema(s, "report_ref device_key finding_id group_ref rule severity limit offset revision", "report_ref")
	props, _ := schema["properties"].(fields)
	props["finding_ids"] = fields{"type": "array", "minItems": 1, "maxItems": 1000, "uniqueItems": true, "items": props["finding_id"]}
	schema["oneOf"] = []any{fields{"required": []string{"finding_id", "device_key"}}, fields{"required": []string{"finding_ids"}}, fields{"required": []string{"group_ref"}}}
	item.InputSchema = schema
	batch := op.ResultSchemaFor[repairPage]()
	out, _ := item.OutputSchema["properties"].(fields)
	result, _ := out["result"].(fields)
	shapes, _ := result["anyOf"].([]any)
	result["anyOf"] = append(shapes, resultShape(batch))
	validate := op.InputValidator(schema)
	item.Invoke = func(ctx context.Context, args fields) (fields, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		if _, ok := args["finding_id"]; ok {
			if args["finding_ids"] != nil || args["group_ref"] != nil {
				return nil, op.ErrArguments
			}
			return single.Invoke(ctx, args)
		}
		var in assessmentInput
		if decodeInput(args, &in) != nil || !in.valid("repair.batch") || in.GroupRef != "" && len(in.Findings) > 0 ||
			in.GroupRef == "" && (in.Device != "" || in.Severity != "" || in.Rule != "" || len(in.Findings) == 0) {
			return nil, op.ErrArguments
		}
		r, err := s.prepareRun(ctx, in, "repair.batch")
		if err != nil {
			return nil, err
		}
		return r.previewBatch(ctx, args)
	}
	return item
}

// The manifest is verified by loadReport before the selection can be replayed.
func (r *assessmentRun) selectRepairs(ctx context.Context, root string) error {
	ids := make(map[string]bool, len(r.Findings))
	for _, id := range r.Findings {
		ids[id] = true
	}
	var selected []report.Device
	archive, err := cli.VisitAssessment(ctx, root, r.Report, r.Environment, r.members, func(d report.Device, checks []report.Check) error {
		if r.Device != "" && deviceKey(d.Device) != r.Device || r.GroupRef != "" && !r.inGroup(&d, checks) {
			return nil
		}
		view, err := r.projectDevice(ctx, "findings", d, checks)
		if err != nil {
			return err
		}
		keep := false
		for _, row := range view.risks {
			if r.GroupRef != "" && row.Open {
				r.Findings = append(r.Findings, row.Finding)
				keep = true
			}
			if ids[row.Finding] {
				keep = true
			}
		}
		if keep {
			selected = append(selected, d)
		}
		return nil
	})
	if err != nil || len(selected) == 0 {
		return op.ErrArguments
	}
	r.saved, r.reportDigest, r.partial = archive.Report, archive.Digest, archive.Partial
	r.saved.Devices = selected
	return nil
}

type repairCount struct {
	Rule   string `json:"rule"`
	Change string `json:"change_kind"`
	Count  int    `json:"count"`
}

// Count indivisible action sets across the complete reviewed selection, not
// just the first page. Preserve first occurrence order in the fixed report.
func countRepairs(rows []cli.RepairItem) []repairCount {
	positions := map[[2]string]int{}
	out := []repairCount{}
	for _, row := range rows {
		key := [2]string{row.Rule, row.Change}
		pos, ok := positions[key]
		if !ok {
			pos = len(out)
			positions[key] = pos
			out = append(out, repairCount{Rule: row.Rule, Change: row.Change})
		}
		out[pos].Count++
	}
	return out
}

type repairPage struct {
	cli.RepairBatch
	Actions  []repairCount `json:"action_summary"`
	Revision string        `json:"revision"`
	Next     int           `json:"next_offset,omitempty"`
	Total    int           `json:"total"`
	Offset   int           `json:"offset"`
}

func (r *assessmentRun) previewBatch(ctx context.Context, args fields) (fields, error) {
	req := cli.RepairRequest{
		History: app.History{Environment: r.Environment, Members: r.members, Snapshots: r.snapshotsDir, DatabaseRoot: r.layout.DatabaseTarget(r.Environment)},
		Archive: cli.Assessment{Report: r.saved, Partial: r.partial, Digest: r.reportDigest}, Config: r.cfg, At: r.decisionTime(),
	}
	b, err := cli.PreviewRepairs(ctx, req, r.Findings)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || r.Offset > len(b.Rows) {
		return nil, op.ErrArguments
	}
	buf, err := json.Marshal(b)
	if err != nil {
		return nil, op.ErrResult
	}
	rev := string(evidence.DigestString(string(buf)))
	if r.Revision != "" && r.Revision != rev {
		return nil, op.RevisionChanged()
	}
	p := repairPage{RepairBatch: b, Actions: countRepairs(b.Rows), Revision: rev, Total: len(b.Rows), Offset: r.Offset}
	// Do not turn a truncated list into authority to plan. Keep a readable
	// paginated inventory for splitting a large group into explicit selections.
	if len(b.Required) > 750 {
		p.ScopeDigest, p.Reason, p.Required = "", "split_review_required", []string{}
	}
	length := min(cmp.Or(r.Limit, defaultRows), p.Total-r.Offset)
	for {
		p.Rows = slices.Clone(b.Rows[r.Offset : r.Offset+length])
		var next = []fields{}
		if end := r.Offset + length; end < p.Total {
			p.Next = end
			in := maps.Clone(args)
			in["offset"], in["revision"] = end, rev
			next = append(next, readAction("finding.repair_preview", "", in))
		}
		status, notes := "ok", []fields{}
		if p.ScopeDigest == "" {
			status = "partial"
			notes = append(notes, fields{"code": p.Reason})
		}
		doc := fields{"schema": "baseline.finding.repair_preview.v1", "status": status, "result": p, "issues": notes, "evidence": []any{}, "next_actions": next}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, op.ErrResult
		}
		if len(raw) <= maxDocument {
			return doc, ctx.Err()
		}
		// Large explicit selections may not fit twice. The immutable
		// revision and offset still allow continuation with the original
		// arguments. Never shorten the selection to fit a link.
		if args["finding_ids"] != nil && len(next) > 0 {
			doc["next_actions"] = []fields{}
			if data, err := json.Marshal(doc); err == nil && len(data) <= maxDocument {
				return doc, ctx.Err()
			}
		}
		if length <= 1 {
			return nil, op.ErrResult
		}
		length /= 2
	}
}
