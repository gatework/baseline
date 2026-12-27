package operator

import (
	"cmp"
	"context"

	"github.com/gatework/netops/v2/cache"

	"github.com/gatework/netops/v2/failure"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// Imported configuration sets do not necessarily have a collection record.
// Provide the same device keys for both sources without manufacturing a batch.
type memberList struct {
	Environment string                      `json:"environment"`
	Module      string                      `json:"module"`
	Collection  string                      `json:"collection_id,omitempty"`
	Snapshot    string                      `json:"snapshot_id,omitempty"`
	Members     []environment.MemberSummary `json:"members"`
	Next        int                         `json:"next_offset,omitempty"`
}

func membersOperation(s scope, original op.Operation) op.Operation {
	schema := inputSchema(s, "snapshot_id collection_id limit offset", "")
	schema["oneOf"] = []any{fields{"required": []string{"snapshot_id"}}, fields{"required": []string{"collection_id"}}}
	validate := op.InputValidator(schema)
	item := op.Operation{ID: original.ID, Effect: "read", Description: "按 snapshot_id 或 collection_id 列出固定成员和设备键。", InputSchema: schema, OutputSchema: op.ResultSchemaFor[memberList]()}
	item.Invoke = func(ctx context.Context, args fields) (fields, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		var in assessmentInput
		if err := decodeInput(args, &in); err != nil {
			return nil, err
		}
		if in.Snapshot == "" {
			return original.Invoke(ctx, args)
		}
		r, err := s.prepareRun(ctx, in, "members")
		if err != nil {
			return nil, err
		}
		set, err := r.pinned(ctx)
		if err != nil || set.Manifest.Kind != "configuration" {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return fields{"schema": item.ID + ".v1", "status": "partial", "result": nil, "evidence": []string{}, "issues": []fields{{"code": "snapshot_unavailable"}}, "next_actions": []fields{}}, nil
		}
		out := memberList{Environment: r.Environment, Module: "baseline", Snapshot: in.Snapshot, Members: []environment.MemberSummary{}}
		end := min(in.Offset+cmp.Or(in.Limit, defaultRows), len(set.Manifest.Members))
		if end < len(set.Manifest.Members) {
			out.Next = end
		}
		status := "ok"
		for i, m := range set.Manifest.Members {
			if m.Status != "available" {
				status = "partial"
			}
			if i < in.Offset || i >= end {
				continue
			}
			row := environment.MemberSummary{Key: deviceKey(m.Device), DeviceID: m.Device.ID, Platform: m.Device.Platform, Source: cache.SourceStored, Observations: 1}
			if m.Status != "available" {
				row.Source = cache.SourceUnavailable
				row.Failure = failure.CodeIncomplete
				row.Observations = 0
			}
			out.Members = append(out.Members, row)
		}
		issues := []fields{}
		if status == "partial" {
			issues = append(issues, fields{"code": "missing_configuration"})
		}
		return fields{"schema": item.ID + ".v1", "status": status, "result": out, "issues": issues, "evidence": []string{in.Snapshot}, "next_actions": []fields{}}, ctx.Err()
	}
	return boundedReplay(item.WithResultVersions(1))
}
