package operator

import (
	"cmp"
	"context"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/failure"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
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
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return fields{"schema": item.ID + ".v1", "status": "partial", "result": nil, "evidence": []string{}, "issues": []fields{{"code": "snapshot_unavailable"}}, "next_actions": []fields{}}, nil
		}
		out, issues, err := r.snapshotMembers(ctx, set)
		if err != nil {
			return nil, err
		}
		status := "ok"
		if len(issues) > 0 {
			status = "partial"
		}
		return fields{
			"schema": item.ID + ".v1", "status": status, "result": out, "issues": issues,
			"evidence": []string{in.Snapshot}, "next_actions": []fields{},
		}, ctx.Err()
	}
	return boundedReplay(item.WithResultVersions(1))
}

// Membership is a metadata-only read. For runtime imports the manifest
// cannot tell whether a device has a valid running configuration. Only an
// authorized assessment opens the selected command body.
func (r *assessmentRun) snapshotMembers(ctx context.Context, set *snapshot.Set) (memberList, []fields, error) {
	out := memberList{
		Environment: r.Environment, Module: "baseline", Snapshot: r.Snapshot,
		Members: []environment.MemberSummary{},
	}
	members := set.Manifest.Members
	if r.Offset < 0 || r.Limit < 0 || r.Offset > len(members) {
		return out, nil, op.ErrArguments
	}
	end := r.Offset + min(cmp.Or(r.Limit, defaultRows), len(members)-r.Offset)
	if end < len(members) {
		out.Next = end
	}
	runtime := set.Manifest.Kind == "runtime"
	issues := []fields{}
	if runtime {
		issues = append(issues, fields{"code": "configuration_not_checked"})
	} else {
		for i := range members {
			if members[i].Status != "available" {
				issues = append(issues, fields{"code": "missing_configuration"})
				break
			}
		}
	}
	for _, m := range members[r.Offset:end] {
		if err := ctx.Err(); err != nil {
			return memberList{}, nil, err
		}
		row := environment.MemberSummary{
			Key: deviceKey(m.Device), DeviceID: m.Device.ID, Platform: m.Device.Platform,
			Source: report.SnapshotOrigin(m.Source),
		}
		switch {
		case runtime && m.Status == "partial":
			row.Failure = failure.CodeIncomplete
		case m.Status != "available":
			row.Failure = failure.CodeIncomplete
			row.Source = cache.SourceUnavailable
		case !runtime:
			row.Observations = 1
		}
		out.Members = append(out.Members, row)
	}
	return out, issues, ctx.Err()
}
