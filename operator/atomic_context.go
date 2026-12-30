package operator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	op "github.com/gatework/netops/v2/operator"
)

// An assessment spans several tools, while revision is specific to one
// ordering and filter. Recompute from the effective policy and applied
// decisions on every read. No report, credentials or decisions are cached.
func (r *assessmentRun) assessmentBinding(ctx context.Context) (string, error) {
	if len(r.current.Devices) != 1 {
		return "", op.ErrResult
	}
	d := &r.current.Devices[0]
	ports, known := d.ObjectsFor("nac.ports")
	h := sha256.New()
	enc := json.NewEncoder(h)
	if enc.Encode([]any{"baseline/assessment/v1", r.Environment, r.Device, r.Rule, r.Snapshot, r.Batch,
		issues.EvidenceID(d.Source, r.Device), d.Source.CapturedAt, d.Source.TimeBasis, r.policyDigest,
		d.Source.Digest, d.Source.Status, d.Source.Stale, d.Source.Origin, d.Source.Cached, d.Source.Identity,
		d.Source.Incomplete(), d.Source.VerifiedForClosureAt(r.decisionTime()), d.Error, d.Coverage,
		d.Device.Site, d.Device.Role, d.Device.Labels, d.Rules, d.Objects, d.PeerCollections, known, ports}) != nil {
		return "", op.ErrResult
	}
	for i := range d.Results {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		row := &d.Results[i]
		if enc.Encode([]any{row.Finding.Rule, row.Deviations(), row.Waiver}) != nil {
			return "", op.ErrResult
		}
	}
	return hex.EncodeToString(h.Sum(nil)), ctx.Err()
}

func (r *assessmentRun) restartAssessment(id string, args fields) fields {
	in := fields{"device_key": r.Device}
	for _, key := range []string{"snapshot_id", "collection_id", "rule"} {
		if v, ok := args[key]; ok {
			in[key] = v
		}
	}
	return fields{"schema": id + ".v1", "status": "partial", "result": nil,
		"issues":   []fields{{"code": "assessment_changed", "field": "assessment_ref"}},
		"evidence": []evidenceLink{}, "next_actions": []fields{readAction("assess", environmentArg(args), in)}}
}

func describeInputs(schema, props fields) {
	for key, v := range props {
		prop, _ := v.(fields)
		hint := inputHint(key)
		if hint != "" {
			prop["description"] = hint
		}
	}
	if props["revision"] != nil && props["offset"] != nil {
		schema["if"] = fields{"required": []string{"offset"}, "properties": fields{"offset": fields{"minimum": 1}}}
		schema["then"] = fields{"required": []string{"revision"}}
	}
}

func (r *assessmentRun) filterRisks(rows []riskRow) []riskRow {
	if r.Severity == "" && (r.State == "" || r.State == "all") {
		return rows
	}
	minRank, _ := assess.ParseSeverity(r.Severity)
	out := rows[:0]
	for _, row := range rows {
		if row.Rank < minRank || r.State == "open" && !row.Open || r.State == "waived" && row.Open {
			continue
		}
		out = append(out, row)
	}
	clear(rows[len(out):])
	return out
}

// Comparison coverage includes unchanged passes. An empty transitions page
// cannot distinguish an uneventful check from a lack of eligible evidence.
func (r *assessmentRun) compareCoverage(ctx context.Context) (*issues.ShiftCoverage, error) {
	observe := func(rep report.Report) (issues.ShiftDevice, error) {
		if len(rep.Devices) != 1 {
			return issues.ShiftDevice{}, op.ErrResult
		}
		d := &rep.Devices[0]
		side, err := issues.ObserveShift(ctx, r.Environment, d, rep.Checks, r.decisionTime(), deviceKey(d.Device) == r.Device)
		side.ScopeChanged = d.Source.Reason == "scope_changed"
		return side, err
	}
	a, err := observe(r.saved)
	if err != nil {
		return nil, err
	}
	b, err := observe(r.current)
	if err != nil {
		return nil, err
	}
	coverage := new(issues.ShiftCoverage)
	coverage.Observe(a, b, func(string, string) {})
	return coverage, ctx.Err()
}

func inputHint(key string) string {
	switch key {
	case "environment":
		return "环境名"
	case "device_key":
		return "device.resolve 或 members 返回的设备键"
	case "finding_id":
		return "findings 的问题键，沿用同一设备与来源"
	case "rule":
		return "rules 返回的规则 ID"
	case "revision":
		return "上一页 revision，条件保持不变"
	case "offset":
		return "上页 next_offset"
	case "patrol_ref":
		return "原巡检对象引用，与该行设备、规则及批次或对应正式报告一起使用"
	case "report_ref":
		return "report.list 或 sources 返回的正式报告引用"
	case "group_ref":
		return "同一报告、设备与规则筛选的分组引用"
	case "assessment_ref":
		return "上一项动态评估引用，保留原规则和来源"
	case "collection_id":
		return "固定配置批次，与快照互斥"
	case "snapshot_id":
		return "固定快照，与配置批次互斥"
	case "before_ref":
		return "前一份正式报告引用"
	case "after_ref":
		return "后一份正式报告引用"
	case "view":
		return "compact 共享公共引用，默认每页 10 行"
	case "severity":
		return "最低严重度。total 为筛选后的行数，summary 和 status 描述筛选前的范围"
	case "state":
		return "问题状态。total 为筛选后的行数，summary 和 status 描述筛选前的范围"
	case "latest":
		return "仅在用户明确要求最近记录时使用"
	case "objects":
		return "展开有观测的对象"
	case "topic":
		return "规则专项"
	case "platform":
		return "规则适用平台"
	case "group_by":
		return "对全部匹配结果分组"
	}

	return ""
}
