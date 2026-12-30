package operator

import (
	"context"
	"slices"

	app "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
)

type standardRow struct {
	Rule        string             `json:"rule"`
	Standard    evidence.Digest    `json:"standard_sha256,omitempty"`
	Basis       string             `json:"basis"`
	Requirement report.Requirement `json:"requirement"`
}

func governanceOperations(s scope) []op.Operation {
	return []op.Operation{
		query(s, "standard.explain",
			"按设备和规则解释生效要求与参数来源。report_ref 查看历史标准，否则对指定批次或快照使用当前标准。",
			"report_ref device_key collection_id snapshot_id rule assessment_ref", "device_key rule", explainStandard),
		withBatchPreview(s, query(s, "finding.repair_preview",
			"预览正式报告中一项未结偏差的整改目标、必选关联范围、阻塞与复验条件。不保存计划、不连接设备。",
			"report_ref device_key finding_id", "report_ref device_key finding_id", repairPreview)),
	}
}

func explainStandard(ctx context.Context, r *assessmentRun, _ *assessmentView) ([]standardRow, error) {
	if len(r.current.Devices) != 1 {
		return nil, op.ErrArguments
	}
	for _, c := range r.current.Checks {
		name, err := exportedRule(string(c.ID))
		if err != nil {
			return nil, op.ErrResult
		}
		if name != r.Rule {
			continue
		}
		row := standardRow{Rule: name, Basis: "current", Requirement: c.Requirement(r.current.Devices[0])}
		if r.ReportRef != "" {
			row.Basis = "recorded"
		}
		if r.current.StandardDigest.Valid() {
			row.Standard = r.current.StandardDigest
		}
		return []standardRow{row}, ctx.Err()
	}
	return nil, op.ErrArguments
}

func repairPreview(ctx context.Context, r *assessmentRun, _ *assessmentView) ([]cli.RepairAssessment, error) {
	history := app.History{Environment: r.Environment, Members: r.members, Snapshots: r.snapshotsDir,
		DatabaseRoot: r.layout.DatabaseTarget(r.Environment)}
	archive := cli.Assessment{Report: r.saved, Partial: r.partial, Digest: r.reportDigest}
	result, err := cli.PreviewRepair(ctx, cli.RepairRequest{
		History: history, Config: r.cfg, Archive: archive, Finding: r.Finding, At: r.decisionTime(),
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, op.ErrArguments
	}
	if result.Device != r.Device || result.Finding != r.Finding {
		return nil, op.ErrResult
	}
	if result.State == "blocked" {
		r.notice = "repair_blocked"
	}
	return []cli.RepairAssessment{result}, nil
}

// Recompute the exact observation binding before selecting deviations. One
// failed list can have several missing endpoints, so preserve all matches.
func (r *assessmentRun) narrowPatrol(v *assessmentView) error {
	if len(r.current.Devices) != 1 {
		return op.ErrArguments
	}
	d := &r.current.Devices[0]
	batch := d.Source.BatchID
	if batch == "" || r.Batch != "" && r.Batch != batch {
		return op.ErrArguments
	}
	rows, err := r.current.OutcomesAt(batch, r.decisionTime())
	if err != nil {
		return op.ErrResult
	}
	var object string
	for _, o := range rows {
		rule, err := exportedRule(o.Rule)
		if err != nil {
			return op.ErrResult
		}
		if o.DeviceKey != r.Device || rule != r.Rule || o.Status != "fail" {
			continue
		}
		if report.PatrolRef(r.Environment, batch, o) == r.PatrolRef {
			if object != "" {
				return op.ErrArguments
			}
			object = report.ObjectID(r.Environment, r.Device, o.Subject)
		}
	}
	v.risks = slices.DeleteFunc(v.risks, func(row riskRow) bool { return object == "" || row.Object != object || !row.Open })
	v.Open, v.Waived = len(v.risks), 0
	if v.Open == 0 {
		r.notice = "patrol_unmatched"
	}
	return nil
}
