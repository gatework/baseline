package cli

import (
	"context"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

// readyReport is an explicit request to save a NEW assessment for the
// reviewable subset. Never edit the partial archive or bless a projected copy.
func (a *app) readyReport(cmd *cobra.Command, o checkOptions) (checkResult, error) {
	var empty checkResult
	if !validReportName(o.readyFrom) || o.save == "" || o.readyFrom == o.save || len(o.checks) != 1 || o.impact || a.read.Live || o.collect || a.noSettings || a.config != "" || a.envFile != "" || a.snapshotID != "" || a.policy != "" || cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude") || cmd.Flags().Changed("topic") {
		return empty, usageError("--ready-from 需要一个原报告名、单项 --check 和新的 --save 名称，仅按原快照离线核验")
	}
	req, err := a.repairRequest(cmd.Context(), repairPlanOptions{from: o.readyFrom, group: "rule=" + o.checks[0]})
	if err != nil {
		return empty, err
	}
	batch, err := PreviewRepairs(cmd.Context(), req, req.picked)
	if err != nil {
		return empty, runError(err)
	}
	if batch.Ready == 0 {
		return empty, usageError("当前没有可独立审阅的设备")
	}
	selection, err := batch.readySelection(req.Archive.Report)
	if err != nil {
		return empty, err
	}
	sel, err := device.ParseSelection(selection.addresses, nil)
	if err != nil {
		return empty, err
	}
	// Even though --check chooses the group, replay the full original set
	// of checks. Dropping a second rule must never turn a partial into a pass.
	var ids []assess.RuleID
	for _, c := range req.Archive.Report.Checks {
		ids = append(ids, c.ID)
	}
	a.snapshotID = string(selection.snapshot)
	result, err := a.runCheck(cmd, checkOptions{}, sel, ids)
	if err != nil {
		return empty, err
	}
	result.Summary = result.Report.Summary()
	if result.partial() || result.StandardDigest != batch.Standard || len(result.Devices) != batch.Ready {
		return empty, usageError("所选范围仍缺证或正式标准已变化，请重新检查")
	}
	if err := selection.validate(cmd.Context(), result.Report); err != nil {
		return empty, err
	}
	return result, nil
}

type readySelection struct {
	addresses []string
	snapshot  evidence.Digest
	required  map[string]string
}

func (b RepairBatch) readySelection(rep report.Report) (readySelection, error) {
	s := readySelection{required: map[string]string{}}
	blocked := map[string]bool{}
	for _, row := range b.Rows {
		if row.State != "coupled" && row.State != "independent" {
			blocked[row.Device] = true
		}
	}
	for _, row := range b.Rows {
		if !blocked[row.Device] {
			for _, id := range row.Required {
				s.required[id] = row.Device
			}
		}
	}
	for _, d := range rep.Devices {
		key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
		if blocked[key] {
			continue
		}
		snap := d.Source.Snapshot
		if !snap.Valid() || s.snapshot != "" && s.snapshot != snap {
			return s, usageError("所选设备没有共同的固定配置快照，请明确选择证据后重新巡检")
		}
		s.snapshot = snap
		s.addresses = append(s.addresses, "ip="+d.Device.Mgmt.String())
	}
	if len(s.addresses) != b.Ready || len(s.required) == 0 || !s.snapshot.Valid() {
		return s, errRepairSelection
	}
	return s, nil
}

func (s readySelection) validate(ctx context.Context, r report.Report) error {
	q := issues.Query{List: func(row issues.Risk, _ report.Deviation) {
		if row.Open && s.required[row.Finding] == row.Device {
			delete(s.required, row.Finding)
		}
	}}
	for i := range r.Devices {
		d := &r.Devices[i]
		if d.Source.Snapshot != s.snapshot || !d.Source.VerifiedForClosureAt(r.GeneratedAt) || !slices.Contains(s.addresses, "ip="+d.Device.Mgmt.String()) {
			return errRepairSelection
		}
		if _, err := q.Project(ctx, r.Environment, d, r.Checks, r.GeneratedAt); err != nil {
			return err
		}
	}
	if len(s.required) != 0 {
		return usageError("原偏差未完整复现，请重新核对范围")
	}
	return nil
}
