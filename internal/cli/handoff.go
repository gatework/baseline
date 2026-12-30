package cli

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	ncli "github.com/gatework/netops/v2/cli"
)

type handoffOptions struct {
	issueOptions
	before, after, export, runtime string
}

var shiftStates = []string{"all", "new", "persistent", "observed_pass", "policy_changed", "waived", "incomparable", "config_resolved", "pending", "gaps", "scope"}

func (a *app) issueHandoffCmd() *cobra.Command {
	var o handoffOptions
	c := &cobra.Command{Use: "handoff", Short: "比较两份命名报告，交接未结问题和证据缺口", Args: cobra.NoArgs,
		Long:    "按对象比较两个班次。后次检查通过仅表示观测变化。可显式指定已有快照或采集批次复验原问题。交接全程离线，不会下发或更新原报告。",
		Example: fmt.Sprintf("  %[1]s issues reports\n  %[1]s issues handoff --before morning --after evening\n  %[1]s issues handoff --before morning --after evening --snapshot NEW --export handoff-dir", cliPrefix()),
		RunE:    func(c *cobra.Command, _ []string) error { return a.runHandoff(c, o) }}
	f := c.Flags()
	f.StringVar(&o.before, "before", "", "上一班的命名报告")
	f.StringVar(&o.after, "after", "", "本班的命名报告")
	f.StringVar(&o.batch, "collection-id", "", "使用已有批次复验上一班的问题，与 --snapshot 互斥")
	f.StringVar(&o.runtime, "runtime-id", "", "可选，与 --collection-id 配对核验 SWTele 批次，符合条件时显示本地离线联查命令")
	f.StringVar(&o.export, "export", "", "将本范围的全部脱敏交接记录导出到新目录，不受页面、状态或严重度筛选影响")
	f.StringSliceVar(&o.checks, "check", nil, "选择检查项")
	f.StringSliceVar(&o.topics, "topic", nil, "选择检查专项")
	f.StringVar(&o.state, "state", "all", "按变化或复验状态筛选（"+strings.Join(shiftStates, "、")+"）")
	f.StringVar(&o.severity, "severity", "", "最低严重度，范围及证据提示请看汇总")
	f.IntVar(&o.limit, "limit", 20, "每页 1–100 条")
	f.IntVar(&o.offset, "offset", 0, "续页位置")
	f.StringVar(&o.revision, "revision", "", "续页所需的原查询版本")
	ncli.SetChoices(f.Lookup("state"), shiftStates...)
	ncli.SetChoices(f.Lookup("severity"), "info", "low", "medium", "high", "critical")
	return c
}

func (a *app) validateShift(c *cobra.Command, o *handoffOptions) error {
	if err := a.validateIssues(c, &o.issueOptions); err != nil {
		return err
	}
	if !validReportName(o.before) || !validReportName(o.after) || o.before == o.after {
		return usageError("请使用 --before 与 --after 指定两份不同的命名报告，名称见 issues reports")
	}
	if c.Flags().Changed("runtime-id") && (!runtimePin.MatchString(o.runtime) || !runtimePin.MatchString(o.batch)) {
		return usageError("--runtime-id 必须和 --collection-id 一起提供有效批次 ID")
	}
	if o.batch != "" && a.snapshotID != "" {
		return usageError("--snapshot 和 --collection-id 只能使用一项")
	}
	if (o.state == "gaps" || o.state == "scope") && o.severity != "" {
		return usageError("证据缺口与范围变化没有严重度，请去掉 --severity")
	}
	if !slices.Contains(shiftStates, o.state) {
		return usageError("不支持的交接筛选状态，请查看 issues handoff --help")
	}
	if c.Flags().Changed("export") && (strings.TrimSpace(o.export) == "" || o.offset != 0) {
		return usageError("请在首页指定新的交接导出目录")
	}
	return nil
}

func (a *app) runHandoff(cmd *cobra.Command, o handoffOptions) error {
	if err := a.validateShift(cmd, &o); err != nil {
		return err
	}
	a.read.Offline = true
	ctx := cmd.Context()
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	dir, env, inv, err := a.snapshotInventory(ctx)
	if err != nil {
		return runError(err)
	}
	if env == "" || inv == nil {
		return usageError("请指定交接报告所属的环境和清单")
	}
	h := bootstrap.History{Environment: env, Members: inv, Snapshots: dir, DatabaseRoot: a.runtimeEnv().DatabaseTarget(env)}
	h, err = h.WithNaming(*a.resolved)
	if err != nil {
		return runError(err)
	}
	before, err := a.readShift(ctx, h, o.before, sel)
	if err != nil {
		return runError(fmt.Errorf("无法读取前一份正式报告：%w", err))
	}
	after, err := a.readShift(ctx, h, o.after, sel)
	if err != nil {
		return runError(fmt.Errorf("无法读取后一份正式报告：%w", err))
	}
	names, err := chooseShiftChecks(before, after, o.issueOptions)
	if err != nil {
		return err
	}
	result := newShift(before, after, names)
	if err := a.compareShift(ctx, o, before, after, result); err != nil {
		return err
	}
	return result.deliver(cmd, o, a.json)
}

// Keep projected facts on the first side only. Each matching second-side
// device is consumed and released before decoding the next one.
func (a *app) compareShift(ctx context.Context, o handoffOptions, before, after *shiftSource, result *shiftResult) error {
	at := a.env.Now()
	verify := a.snapshotID != "" || o.batch != ""
	original := before.meta.Report
	original.Checks = before.checks
	clocks := map[string]time.Time{}
	err := joinShifts(ctx, at, before, after, result, func(v issues.ShiftDevice, d *report.Device) {
		i, ok := after.members[v.Device]
		if !verify || !v.Identity || !ok {
			return
		}
		current := &after.sources[i]
		if !after.history.Matches(current.Device) || current.Source.Environment != after.history.Environment {
			return
		}
		if old := shiftOriginal(d, result.names); len(old.Results) != 0 {
			original.Devices = append(original.Devices, old)
			clocks[v.Device] = current.Source.CapturedAt
		}
	}, nil)
	if err != nil {
		return runError(err)
	}
	var proofs map[string]handoffProof
	if verify {
		proofs, err = a.verifyHandoff(ctx, before.history.Environment, o.batch, at, original, clocks)
		if err != nil {
			return runError(err)
		}
	}
	result.finish(proofs, verify)
	if o.runtime != "" {
		if err := a.prepareRuntime(ctx, o, before.history, at, result, proofs); err != nil {
			return runError(err)
		}
	}
	return ctx.Err()
}

// joinShifts shares the validated report traversal and per-device comparison
// between local handoff and the read-only report comparison. Only a local
// verification request retains source deviations beyond this call.
func joinShifts(ctx context.Context, at time.Time, before, after *shiftSource, result *shiftResult, retain func(issues.ShiftDevice, *report.Device), flush func(*shiftResult) error) error {
	previous := make(map[string]issues.ShiftDevice, len(before.members))
	var rows int
	err := before.project(ctx, at, func(v issues.ShiftDevice, d *report.Device) error {
		previous[v.Device] = v
		rows += v.Rows()
		if retain != nil {
			retain(v, d)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Local exports and verification need the complete set. A remote page
	// can consume each device immediately and retain only its best matches.
	if flush == nil {
		result.all = slices.Grow(result.all, rows+rows/8)
	}
	join := func(a, b issues.ShiftDevice) error {
		result.join(a, b)
		if flush != nil {
			return flush(result)
		}
		return ctx.Err()
	}
	if err := after.project(ctx, at, func(v issues.ShiftDevice, _ *report.Device) error {
		first := previous[v.Device]
		delete(previous, v.Device)
		return join(first, v)
	}); err != nil {
		return err
	}
	// Device absence has no second-side report order to bind the revision.
	for _, key := range slices.Sorted(maps.Keys(previous)) {
		if err := join(previous[key], issues.ShiftDevice{}); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Retain only original deviations needed by RecheckAt. A single-rule review
// must not keep all decoded results and unrelated port details alive.
func shiftOriginal(d *report.Device, selected map[string]string) report.Device {
	old := report.Device{Device: d.Device, Vendor: d.Vendor, Source: d.Source, Layers: d.Layers, Policy: d.Policy, EnabledBy: d.EnabledBy}
	for i := range d.Results {
		r := &d.Results[i]
		f := &r.Finding
		if r.Open() && selected[string(f.Rule)] != "" {
			old.Results = append(old.Results, report.Result{Finding: assess.Finding{
				Rule: f.Rule, Subject: f.Subject, Fields: f.Fields, Expected: f.Expected, Actual: f.Actual,
			}})
		}
	}
	return old
}
