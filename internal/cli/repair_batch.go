package cli

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"
)

// RepairBatch is an inspection of an explicit selection. A scope is issued
// only when every selected device and every required action can be reviewed.
type RepairBatch struct {
	Report            evidence.Digest `json:"report_sha256"`
	Standard          evidence.Digest `json:"standard_sha256,omitempty"`
	SourceSelected    int             `json:"source_selected"`
	SourceUnavailable int             `json:"source_unavailable"`
	SourcePartial     bool            `json:"source_partial"`
	ScopeDigest       string          `json:"scope_sha256,omitempty"`
	Reason            string          `json:"reason_code,omitempty"`
	Devices           int             `json:"devices"`
	Ready             int             `json:"ready"`
	NeedsInput        int             `json:"needs_input"`
	ManualDesign      int             `json:"manual_design"`
	Blocked           int             `json:"blocked"`
	Required          []string        `json:"required_findings"`
	Rows              []RepairItem    `json:"rows"`
}

// RepairItem describes one indivisible set of actions, without native
// commands or inventory labels. Group is local to this report.
type RepairItem struct {
	Group        int      `json:"group"`
	Device       string   `json:"device_key"`
	Rule         string   `json:"rule"`
	Severity     string   `json:"severity"`
	State        string   `json:"state"`
	Reason       string   `json:"reason_code"`
	Change       string   `json:"change_kind"`
	Rollback     string   `json:"rollback"`
	Verification []string `json:"verification"`
	Required     []string `json:"required_findings"`
}

type batchBuilder struct {
	RepairBatch
	groups   map[repairGroup]int
	required map[string]bool
	plans    []remediate.Plan
	pinned   *snapshot.Set
}

type repairGroup struct {
	site, platform, target, rule, risk, state, change string
}

// PreviewRepairs replays each device separately so that one blocked member
// cannot hide the other dispositions. It does not discard blocked members.
func PreviewRepairs(ctx context.Context, req RepairRequest, ids []string) (RepairBatch, error) {
	b := batchBuilder{groups: map[repairGroup]int{}, required: map[string]bool{}}
	b.Report, b.Standard, b.SourcePartial = req.Archive.Digest, req.Archive.Report.StandardDigest, req.Archive.Partial
	b.SourceSelected = req.Archive.Report.Source.Selected
	b.SourceUnavailable = max(0, b.SourceSelected-req.Archive.Report.Source.Available)
	pending := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !evidence.Digest(id).Valid() || pending[id] {
			return RepairBatch{}, errRepairSelection
		}
		pending[id] = true
	}
	targets := maps.Clone(req.targets)
	for i := range req.Archive.Report.Devices {
		d := &req.Archive.Report.Devices[i]
		var selected []string
		q := issues.Query{List: func(row issues.Risk, _ report.Deviation) {
			if pending[row.Finding] {
				selected = append(selected, row.Finding)
				delete(pending, row.Finding)
			}
		}}
		if _, err := q.Project(ctx, req.History.Environment, d, req.Archive.Report.Checks, req.At); err != nil {
			return RepairBatch{}, err
		}
		if len(selected) == 0 {
			continue
		}
		one := req
		one.Archive.Report.Devices = []report.Device{*d}
		one.targets = nil
		if v, ok := targets[d.Device.ID]; ok {
			one.targets = remediate.Targets{d.Device.ID: v}
			delete(targets, d.Device.ID)
		}
		if err := b.addDevice(ctx, one, selected); err != nil {
			return RepairBatch{}, err
		}
	}
	if len(pending) > 0 || len(targets) > 0 || b.Devices == 0 {
		return RepairBatch{}, errRepairSelection
	}
	b.Required = slices.Sorted(maps.Keys(b.required))
	switch {
	case b.SourcePartial:
		b.Reason = "incomplete_report"
	case b.Devices != b.Ready:
		b.Reason = "review_blockers"
	default:
		plan, err := remediate.BindReview(b.plans, b.Report, b.Required)
		if err != nil {
			b.Reason = "scope_unverified"
		} else {
			b.ScopeDigest = plan.Digest
		}
	}
	return b.RepairBatch, ctx.Err()
}

func (b *batchBuilder) addDevice(ctx context.Context, req RepairRequest, ids []string) error {
	v, err := req.prepare(ctx, ids, true)
	if err != nil {
		return err
	}
	if v.reason == "" {
		if err := v.replayBound(ctx, &b.pinned); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			v.reason = "replay_unavailable"
		} else {
			b.plans = append(b.plans, v.plans[0])
		}
	}
	d := req.Archive.Report.Devices[0].Device
	// Count the device under its most restrictive action only.
	rank := 0
	for _, id := range ids {
		if b.required[id] {
			continue
		}
		r, err := v.describeFinding(id)
		if err != nil {
			return err
		}
		if v.reason == "" {
			if err := r.classifyActions(v.plans[0]); err != nil {
				return err
			}
		}
		if len(r.Required) == 0 {
			r.Required = []string{id}
		}
		for _, f := range r.Required {
			b.required[f] = true
		}
		switch r.State {
		case "blocked":
			rank = 3
		case "manual_design":
			rank = max(rank, 2)
		case "needs_input":
			rank = max(rank, 1)
		}
		severity := v.details[id].Risk.Severity
		k := repairGroup{d.Site, d.Platform, cmp.Or(r.Policy, id), r.Rule, severity, r.State, r.Change}
		if b.groups[k] == 0 {
			b.groups[k] = len(b.groups) + 1
		}
		b.Rows = append(b.Rows, RepairItem{Group: b.groups[k], Device: r.Device, Rule: r.Rule, Severity: severity, State: r.State, Reason: r.Reason, Change: r.Change, Rollback: r.Rollback, Verification: r.Verification, Required: r.Required})
	}
	b.Devices++
	switch rank {
	case 3:
		b.Blocked++
	case 2:
		b.ManualDesign++
	case 1:
		b.NeedsInput++
	default:
		b.Ready++
	}
	return nil
}

func (b RepairBatch) write(cmd *cobra.Command, asJSON bool, req RepairRequest, o repairPlanOptions) error {
	out := cmd.OutOrStdout()
	if asJSON {
		status := "ok"
		if b.ScopeDigest == "" {
			status = "partial"
		}
		doc := term.OperationDocument("baseline.issues.repair_preview", term.RequestID(cmd.Context()), map[string]any{
			"schema": "baseline.issues.repair_preview.v1", "status": status, "result": b,
			"evidence": []any{}, "issues": []any{}, "next_actions": []any{},
		})
		if err := term.WriteOutcome(out, doc); err != nil {
			return runError(err)
		}
	} else {
		fmt.Fprintf(out, "整改预览　%d 台　可审阅 %d　待决策 %d　需人工设计 %d　阻塞 %d\n", b.Devices, b.Ready, b.NeedsInput, b.ManualDesign, b.Blocked)
		labels := map[string]string{}
		for _, d := range req.Archive.Report.Devices {
			key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
			labels[key] = term.SingleLine(cmp.Or(d.Device.Name, d.Device.ID, shortIssue(key)))
		}
		if b.SourceUnavailable > 0 {
			fmt.Fprintf(out, "原报告 %d 台中有 %d 台配置不可用，未将缺证计为确定偏差。\n", b.SourceSelected, b.SourceUnavailable)
		}
		for _, row := range b.Rows {
			fmt.Fprintf(out, "第 %d 组　%s　%s　%s　关联 %d 项　%s\n", row.Group, labels[row.Device], row.Rule, reviewStateLabels[row.State], len(row.Required), cmp.Or(reviewReasons[row.Reason], repairReasons[row.Reason], row.Reason))
			if row.State == "manual_design" && !b.SourcePartial && validReportName(o.from) && o.targets == "" && len(row.Required) != 0 {
				review := issueCommand("repair-preview", row.Required[0], "--from", o.from, "--environment", req.History.Environment)
				fmt.Fprintf(out, textBatchManualReview, review)
			}
		}
		if next := b.command(o, req.History.Environment); next != "" {
			fmt.Fprintln(out, "人工确认后可运行  "+next)
		}
		if b.ScopeDigest != "" {
			fmt.Fprintf(out, "共 %d 项。仅生成审阅计划，不改变标准或设备。范围摘要 %s\n", len(b.Required), b.ScopeDigest)
		} else {
			fmt.Fprintln(out, "尚不能签发整组计划。请核对阻塞项，或明确缩小范围后使用原始证据重新检查和预览。")
		}
	}
	if b.ScopeDigest == "" {
		return errIncomplete
	}
	return nil
}

func (a *app) batchPreview(cmd *cobra.Command, o repairPlanOptions, args []string) error {
	if o.group != "" {
		by, key, _ := strings.Cut(o.group, "=")
		if len(args) != 0 || key == "" || !slices.Contains([]string{"rule", "site", "platform", "device"}, by) {
			return usageError("请用 --group rule=检查项、site=站点、platform=平台或 device=设备键，不能同时指定问题 ID")
		}
	}
	o.findings = args
	if err := o.validateFindings(cmd); err != nil {
		return err
	}
	req, err := a.repairRequest(cmd.Context(), o)
	if err != nil {
		return err
	}
	if o.group != "" {
		args = req.picked
	}
	if len(args) == 0 {
		return usageError("原报告中没有匹配的未结偏差")
	}
	batch, err := PreviewRepairs(cmd.Context(), req, args)
	if err != nil {
		return runError(err)
	}
	return batch.write(cmd, a.json, req, o)
}

// Offer a complete, quoted local command. Nothing here invokes the command.
func (b RepairBatch) command(o repairPlanOptions, env string) string {
	if !validReportName(o.from) || o.targets != "" {
		return ""
	}
	if b.ScopeDigest != "" {
		return reviewedPlanCommand(env, o.from, b.ScopeDigest, b.Required)
	}
	if rule, ok := strings.CutPrefix(o.group, "rule="); ok && b.Ready > 0 && b.SourcePartial && validReportName(o.from+"-ready") {
		return cliPrefix() + " " + term.ShellCommand([]string{"check", "--offline", "--environment", env, "--ready-from", o.from, "--check", rule, "--save", o.from + "-ready"})
	}
	return ""
}

// A plan is scoped to every finding reviewed together. Only offer a command
// when the named report alone is sufficient to reproduce that exact selection.
func reviewedPlanCommand(env, reportName, scope string, findings []string) string {
	args := []string{"change", "--plan", "--offline", "--environment", env, "--from", reportName, "--scope-sha256", scope}
	for _, id := range findings {
		args = append(args, "--finding-id", id)
	}
	return cliPrefix() + " " + term.ShellCommand(args)
}
