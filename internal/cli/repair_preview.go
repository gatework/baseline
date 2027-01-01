package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

// RepairRequest is a single-device projection of a validated formal report.
// The caller supplies only the authorized inventory, settings and local stores.
type RepairRequest struct {
	History bootstrap.History
	Config  bootstrap.Config
	Archive Assessment
	Finding string
	At      time.Time
	targets remediate.Targets
	picked  []string
}

// AffectedObject never includes a raw object path or a native command.
type AffectedObject struct {
	Finding string `json:"finding_id"`
	Object  string `json:"object_key"`
	Rule    string `json:"rule"`
	Waived  bool   `json:"waived"`
}

// RepairAssessment is safe for both local inspection and the sensitive-read catalog.
// The scope digest is the pre-publication review, not an execution confirmation.
type RepairAssessment struct {
	ReportDigest   evidence.Digest    `json:"report_sha256"`
	StandardDigest evidence.Digest    `json:"standard_sha256,omitempty"`
	SourcePartial  bool               `json:"source_partial,omitempty"`
	ScopeDigest    string             `json:"scope_sha256,omitempty"`
	Device         string             `json:"device_key"`
	Object         string             `json:"object_key"`
	Rule           string             `json:"rule"`
	Finding        string             `json:"finding_id"`
	Evidence       string             `json:"evidence_ref,omitempty"`
	Policy         string             `json:"effective_policy_sha256,omitempty"`
	Requirement    report.Requirement `json:"requirement"`
	ReviewChecks   []string           `json:"review_checks"`
	Fact           *issues.Fact       `json:"fact,omitempty"`
	Change         string             `json:"change_kind"`
	Impact         string             `json:"impact"`
	State          string             `json:"state"`
	Reason         string             `json:"reason_code"`
	Related        []AffectedObject   `json:"related"`
	Required       []string           `json:"required_findings"`
	Verification   []string           `json:"verification"`
	Rollback       string             `json:"rollback"`
	Script         bool               `json:"has_review_script"`
	Qualified      bool               `json:"write_qualified"`
}

func (r *RepairAssessment) block(reason string) {
	r.State, r.Reason = "blocked", reason
	r.Qualified = false
}

// PreviewRepair only replays the exact original evidence. It never calls plan
// publication, the credential resolver or a transport.
func PreviewRepair(ctx context.Context, req RepairRequest) (RepairAssessment, error) {
	var out RepairAssessment
	if !evidence.Digest(req.Finding).Valid() || len(req.Archive.Report.Devices) != 1 {
		return out, errRepairSelection
	}
	review, err := req.prepare(ctx, []string{req.Finding}, true)
	if err != nil {
		return out, err
	}
	out, err = review.describeFinding(req.Finding)
	if err != nil || out.State == "blocked" {
		return out, err
	}
	if err := review.replay(ctx); err != nil {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		out.block("replay_unavailable")
		return out, nil
	}
	err = out.classify(review.plans[0])
	if out.SourcePartial {
		out.ScopeDigest = ""
		out.ReviewChecks = append(out.ReviewChecks, "整份报告存在缺证，本项仅可预览。请按原证据和正式策略为所选设备重新生成完整报告后再签发。")
	}
	return out, err
}

func (v *findingReview) describeFinding(id string) (RepairAssessment, error) {
	var out RepairAssessment
	original := v.details[id]
	row := original.Risk
	rule, err := bootstrap.ExportedRule(row.Rule)
	if err != nil {
		return out, err
	}
	out = RepairAssessment{
		SourcePartial: v.Archive.Partial, ReportDigest: v.Archive.Digest, StandardDigest: v.Archive.Report.StandardDigest, Device: row.Device, Object: row.Object,
		Finding: id, Rule: rule, Evidence: row.Evidence, Policy: original.Policy,
		Fact: original.Fact, Requirement: original.Requirement, Related: []AffectedObject{}, Required: []string{},
		Verification: []string{"independent_configuration", "independent_service"},
		Rollback:     "manual_review", Change: "review_standard",
	}
	out.describe(row.Code)
	if v.reason != "" {
		out.block(v.reason)
		return out, nil
	}
	return out, nil
}

func (r *RepairAssessment) describe(reason string) {
	advice := issues.Explain(r.Rule, reason)
	r.Impact, r.ReviewChecks = advice.Impact, advice.Checks
	switch r.Rule {
	case "ntp.enabled", "ntp.auth", "ntp.servers", "ntp.source":
		r.Verification[1] = "ntp_sync"
	case "logging.enabled", "logging.hosts", "logging.source":
		r.Verification[1] = "syslog_received"
	}
	switch r.Rule {
	case "ntp.enabled", "logging.enabled":
		r.Change = "enable_service"
	case "ntp.auth":
		r.Change = "review_time_authentication"
	case "ntp.servers", "logging.hosts":
		r.Change = "reconcile_endpoints"
	case "logging.source", "ntp.source":
		r.Change = "align_source_interface"
	case "clock.timezone":
		r.Change = "align_utc_offset"
		r.Verification[1] = "site_local_time"
	case "nac.ports":
		r.Change = "enforce_access"
		r.Verification[1] = "dot1x_authenticated"
	case "nac.dot1x":
		r.Change = "review_device_deployment"
	case "nac.domain", "nac.method":
		r.Change = "align_authentication_binding"
	case "iface.edge", "iface.description", "iface.vlan1":
		r.Change = "review_port_role"
	}
}

func (r *RepairAssessment) classify(plan remediate.Plan) error {
	if err := r.classifyActions(plan); err != nil || r.State != "independent" && r.State != "coupled" {
		return err
	}
	bound, err := remediate.BindReview([]remediate.Plan{plan}, r.ReportDigest, r.Required)
	if err != nil {
		if !errors.Is(err, remediate.ErrInvalid) {
			return err
		}
		r.block("scope_unverified")
		return nil
	}
	r.ScopeDigest = bound.Digest
	return nil
}

func (r *RepairAssessment) classifyActions(plan remediate.Plan) error {
	actions := plan.Devices[0].Actions
	group := remediate.RelatedActions(actions, r.Finding)
	if len(group) == 0 {
		r.block("finding_not_reproduced")
		if len(actions) == 1 && len(actions[0].Findings) == 0 {
			r.block(publicBlocker(actions[0].Reason))
		}
		return nil
	}
	if err := r.collectRelated(group); err != nil {
		return err
	}
	if r.State == "blocked" {
		return nil
	}
	r.State, r.Reason = "independent", "manual_review"
	// Preview never grants device-write authority, including for staged scripts.
	r.Script = true
	r.Rollback = "review_bound_rollback"
	for _, a := range group {
		if a.Port != "" && len(a.Stages) > 0 && !a.Targets["nac.ports"].Approved {
			r.Reason = "review_access_target"
			r.ReviewChecks = append(r.ReviewChecks, "核实推断的认证配置并审批端口准入目标，先在试点验证")
		}
		if a.PortShutdown {
			r.Verification = []string{"independent_configuration", "shutdown_preserved"}
		}
		r.Script = r.Script && len(a.Stages) > 0
		if len(a.Stages) == 0 || slices.ContainsFunc(a.Stages, func(s remediate.Stage) bool { return len(s.Rollback) == 0 }) {
			r.Rollback = "manual_review"
		}
		if a.Status == remediate.Blocked || a.Status == remediate.NotApplicable || len(a.Stages) == 0 {
			r.disposition(a)
		}
	}
	if r.State != "independent" {
		return nil
	}
	if len(r.Related) > 0 {
		r.State, r.Reason = "coupled", "confirm_related_findings"
	}
	return nil
}

func (r *RepairAssessment) collectRelated(group []remediate.Action) error {
	byID := make(map[string]AffectedObject)
	for _, a := range group {
		for _, f := range a.Findings {
			rule, err := bootstrap.ExportedRule(string(f.Rule))
			if err != nil {
				return err
			}
			obj := AffectedObject{Finding: f.Finding, Object: f.Object, Rule: rule, Waived: f.Waived}
			if prior, ok := byID[f.Finding]; ok {
				obj.Waived = obj.Waived || prior.Waived
			}
			byID[f.Finding] = obj
		}
	}
	r.Required = slices.Sorted(maps.Keys(byID))
	for _, id := range r.Required {
		if id != r.Finding {
			r.Related = append(r.Related, byID[id])
		}
		if byID[id].Waived {
			r.block("related_finding_waived")
		}
	}
	return nil
}

func publicBlocker(reason string) string {
	switch reason {
	case "operator_hold", "conflicting_repairs", "related_finding_waived", "waived",
		"finding_not_reproduced", "incomplete_evidence", "wired_deployment_unconfirmed",
		"report_policy_mismatch", "report_source_mismatch", "report_check_scope_mismatch",
		"source_model_mismatch", "backup_unavailable", "unusable_configuration", "community_identity_missing":
		return reason
	}
	return "native_review_required"
}

func (r *RepairAssessment) disposition(a remediate.Action) {
	if r.State == "blocked" {
		return
	}
	switch {
	case a.Reason == remediate.NTPActivationReview:
		r.State, r.Reason = "manual_design", remediate.NTPActivationReview
		r.ReviewChecks = append(r.ReviewChecks, "首次配置 NTP 服务器会同时启用服务，请人工联合审查 ntp.enabled 和 ntp.servers")
	case a.Reason == "site_target_unconfirmed":
		r.State, r.Reason = "needs_input", "site_target_unconfirmed"
	case a.InputRequired != "":
		r.State, r.Reason = "needs_input", a.InputRequired
	case a.ManualDesign:
		if r.State != "needs_input" {
			r.State, r.Reason = "manual_design", "native_script_unavailable"
		}
	default:
		r.block(publicBlocker(a.Reason))
	}
}

func (a *app) repairPreviewCmd() *cobra.Command {
	var o repairPlanOptions
	cmd := &cobra.Command{
		Use: "repair-preview [ID ...]", Short: "按问题或分组预览整批整改、关联对象与复验要求，不签发计划",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 || o.group != "" {
				return a.batchPreview(cmd, o, args)
			}
			o.preview = strings.ToLower(args[0])
			if err := o.validateFindings(cmd); err != nil {
				return err
			}
			req, err := a.repairRequest(cmd.Context(), o)
			if err != nil {
				return err
			}
			result, err := PreviewRepair(cmd.Context(), req)
			if err != nil {
				return runError(err)
			}
			return result.write(cmd, a.json, req.Archive.Report.Environment)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.group, "group", "", "按原报告分组选择未结偏差，如 rule=ntp.servers 或 site=LAB1")
	f.StringVar(&o.from, "from", "", "当前环境命名正式报告")
	f.StringVar(&o.report, "report", "", "本机正式报告 JSON 或分片目录")
	f.StringVar(&o.targets, "targets", "", "已批准的目标参数 JSON")
	cmd.MarkFlagsMutuallyExclusive("from", "report")
	return cmd
}

var reviewStateLabels = map[string]string{
	"independent":   "可单独审阅",
	"coupled":       "需同时确认关联问题",
	"needs_input":   "需补充获批目标参数",
	"manual_design": "需人工设计",
	"blocked":       "暂不可签发",
}

var reviewReasons = map[string]string{
	"manual_review":                 "核对目标与回退步骤后提交人工审阅",
	"confirm_related_findings":      "逐项核对同一动作影响的其他偏差",
	"incomplete_report":             "原报告或所选设备缺证，请先核对缺口",
	"observation_unverified":        "原始观测无法核验，请检查快照或采集回执",
	"replay_unavailable":            "无法重放原证据，请核对原始快照和采集批次",
	"scope_unverified":              "整改范围无法核验，请核对原始报告和所有关联问题",
	"endpoint_targets_required":     "请先在正式标准中确认服务器地址、顺序与数量",
	"authenticated_endpoint_review": "请核对 NTP 认证与目标服务器的关联",
	"access_domain_required":        "请用 --targets 指定获批的有线认证域",
	"review_access_target":          "请复核端口准入目标",
	"native_script_unavailable":     "没有适用的原生脚本",
	"native_review_required":        "请人工核对设备原生配置",
	"ntp_activation_review":         "首次配置时间源时需一并审查 NTP 服务开关",
}

func (r *RepairAssessment) write(cmd *cobra.Command, machine bool, environment string) error {
	status := "ok"
	if r.State == "blocked" || r.SourcePartial {
		status = "partial"
	}
	if machine {
		refs := []string{}
		if r.Evidence != "" {
			refs = append(refs, r.Evidence)
		}
		doc := term.OperationDocument("baseline.issues.repair_preview", term.RequestID(cmd.Context()), map[string]any{
			"schema": "baseline.issues.repair_preview.v1", "status": status, "result": r,
			"evidence": refs, "next_actions": []any{}, "issues": []any{},
		})
		if err := term.WriteOutcome(cmd.OutOrStdout(), doc); err != nil {
			return runError(err)
		}
	} else {
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "整改预览  %s  %s\n问题  %s\n处理  %s  %s\n影响  %s\n", r.Rule, r.Change, r.Finding, reviewStateLabels[r.State], cmp.Or(reviewReasons[r.Reason], repairReasons[r.Reason], r.Reason), r.Impact)
		if r.Fact != nil {
			fmt.Fprintf(out, "标准  %s  期望 %s  实际 %s\n", factText(r.Fact.Property), factText(r.Fact.Expected), factText(r.Fact.Observed))
			writeFactDetails(out, r.Fact)
		}
		for _, step := range r.ReviewChecks {
			fmt.Fprintf(out, "复核  %s\n", step)
		}
		for _, obj := range r.Related {
			fmt.Fprintf(out, "关联问题  %s  %s  已豁免 %t\n", obj.Rule, obj.Finding, obj.Waived)
		}
		if r.Rollback == "review_bound_rollback" {
			fmt.Fprintln(out, "回退  复核计划中各阶段的回退步骤")
		} else {
			fmt.Fprintln(out, "回退  需人工制定并验证回退方法")
		}
		fmt.Fprintf(out, "复验  使用新的独立配置证据核验，业务状态另验  %s\n", r.Verification[1])
		if from, _ := cmd.Flags().GetString("from"); from != "" && r.State == "manual_design" && !r.SourcePartial && len(r.Required) > 0 {
			args := append([]string{"issues", "track"}, r.Required...)
			args = append(args, "--from", from, "--ticket", "TICKET_ID", "--environment", environment)
			fmt.Fprintf(out, textFieldTrack, cliPrefix(), term.ShellCommand(args))
		} else if r.ScopeDigest != "" && validReportName(from) && !cmd.Flags().Changed("targets") && len(r.Required) > 0 {
			fmt.Fprintf(out, textSinglePlanReview, reviewedPlanCommand(environment, from, r.ScopeDigest, r.Required))
		} else if r.ScopeDigest != "" {
			fmt.Fprintf(out, "签发计划时须逐项指定以上所有 --finding-id，并核对 --scope-sha256 %s\n", r.ScopeDigest)
		}
	}
	if status == "partial" {
		return errIncomplete
	}
	return nil
}

var errRepairSelection = errors.New("请从同一正式报告中选择有效的完整问题 ID")

func (a *app) repairRequest(ctx context.Context, o repairPlanOptions) (RepairRequest, error) {
	req := RepairRequest{At: a.env.Now()}
	h, err := a.reviewHistory(ctx)
	if err != nil {
		return req, err
	}
	if h.Environment == "" || h.Members == nil {
		return req, usageError("请选择正式报告对应的 --environment")
	}
	req.History = h
	req.Config, err = a.inspectionSettings(ctx)
	if err != nil {
		return req, err
	}
	req.targets, err = repairfile.Targets(o.targets)
	if err != nil {
		return req, err
	}
	var dir, ref string
	if o.from != "" {
		dir, ref, err = a.namedReport(h.Environment, o.from)
		if err != nil {
			return req, err
		}
	}
	opts := issueOptions{from: o.from, path: o.report}
	scan := opts.scanArchive(device.Selector{}, dir, ref, h.Environment, h.Members, "")
	if o.preview != "" {
		// Resolve a prefix over the entire fixed report with the same reader
		// as issues show, retaining metadata and the selected device in one pass.
		opts.id = o.preview
		q := newIssueQuery("show", opts, req.At, nil)
		result, err := q.run(ctx, func(ctx context.Context, visit scopedIssueVisitor) (Assessment, error) {
			archive, err := scan(ctx, visit)
			req.Archive = archive
			return archive, err
		})
		if err != nil {
			return req, err
		}
		req.Finding = result.Rows[0].Finding
		req.Archive.Report.Devices = []report.Device{*q.selected}
		return req, nil
	}
	ids := make(map[string]bool, len(o.findings))
	for _, id := range o.findings {
		ids[id] = true
	}
	by, key, _ := strings.Cut(o.group, "=")
	var selected []report.Device
	archive, err := scan(ctx, func(env string, d report.Device, scope issueScope) error {
		matched := false
		q := issues.Query{List: func(row issues.Risk, _ report.Deviation) {
			if o.group != "" && row.Open && cmp.Or(issues.DeviceGroup(by, false, h.Environment, row.Device, &d), row.Rule) == key {
				req.picked = append(req.picked, row.Finding)
				matched = true
			} else {
				matched = matched || ids[row.Finding]
			}
		}}
		if _, err := q.Project(ctx, env, &d, scope.all, req.At); err != nil {
			return err
		}
		if matched {
			selected = append(selected, d)
		}
		return nil
	})
	if err != nil {
		return req, err
	}
	archive.Report.Devices = selected
	req.Archive = archive
	return req, nil
}
