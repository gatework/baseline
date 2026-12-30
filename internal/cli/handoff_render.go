package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/netops/v2/term"
)

func (o handoffOptions) args(cmd *cobra.Command) []string {
	args := o.nav(cmd)
	args = append(args, "--before", o.before, "--after", o.after, "--state", o.state)
	if o.batch != "" {
		args = append(args, "--collection-id", o.batch)
	}
	if o.runtime != "" {
		args = append(args, "--runtime-id", o.runtime)
	}
	if o.severity != "" {
		args = append(args, "--severity", o.severity)
	}
	return args
}

func (o handoffOptions) match(r *shiftRow) bool {
	if o.threshold > r.Rank {
		return false
	}
	switch o.state {
	case "all":
		return true
	case "policy_changed":
		return r.Transition == "policy_changed" || r.Kind == "scope" && (r.Reason == "policy_changed" || r.Reason == "scope_changed")
	case "pending":
		return r.PriorOpen && r.Verification != "config_resolved"
	case "config_resolved":
		return r.Verification == "config_resolved"
	default:
		return o.state == r.Transition
	}
}

func (s *shiftResult) page(ctx context.Context, o handoffOptions, args []string) error {
	h := sha256.New()
	enc := json.NewEncoder(h)
	if err := enc.Encode([]any{"baseline.issues.handoff.v1", args, s.Before, s.After, s.Scope, s.Counts, s.Runtime}); err != nil {
		return err
	}
	s.Rows = make([]shiftRow, 0, o.limit)
	s.Offset = o.offset
	for i := range s.all {
		if err := ctx.Err(); err != nil {
			return err
		}
		row := &s.all[i]
		if err := enc.Encode(row); err != nil {
			return err
		}
		if !o.match(row) {
			continue
		}
		if s.Total >= o.offset && len(s.Rows) < o.limit {
			s.Rows = append(s.Rows, *row)
		}
		s.Total++
	}
	s.Revision = hex.EncodeToString(h.Sum(nil))
	if o.revision != "" && o.revision != s.Revision {
		return usageError("报告、证据、清单或筛选条件已变化，请从第一页重新交接")
	}
	if o.offset > s.Total {
		return usageError("--offset 超过交接记录总数")
	}
	if n := o.offset + len(s.Rows); n < s.Total {
		s.Next = n
	}
	return nil
}

func (s *shiftResult) deliver(cmd *cobra.Command, o handoffOptions, machine bool) error {
	args := o.args(cmd)
	if err := s.page(cmd.Context(), o, args); err != nil {
		return err
	}
	if o.export != "" {
		if err := s.export(cmd.Context(), o.export); err != nil {
			return runError(fmt.Errorf("无法发布交接材料，请检查新目录与剩余空间：%w", err))
		}
	}
	var err error
	if machine {
		err = s.json(cmd, o)
	} else {
		err = s.text(cmd.OutOrStdout(), o, args)
	}
	if err != nil {
		return runError(err)
	}
	switch s.status() {
	case "partial":
		return errIncomplete
	case "findings":
		return errFindings
	default:
		return nil
	}
}

func (s *shiftResult) json(cmd *cobra.Command, o handoffOptions) error {
	actions := []map[string]any{}
	if s.Next > 0 {
		actions = append(actions, map[string]any{"operation": "baseline.issues.handoff", "reuse_source": true, "arguments": map[string]any{"offset": s.Next, "revision": s.Revision, "limit": o.limit}})
	}
	warnings := []term.Issue{}
	if s.Partial {
		warnings = append(warnings, term.Issue{Code: "incomplete_handoff"})
	}
	refs := []string{string(s.Before.Digest), string(s.After.Digest)}
	if s.Manifest != "" {
		refs = append(refs, s.Manifest)
	}
	doc := term.OperationDocument("baseline.issues.handoff", term.RequestID(cmd.Context()), map[string]any{
		"schema": "baseline.issues.handoff.v1", "status": s.status(), "result": s, "evidence": refs, "issues": warnings, "next_actions": actions,
	})
	return term.WriteOutcome(cmd.OutOrStdout(), doc)
}

func (s *shiftResult) summaryText(out *strings.Builder) {
	sc, c := s.Scope, s.Counts
	fmt.Fprintf(out, "设备范围  共同 %d　新增 %d　本次未见 %d　身份待核 %d\n", sc.Common, sc.Added, sc.Missing, sc.Unverified)
	fmt.Fprintf(out, "规则范围  新增 %d　未见 %d\n", len(sc.AddedRules), len(sc.MissingRules))
	v := sc.Coverage
	fmt.Fprintf(out, "共同设备检查项  可比 %d / %d　单侧 %d　策略变化 %d　范围变化 %d　待核 %d　停用 %d　不适用 %d　豁免 %d\n", v.Comparable, v.Total, v.Unpaired, v.PolicyChanged, v.ScopeChanged, v.Unverified, v.Disabled, v.NotApplicable, v.Waived)
	if v.Comparable == 0 {
		fmt.Fprintln(out, "没有可比的设备检查项，不能据此判定合规。")
	}
	fmt.Fprintf(out, "问题变化  新增 %d　持续 %d　后次通过 %d　豁免 %d　策略变化 %d　不可比 %d\n", c.New, c.Persistent, c.Passed, c.Waived, c.Changed, c.Incomparable)
	fmt.Fprintf(out, "交接复核  原未结 %d　配置已修复 %d　原问题待跟进 %d　业务恢复未验证\n", c.Prior, c.Resolved, c.Pending)
	fmt.Fprintf(out, "本班报告  未结 %d　两班证据提示 %d　复验与报告冲突 %d\n", c.Open, c.Gaps, c.Conflicts)
	if s.Runtime != nil {
		fmt.Fprintf(out, "运行联查  可核对 %d　缺证 %d　人工 %d　只核验批次，未执行运行联查\n", s.Runtime.Ready, s.Runtime.Blocked, s.Runtime.Manual)
	}
	if s.Partial {
		fmt.Fprintln(out, "交接不完整，请核对范围和证据。缺失、豁免或后次检查通过都不能直接销项。")
	}
}

func (s *shiftResult) text(w io.Writer, o handoffOptions, args []string) error {
	var out strings.Builder
	fmt.Fprintf(&out, "基线巡检交接  %s → %s\n", o.before, o.after)
	s.summaryText(&out)
	fmt.Fprintf(&out, "符合筛选 %d 条　本页 %d 条\n", s.Total, len(s.Rows))
	for i := range s.Rows {
		s.Rows[i].describe(&out)
	}
	for i := range s.Rows {
		r := &s.Rows[i]
		if r.Kind != "finding" {
			continue
		}
		from, historical := o.before, s.Before.Historical
		if r.Present {
			from, historical = o.after, s.After.Historical
		}
		if historical {
			fmt.Fprintln(&out, "原报告包含已变更的清单成员，请授权人员在本机按原报告和问题 ID 核对。")
			break
		}
		next := append([]string{r.Finding, "--from", from}, issueSettings(args, "")...)
		fmt.Fprintln(&out, "查看首项  "+issueCommand("show", next...))
		break
	}
	if s.Next > 0 {
		args = append(args, "--offset", strconv.Itoa(s.Next), "--revision", s.Revision, "--limit", strconv.Itoa(o.limit))
		fmt.Fprintln(&out, "下一页  "+issueCommand("handoff", args...))
	}
	if s.Manifest != "" {
		fmt.Fprintln(&out, "已导出所选范围的完整脱敏交接材料，清单 SHA256  "+s.Manifest)
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func shiftLabel(state string) string {
	switch state {
	case "new":
		return "新增"
	case "persistent":
		return "持续"
	case "observed_pass":
		return "后次通过"
	case "waived":
		return "已豁免"
	case "policy_changed":
		return "策略变化"
	case "scope":
		return "范围变化"
	case "gaps":
		return "证据提示"
	default:
		return "不可比"
	}
}

var shiftSteps = map[string]string{
	"manual_review": "人工核对业务状态", "select_runtime": "选择独立运行批次", "review_runtime_gap": "核对运行证据",
	"review_conflict": "核对本班报告与复验的观测顺序及冲突", "verify_runtime": "独立核验运行状态", "review_identity": "核对设备清单与原身份",
	"review_policy": "复核生效策略变化", "review_waiver": "核对豁免范围和期限", "review_scope": "核对检查范围和对象",
	"verify_before_evidence": "核对原报告的逐设备回执", "verify_after_evidence": "核对本班证据并选择独立新观测",
	"verify_configuration": "用独立观测复验原问题", "diagnose": "查看规则事实与排查建议", "review_platform_support": "核对平台能力",
	"select_verified_configuration": "查看已有独立配置", "review_object_coverage": "核对对象覆盖", "review_rule_coverage": "核对规则覆盖",
}

// brief is shared by the local preview and the portable Markdown summary.
// Only public rule names, opaque IDs and fixed labels belong here.
func (r *shiftRow) brief() string {
	fields := []string{shiftLabel(r.Transition)}
	for _, field := range []string{shortIssue(r.Device), r.Rule, shortIssue(r.Finding)} {
		if field != "" {
			fields = append(fields, field)
		}
	}
	if r.Severity != "" {
		fields = append(fields, severityText(r.Severity))
	}
	if r.Verification == "pending" {
		fields = append(fields, "待复验")
	} else if r.Verification != "" {
		fields = append(fields, verificationText(r.Verification))
	}
	if r.Reason != "" {
		fields = append(fields, shiftReason(r.Reason))
	}
	if r.Explanation != "" && r.Explanation != r.Reason && r.Explanation != "review_transition" {
		fields = append(fields, shiftReason(r.Explanation))
	}
	return strings.Join(append(fields, shiftSteps[r.Next]), "  ")
}

func (r *shiftRow) describe(out *strings.Builder) {
	fmt.Fprintln(out, "  "+r.brief())
	if r.Review != nil {
		r.Review.describe(out)
	}
}

func shiftReason(code string) string {
	switch code {
	case "scope_changed":
		return "设备归属或策略范围已变化"
	case "no_comparable_checks":
		return "没有可比的设备检查项"
	case "identity_unverified":
		return "清单身份待核"
	case "rule_added":
		return "本班新增规则"
	case "rule_absent":
		return "本班未检查此规则"
	case "device_added":
		return "本班新增设备"
	case "device_absent":
		return "本班未见该设备"
	case "device_unobserved":
		return "设备缺少一侧记录"
	case "object_unobserved":
		return "对象缺少一侧记录"
	case "deviation_changed":
		return "对象相同，偏差类型变化"
	case "previously_waived":
		return "原问题曾豁免"
	case "policy_changed", "missing_policy":
		return "策略变化或依据不足"
	case "not_assessed":
		return "缺少可比判定"
	case "before_after_report":
		return "复验观测早于本班报告"
	}
	side, key, ok := strings.Cut(code, "_")
	if ok && (side == "before" || side == "after") {
		label := "前班"
		if side == "after" {
			label = "本班"
		}
		if reason := issues.ClosureReason(key); reason != "证据不完整" {
			return label + reason
		}
		return label + reasonText(key)
	}
	return reasonText(code)
}
