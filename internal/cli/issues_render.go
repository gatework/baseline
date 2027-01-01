package cli

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/netops/v2/term"
)

func (r *issueResult) write(cmd *cobra.Command, jsonMode bool, nav []string) error {
	if jsonMode {
		return r.writeJSON(cmd)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "配置基线  %s　环境 %s\n", sourceLabel(r), sanitize(cmp.Or(r.Environment, "未绑定")))
	if r.Source == "current" {
		fmt.Fprintln(&out, "本次为离线重算，后续证据或策略变化可能改变结果。")
	}
	if r.Detail != nil {
		if r.SourcePartial && r.Verification == nil && !r.ScopePartial {
			fmt.Fprintln(&out, "来源标记为不完整，本项有判定依据。退出状态沿用来源。")
		}
		renderIssueDetail(&out, r, nav)
	} else {
		renderScope(&out, r)
		if cmd.Name() == "summary" {
			renderBreakdown(&out, r, nav)
		} else if cmd.Name() == "gaps" {
			renderGapList(&out, r, nav)
		} else {
			renderIssueList(&out, r, nav)
		}
		if r.Next > 0 {
			args := slices.Clone(nav)
			if r.IncludeReference {
				args = append(args, "--include-reference")
			}
			for _, flag := range []string{"severity", "state", "limit", "group-by"} {
				if f := cmd.Flags().Lookup(flag); f != nil && f.Changed {
					args = append(args, "--"+flag, f.Value.String())
				}
			}
			args = append(args, "--offset", strconv.Itoa(r.Next), "--revision", r.Revision)
			fmt.Fprintln(&out, "下一页  "+issueCommand(cmd.Name(), args...))
		}
	}
	_, err := io.WriteString(cmd.OutOrStdout(), out.String())
	return err
}

// Keep the original open finding separate from the current disposition.
type issueReceipt struct {
	Environment  string             `json:"environment"`
	ReportName   string             `json:"report_name,omitempty"`
	ReportDigest string             `json:"report_sha256"`
	Original     issueRow           `json:"original_finding"`
	Verification *issueVerification `json:"verification"`
	Partial      bool               `json:"partial"`
}

func (r *issueResult) writeJSON(cmd *cobra.Command) error {
	refs := make([]string, 0)
	seen := map[string]bool{}
	add := func(id string) {
		if id != "" && !seen[id] {
			refs = append(refs, id)
			seen[id] = true
		}
	}
	for _, row := range r.Rows {
		add(row.Evidence)
	}
	for _, gap := range r.Gaps {
		add(gap.Evidence)
	}
	for _, g := range r.Groups {
		add(g.Evidence)
	}
	var payload any = r
	if v := r.Verification; v != nil {
		add(v.NewRef)
		payload = issueReceipt{Environment: r.Environment, ReportName: r.Name, ReportDigest: string(r.Digest), Original: r.Rows[0], Verification: v, Partial: r.ResultStatus() == "partial"}
	}
	warnings := []map[string]string{}
	if v := r.Verification; v != nil && v.Review != nil && v.Review.Window != nil {
		for _, ref := range v.Review.Window.Evidence {
			add(ref)
		}
		if v.Review.Status == "blocked" {
			warnings = append(warnings, map[string]string{"code": "runtime_evidence_unavailable", "reason": v.Review.Window.Reason})
		}
	}
	if r.ResultStatus() == "partial" {
		warnings = append(warnings, map[string]string{"code": "incomplete_assessment"})
	}
	doc := term.OperationDocument("baseline.issues."+cmd.Name(), term.RequestID(cmd.Context()), map[string]any{
		"schema": "baseline.issues." + cmd.Name() + ".v1", "status": r.ResultStatus(), "result": payload,
		"evidence": refs, "next_actions": r.nextActions(cmd), "issues": warnings,
	})
	return term.WriteOutcome(cmd.OutOrStdout(), doc)
}

func (r *issueResult) nextActions(cmd *cobra.Command) []map[string]any {
	actions := []map[string]any{}
	next := func(action string, args map[string]any) {
		actions = append(actions, map[string]any{"operation": "baseline.issues." + action, "arguments": args, "reuse_source": true})
	}
	if r.Next > 0 {
		args := map[string]any{"offset": r.Next, "revision": r.Revision}
		if r.IncludeReference {
			args["include_reference"] = true
		}
		if r.GroupBy != "" {
			args["group_by"] = r.GroupBy
		}
		next(cmd.Name(), args)
	}
	if len(r.Groups) > 0 && r.Groups[0].Finding != "" {
		next("show", map[string]any{"finding_id": r.Groups[0].Finding})
	}
	if cmd.Name() == "list" && len(r.Rows) > 0 {
		next("show", map[string]any{"finding_id": r.Rows[0].Finding})
	}
	if ((cmd.Name() == "list" || cmd.Name() == "summary") && r.Summary.Gaps > 0) || ((cmd.Name() == "list" || cmd.Name() == "gaps") && r.Summary.ReferenceOnly > 0 && !r.IncludeReference) {
		args := map[string]any{}
		if r.Summary.ReferenceOnly > 0 {
			args["include_reference"] = true
		}
		next("gaps", args)
	}
	if cmd.Name() == "show" && r.Formal && r.Rows[0].Open {
		if r.Name != "" {
			next("sources", map[string]any{"from": r.Name, "finding_id": r.Rows[0].Finding})
			next("repair_preview", map[string]any{"from": r.Name, "finding_id": r.Rows[0].Finding})
		}
	}
	return actions
}

func sourceLabel(r *issueResult) string {
	if r.Source == "current" {
		return "当前离线检查"
	}
	return "固定报告 " + sanitize(cmp.Or(r.Name, shortIssue(string(r.Digest))))
}

func shortFinding(id string, rows []issueRow) string {
	n := min(len(id), issuePrefixLen)
	for _, r := range rows {
		if r.Finding == id {
			continue
		}
		for n < len(id) && strings.HasPrefix(r.Finding, id[:n]) {
			n++
		}
	}
	return id[:n]
}

func renderIssueList(out *strings.Builder, r *issueResult, nav []string) {
	if r.Total == 0 {
		fmt.Fprintln(out, "没有符合筛选条件的偏差。")
	} else {
		for _, row := range r.Rows {
			state := "未结"
			if !row.Open {
				state = "豁免"
			}
			fmt.Fprintf(out, "%-12s  %s  %s  %s  %s\n", shortFinding(row.Finding, r.Rows), severityText(row.Severity), state, row.Name, row.Label)
			fmt.Fprintf(out, "              %s  %s", sanitize(row.Rule), reasonText(row.Code))
			if row.Line > 0 {
				fmt.Fprintf(out, "  第 %d 行", row.Line)
			}
			fmt.Fprintln(out)
		}
	}
	if len(r.Rows) > 0 {
		fmt.Fprintln(out, "查看首项  "+issueCommand("show", append([]string{r.Rows[0].Finding}, nav...)...))
	}
	renderGapLink(out, r.Summary, nav)
}

func renderGapLink(out io.Writer, counts issueCounts, nav []string) {
	if counts.ReferenceOnly > 0 {
		fmt.Fprintln(out, "查看缺证和仅供参考的设备  "+issueCommand("gaps", append(slices.Clone(nav), "--include-reference")...))
	} else if counts.Gaps > 0 {
		fmt.Fprintln(out, "查看缺证  "+issueCommand("gaps", nav...))
	}
}

func issueSettings(nav []string, env string) []string {
	var args []string
	for _, arg := range nav {
		if strings.HasPrefix(arg, "--environment=") {
			env = ""
		}
		if !strings.HasPrefix(arg, "--settings=") && !strings.HasPrefix(arg, "--no-settings=") && !strings.HasPrefix(arg, "--environment=") {
			break
		}
		args = append(args, arg)
	}
	if env != "" {
		args = append(args, "--environment", env)
	}
	return args
}

func renderIssueDetail(out *strings.Builder, r *issueResult, nav []string) {
	row := r.Rows[0]
	title := "问题"
	if r.Verification != nil {
		title = "原问题"
	}
	fmt.Fprintf(out, "%s  %s  %s　%s\n设备  %s　对象  %s\nID    %s\n", title, sanitize(row.Rule), severityText(row.Severity), reasonText(row.Code), row.Name, row.Label, row.Finding)
	if v := r.Verification; v != nil {
		fmt.Fprintf(out, "复验  %s", verificationText(v.State))
		if v.Reason != "" {
			fmt.Fprint(out, "　"+reasonText(v.Reason))
		}
		fmt.Fprintf(out, "\n原观测  %s　新观测  %s\n业务恢复  未验证\n", showTime(v.Before.ObservedAt), showTime(v.After.ObservedAt))
		renderRegistrationLinks(out, r.Environment, v)
		if v.State == "config_resolved" {
			fmt.Fprintln(out, "原问题已通过配置复验，业务恢复需查运行状态。")
			if review := v.Review; review != nil {
				if review.Status == "needs_evidence" && v.After.CollectionID != "" {
					fmt.Fprintf(out, "运行联查  %s。请在本条复验命令中增加同设备的独立 SWTele 批次 --runtime-id。\n", review.Purpose)
				} else {
					review.describe(out)
				}
			}
			renderFieldRecheck(out, r.Environment, v)
			return
		}
	} else if row.Open {
		fmt.Fprintln(out, "状态  未结")
	} else {
		fmt.Fprintln(out, "状态  已豁免")
	}
	renderEvidence(out, r)
	renderNext(out, r, nav)
}

func renderEvidence(out *strings.Builder, r *issueResult) {
	detail := r.Detail
	row := r.Rows[0]
	fmt.Fprintf(out, "\n检查目的  %s\n原判定依据  %s  严重度 %s\n", r.Advice.Purpose, sanitize(row.Rule), severityText(detail.Requirement.Severity))
	if detail.Standard.Valid() {
		fmt.Fprintf(out, "正式标准摘要  %s\n", detail.Standard)
	}
	for _, p := range detail.Requirement.Parameters {
		fmt.Fprintf(out, "  %s  %s  来源 %s", p.Name, p.Value, p.Source)
		if p.Layer > 0 {
			fmt.Fprintf(out, "  命中层 %d", p.Layer)
		}
		fmt.Fprintln(out)
	}
	if fact := detail.Fact; fact != nil {
		fmt.Fprintf(out, "可核实事实  %s　期望 %s　实际 %s\n", factText(fact.Property), factText(fact.Expected), factText(fact.Observed))
		writeFactDetails(out, fact)
	} else {
		fmt.Fprintln(out, "没有可公开的逐值对照，请按规则与证据引用在本机核实。")
	}
	if len(detail.Lines) > 0 {
		fmt.Fprint(out, "配置行  ")
		for i, line := range detail.Lines {
			if i > 0 {
				fmt.Fprint(out, "、")
			}
			fmt.Fprint(out, line)
		}
		if detail.AdditionalLines > 0 {
			fmt.Fprintf(out, "（另有 %d 行）", detail.AdditionalLines)
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "观测时间  %s　时间依据 %s\n", showTime(detail.Observed), factText(cmp.Or(r.Basis, "未知")))
	if detail.Policy != "" {
		fmt.Fprintln(out, "策略摘要  "+detail.Policy)
	}
	if row.Evidence != "" {
		fmt.Fprintln(out, "证据引用  "+row.Evidence)
	}
	if !detail.EvidenceComplete {
		fmt.Fprintln(out, "证据不完整，已确认的偏差仍需核实。")
	}
	if r.LimitReason != "" {
		fmt.Fprintln(out, "原证据限制  "+issues.ClosureReason(r.LimitReason))
	}
}

func writeFactDetails(out io.Writer, fact *issues.Fact) {
	if fact.BindingCount > 0 {
		fmt.Fprintf(out, "同一认证域问题涉及 %d 个绑定\n", fact.BindingCount)
	}
	if e := fact.Endpoint; e != nil {
		fmt.Fprintf(out, "策略端点第 %d 项　同地址观测 %d 项", e.Position, e.SameHostCount)
		switch {
		case e.SameHostCount > 1:
			fmt.Fprint(out, "　需核对各项关联关系")
		case len(e.Differences) > 0:
			names := make([]string, len(e.Differences))
			for i, name := range e.Differences {
				names[i] = factText(name)
			}
			fmt.Fprint(out, "　差异项 ", strings.Join(names, "、"))
		}
		fmt.Fprintln(out)
	}
}

func renderNext(out *strings.Builder, r *issueResult, nav []string) {
	row := r.Rows[0]
	fmt.Fprintln(out, "\n可能影响  "+r.Advice.Impact)
	for i, step := range r.Advice.Checks {
		fmt.Fprintf(out, "  %d. %s\n", i+1, step)
	}
	if !row.Open {
		return
	}
	fmt.Fprintln(out, "复验要求  "+r.Advice.Verify)
	if r.Source == "current" {
		fmt.Fprintln(out, "交接前重新巡检并保存  "+cliPrefix()+" "+term.ShellCommand(append([]string{"check", "--save", "morning"}, nav...)))
	} else if !r.Formal {
		fmt.Fprintln(out, "历史报告仅供复核。单项复验需要可核验的正式报告。")
	} else {
		settings := issueSettings(nav, r.Environment)
		if r.Name != "" {
			fmt.Fprintln(out, "预览整改范围  "+issueCommand("repair-preview", append([]string{row.Finding, "--from", r.Name}, settings...)...))
			fmt.Fprintln(out, "查找可复验证据  "+issueCommand("sources", append([]string{"--from", r.Name, "--finding-id", row.Finding}, settings...)...))
		} else {
			fmt.Fprintln(out, "查看已有快照  "+cliPrefix()+" "+term.ShellCommand(append([]string{"snapshot", "list", "--kind", "configuration"}, settings...)))
			fmt.Fprintln(out, "请使用原报告与独立的新配置快照或采集批次执行 issues recheck。")
		}

	}
}

func showTime(t time.Time) string {
	if t.IsZero() {
		return "未知"
	}
	return t.Local().Format(time.RFC3339)
}

func severityText(s string) string {
	switch s {
	case "critical":
		return "严重"
	case "high":
		return "高"
	case "medium":
		return "中"
	case "low":
		return "低"
	case "info":
		return "提示"
	default:
		return "未分级"
	}
}

func verificationText(s string) string {
	switch s {
	case "config_resolved":
		return "配置已修复"
	case "still_open":
		return "问题仍存在"
	case "waived":
		return "已豁免，未证明已修复"
	case "policy_changed":
		return "策略已变化"
	case "object_missing":
		return "原对象未见，未销项"
	case "not_applicable":
		return "当前不适用，未销项"
	default:
		return "证据不足，保留未结"
	}
}

func reasonText(code string) string {
	if label := reasonLabels[code]; label != "" {
		return label
	}
	return "配置偏差（" + sanitize(code) + "）"
}

var reasonLabels = map[string]string{
	"peer_unverified":             "缺少同批次对端的双向链路依据",
	"policy_mismatch":             "未达到生效策略要求",
	"interface_mismatch":          "接口配置不符",
	"binding_mismatch":            "认证绑定不符",
	"server_key_missing":          "服务器未配置所需密钥",
	"stale_evidence":              "观测已过期",
	"evidence_incomplete":         "缺少完整配置",
	"source_unavailable":          "缺少完整配置",
	"check_unavailable":           "缺少完整配置",
	"object_unverified":           "原对象无法核实",
	"unrecorded_scope":            "原对象无法核实",
	"ambiguous_object":            "原对象无法核实",
	"incomplete_coverage":         "规则覆盖不完整",
	"incomplete_rule":             "规则覆盖不完整",
	"unsupported_rule":            "平台未支持",
	"unsupported":                 "平台未支持",
	"required_statement_missing":  "缺少策略要求的配置",
	"forbidden_statement_present": "存在策略禁止的配置",
	"primary_missing":             "缺少主服务",
	"missing_endpoint":            "缺少策略要求的服务端",
	"unexpected_endpoint":         "存在策略外服务端",
	"insufficient_endpoints":      "服务端数量不足",
	"endpoint_order":              "服务端优先顺序不符",
	"policy_unverified":           "策略依据无法核验",
	"missing_definition":          "策略依据无法核验",
	"rule_retired":                "规则或生效参数已变化",
	"effective_policy_changed":    "规则或生效参数已变化",
	"scope_changed":               "设备站点、角色或策略标签已变化，请按当前范围重新巡检",
	"future_evidence":             "观测时间晚于本次判定",
	"same_snapshot":               "与原报告使用了同一份证据",
	"same_collection":             "与原报告使用了同一份证据",
	"source_fallback":             "复用或回退证据不能销项",
	"source_reused":               "复用或回退证据不能销项",
	"not_newer":                   "新证据时间没有晚于原观测",
	"observation_time_unverified": "无法核验逐设备观测时间或来源",
	"source_unverified":           "无法核验逐设备观测时间或来源",
	"identity_unverified":         "设备身份不一致",
	"device_mismatch":             "设备身份不一致",
	"outside_scope":               "对象已不在原适用范围",
}

// These are public names of configuration fields, never their values.
func factText(s string) string { return cmp.Or(factLabels[s], sanitize(s)) }

var factLabels = map[string]string{ //nolint:gosec // Localized field names only.
	"service": "服务开关", "enabled": "启用", "disabled": "关闭", "not_enabled": "未确认启用",
	"utc_offset": "时区偏移", "source_interface": "源接口", "endpoint_count": "服务端数量",
	"endpoint_order": "服务端顺序", "required_endpoint": "要求的服务端", "unexpected_endpoints": "额外服务端数",
	"minimum_endpoints": "最少服务端数量", "ntp_authentication": "NTP 认证",
	"forbidden_communities": "禁用的团体字数量", "writable_communities": "可写团体字数量",
	"communities_without_restricted_acl": "缺少访问限制的团体字数量", "legacy_snmp_versions": "旧版 SNMP",
	"snmp_location": "设备位置", "shared_key": "共享密钥", "primary_server": "主服务器",
	"authentication_method": "认证方法", "authentication_domain": "认证域", "port_authentication": "端口认证",
	"dot1x_enabled": "启用 802.1X", "dot1x_missing": "未配置 802.1X", "global_disabled": "全局未启用",
	"ssh_access": "SSH 访问控制", "restricted": "已限制", "not_restricted_or_invalid_acl": "未限制或访问控制列表无效",
	"local_fallback": "本地回退", "method_none": "免认证方法", "line_switch": "线路开关", "first_method": "首选认证方式",
	"remote": "远程", "not_remote": "非远程", "login_authentication": "登录认证", "not_aaa": "未启用 AAA",
	"console_authentication": "控制台认证", "inbound_telnet": "入站 Telnet", "login_password": "登录密码",
	"forbidden_account": "禁止使用的账号", "forbidden_services": "被禁止的服务", "password_storage": "密码存储",
	"account_allowlist": "账号允许列表", "edge_port": "边缘端口", "access_vlan": "接入 VLAN", "description": "接口描述",
	"missing": "缺失", "present": "存在", "absent": "不存在", "configured": "已配置", "configured_as_required": "按要求配置",
	"port": "端口", "vrf": "VRF", "source": "源接口", "mismatched": "不匹配",
	"eap": "EAP", "chap": "CHAP", "pap": "PAP",
	"missing_or_mismatched": "缺失或不匹配", "policy_match": "与策略一致", "not_compliant": "不符合策略",
	"required": "必需", "allowed": "允许", "forbidden": "禁止", "none": "无", "observation": "逐设备观测",
	"file_mtime": "文件修改时间", "batch_generated": "批次生成时间",
}

func renderBreakdown(out *strings.Builder, r *issueResult, nav []string) {
	if len(r.Groups) == 0 {
		fmt.Fprintln(out, "当前页无风险或缺证分组。")
	}
	for _, g := range r.Groups {
		key := sanitize(g.Key)
		if g.By == "device" {
			key = shortIssue(key)
		}
		level := "—"
		if g.Severity != "" {
			level = severityText(g.Severity)
		}
		fmt.Fprintf(out, "%s  %s  影响 %d 台  已评估 %d 台  未结 %d 项（%d 个对象）  豁免 %d  缺证 %d\n", key, level, g.Affected, g.Assessed, g.Open, g.Objects, g.Waived, g.Gaps)
		if g.Finding != "" {
			fmt.Fprintln(out, "  核查代表问题  "+issueCommand("show", append([]string{g.Finding}, nav...)...))
		}
	}
	renderGapLink(out, r.Summary, nav)
}
