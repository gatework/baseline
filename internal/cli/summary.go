package cli

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/report"
)

func renderSummary(out io.Writer, rep report.Report, s report.Summary, o checkOptions) error {
	renderDeviceTotals(out, rep, s)
	renderHealth(out, rep, s, o)
	if w := s.Wired; w != nil {
		fmt.Fprintf(out, textWiredStates, w.Configured, w.GlobalOnly, w.InterfacesOnly, w.Off, w.Unknown, w.NotApplicable, w.Unavailable)
		fmt.Fprintf(out, textWiredReady, w.ReadyDevices, w.ReadyPorts)
	}
	renderPortSummary(out, rep.Devices)
	fmt.Fprintf(out, "未豁免问题 %d 项　已豁免 %d 项\n", s.OpenFindings, s.WaivedFindings)
	expired := map[string]bool{}
	for _, d := range rep.Devices {
		for _, w := range d.ExpiredWaivers {
			expired[w] = true
		}
	}
	if len(expired) > 0 {
		fmt.Fprintf(out, "过期豁免 %s\n", sanitize(strings.Join(slices.Sorted(maps.Keys(expired)), ", ")))
	}
	if o.details {
		if err := renderDetails(out, rep, o.limit); err != nil {
			return err
		}
	} else if err := renderPriorities(out, rep); err != nil {
		return err
	}
	renderFailures(out, rep, o.details)
	renderRuleErrors(out, rep, o.details)
	if !o.details && (len(rep.Devices) > 1 || s.OpenFindings > 0) {
		var hints []string
		if len(rep.Devices) > 1 {
			hints = append(hints, "按设备 --select 管理IP")
		}
		if len(o.topics)+len(o.checks) == 0 {
			hints = append(hints, "按专项 --topic snmp")
		}
		hints = append(hints, "展开明细 --details")
		if o.excel == "" {
			hints = append(hints, "导出 --export 报告.xlsx")
		}
		fmt.Fprintln(out, "\n"+strings.Join(hints, "　"))
	}
	return nil
}

func renderDeviceTotals(out io.Writer, rep report.Report, s report.Summary) {
	if len(rep.Devices) == 1 {
		d := rep.Devices[0]
		fmt.Fprintf(out, "设备 %s　%s\n", sanitize(d.Device.Label()), d.Health(rep.Checks).Status())
		var identity []string
		for _, field := range []struct{ label, value string }{{"站点", d.Device.Site}, {"角色", d.Device.Role}, {"平台", cmp.Or(d.Vendor, d.Device.Vendor)}} {
			if field.value != "" {
				identity = append(identity, field.label+" "+sanitize(field.value))
			}
		}
		if len(identity) > 0 {
			fmt.Fprintln(out, strings.Join(identity, "　"))
		}
	} else {
		fmt.Fprintf(out, "设备 %d 台　合规 %d　不合规 %d　无法检查 %d", len(rep.Devices), s.Compliant, s.Noncompliant, s.Unavailable)
		for _, extra := range []struct {
			name  string
			count int
		}{
			{"检查不完整", s.Incomplete}, {"已豁免", s.WaivedDevices}, {"未评估", s.Unassessed},
		} {
			if extra.count > 0 {
				fmt.Fprintf(out, "　%s %d", extra.name, extra.count)
			}
		}
		fmt.Fprintln(out)
	}
}

func renderHealth(out io.Writer, rep report.Report, s report.Summary, o checkOptions) {
	scope := fmt.Sprintf("%d 个检查项", len(rep.Checks))
	if names := append(slices.Clone(o.topics), o.checks...); len(names) > 0 {
		scope += " · " + sanitize(strings.Join(names, ", "))
	}
	if s.PassRate == nil {
		fmt.Fprintf(out, "检查项通过率 暂无评分（%s，通过和未通过均为 0）\n", scope)
	} else {
		fmt.Fprintf(out, "检查项通过率 %.1f%%（通过 %d / 可判定 %d，%s）\n", *s.PassRate*100, s.Checks.Passed, s.Checks.Passed+s.Checks.Failed, scope)
	}
	if s.PassRate == nil || len(rep.Devices) == 1 {
		var excluded []string
		for _, group := range []struct {
			label string
			count int
		}{
			{"已豁免", s.Checks.Waived}, {"策略停用", s.Checks.Disabled}, {"不支持", s.Checks.Unsupported}, {"不适用", s.Checks.NotApplicable}, {"证据不足", s.Checks.MissingEvidence},
		} {
			if group.count > 0 {
				excluded = append(excluded, fmt.Sprintf("%s %d", group.label, group.count))
			}
		}
		if len(excluded) > 0 {
			fmt.Fprintln(out, "未计分检查项　"+strings.Join(excluded, "，"))
		}
	}
	if s.Checks.MissingEvidence > 0 {
		fmt.Fprintf(out, "证据不足 %d 项设备检查\n", s.Checks.MissingEvidence)
	}
	if s.Checks.PartialFailures > 0 {
		fmt.Fprintf(out, "另有 %d 项已确认违规，仍待补齐证据\n", s.Checks.PartialFailures)
	}
	var partialFailures int
	for _, d := range rep.Devices {
		if d.Verification.Compliance == report.Noncompliant && !d.Verification.Complete {
			partialFailures++
		}
	}
	if partialFailures > 0 {
		fmt.Fprintf(out, "已确认不合规且检查不完整的设备 %d 台\n", partialFailures)
	}
}

func renderPriorities(out io.Writer, rep report.Report) error {
	items := rep.Priorities()
	if len(items) == 0 {
		return nil
	}
	const limit = 5
	fmt.Fprintf(out, "\n优先处理（按严重级、影响设备数，显示 %d / %d 个检查项）\n", min(len(items), limit), len(items))
	t := term.NewTable("最高严重级", "设备数", "问题数", "检查内容", "检查项 ID")
	for _, p := range items[:min(len(items), limit)] {
		t.Add(p.Severity.String(), strconv.Itoa(p.Devices), strconv.Itoa(p.Findings), p.Check.Title, string(p.Check.ID))
	}
	_, err := t.Render(out, 0)
	return err
}

func renderDetails(out io.Writer, rep report.Report, limit int) error {
	fmt.Fprintln(out)
	t := term.NewTable("检查项 ID", "默认严重级", "未通过", "豁免", "通过", "不支持", "停用", "不适用", "检查不完整", "错误", "检查内容")
	for _, s := range rep.ByCheck() {
		row := []string{string(s.Check.ID), s.Check.Severity.String()}
		for _, status := range report.Statuses() {
			row = append(row, strconv.Itoa(s.Counts[status]))
		}
		t.Add(append(row, s.Check.Title)...)
	}
	if _, err := t.Render(out, 0); err != nil {
		return err
	}
	type entry struct {
		label string
		f     assess.Finding
	}
	var open []entry
	for _, d := range rep.Devices {
		for _, r := range d.Results {
			if r.Open() {
				open = append(open, entry{d.Device.Label(), r.Finding})
			}
		}
	}
	if len(open) == 0 {
		return nil
	}
	slices.SortStableFunc(open, func(x, y entry) int { return cmp.Compare(y.f.Severity, x.f.Severity) })
	n := len(open)
	if limit > 0 {
		n = min(limit, n)
	}
	fmt.Fprintf(out, "\n未豁免问题（显示 %d / %d）\n", n, len(open))
	t = term.NewTable("严重级", "检查项 ID", "设备", "检查对象", "配置行", "问题说明")
	for _, e := range open[:n] {
		var lines []string
		for _, ref := range e.f.Evidence {
			if ref.Line > 0 {
				lines = append(lines, strconv.Itoa(ref.Line))
			}
		}
		t.Add(e.f.Severity.String(), string(e.f.Rule), e.label, subjectTail(e.f.Subject), cmp.Or(strings.Join(lines, ","), "-"), findingDetail(e.f))
	}
	if _, err := t.Render(out, 0); err != nil {
		return err
	}
	if n < len(open) {
		fmt.Fprintf(out, "另有 %d 项。用 --limit 0 展开或 --export 报告.xlsx 导出。\n", len(open)-n)
	}
	return nil
}

func renderFailures(out io.Writer, rep report.Report, details bool) {
	failed := rep.Failed()
	if len(failed) == 0 {
		return
	}
	names := term.Chinese()
	maps.Copy(names, sourceMessages)
	if len(rep.Devices) == 1 {
		fmt.Fprintf(out, "无法检查原因　%s\n", sanitize(names.Text(failed[0].FailureReason())))
		return
	}
	if details {
		fmt.Fprintln(out, "\n无法检查的设备")
		for _, d := range failed {
			fmt.Fprintf(out, "  %s　%s\n", sanitize(d.Device.Label()), sanitize(names.Text(d.FailureReason())))
		}
		return
	}
	groups := make(map[string]int)
	for _, d := range failed {
		groups[d.FailureReason()]++
	}
	codes := slices.SortedFunc(maps.Keys(groups), func(x, y string) int { return cmp.Or(cmp.Compare(groups[y], groups[x]), cmp.Compare(x, y)) })
	reasons := make([]string, 0, len(codes))
	for _, code := range codes {
		reasons = append(reasons, fmt.Sprintf("%s %d 台", sanitize(names.Text(code)), groups[code]))
	}
	fmt.Fprintln(out, "无法检查原因　"+strings.Join(reasons, "，"))
}

func renderRuleErrors(out io.Writer, rep report.Report, details bool) {
	count := 0
	for _, d := range rep.Devices {
		for _, rule := range d.Rules {
			if rule.State != assess.RuleFailed {
				continue
			}
			count++
			if details || len(rep.Devices) == 1 {
				label := ""
				if len(rep.Devices) > 1 {
					label = sanitize(d.Device.Label()) + "　"
				}
				fmt.Fprintf(out, "规则执行失败　%s%s　%s\n", label, sanitize(string(rule.Rule)), sanitize(sourceMessages.Text(string(rule.Reason))))
			}
		}
	}
	if count > 0 && !details && len(rep.Devices) > 1 {
		fmt.Fprintf(out, "规则执行错误 %d 项设备检查，使用 --details 查看\n", count)
	}
}
