package cli

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/term"
)

// count keeps device, rule and object denominators separate. A supported
// check can report a deviation and still have an unverified object.
func (c *issueCounts) count(d *report.Device, v issues.Projection, at time.Time) string {
	c.Devices++
	c.Open += v.Open
	c.Waived += v.Waived
	c.Checks = len(v.States)
	reason := c.Count(d, v, at, c.archived)
	if len(v.Gaps) > 0 {
		c.Gaps += len(v.Gaps)
		if c.Reasons == nil {
			c.Reasons = map[string]int{}
		}
		for _, g := range v.Gaps {
			c.Reasons[g.Code]++
		}
	}
	if reason != "" {
		if c.ReferenceReasons == nil {
			c.ReferenceReasons = map[string]int{}
		}
		c.ReferenceReasons[reason]++

	}
	return reason
}

// Reference rows follow the same device's actual gaps. They participate in
// pagination only on explicit request and never add a gap or change status.
func (q *issueQuery) appendGaps(d *report.Device, checks []report.Check, gaps []issues.Gap, reason string) {
	r := &q.result
	start := max(0, q.opt.offset-r.Total)
	r.Total += len(gaps)
	ref := q.opt.includeReference && reason != ""
	if ref {
		r.Total++
	}
	if len(r.Gaps) >= q.opt.limit {
		return
	}
	if start < len(gaps) {
		rows := gaps[start : start+min(len(gaps)-start, q.opt.limit-len(r.Gaps))]
		byName := make(map[string]report.Check, len(checks))
		for _, c := range checks {
			byName[string(c.ID)] = c
		}
		issues.DescribeGaps(rows, d, byName)
		for _, g := range rows {
			r.addGap(d, g, "gap")
		}
	}
	if ref && start <= len(gaps) && len(r.Gaps) < q.opt.limit {
		key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
		g := issues.Gap{Device: key, Code: reason, Evidence: issues.EvidenceID(d.Source, key),
			Next: "verify_original_observation", Recovery: "manual_review"}
		g.Dimensions = append(g.Dimensions, "configuration")
		r.addGap(d, g, "reference_only")
	}
}

func (r *issueResult) addGap(d *report.Device, row issues.Gap, kind string) {
	g := issueGap{Gap: row, Name: issueDeviceName(d), Kind: kind,
		RecordedAt: d.Source.CapturedAt, Basis: report.ParseTimeBasis(string(d.Source.TimeBasis))}
	if d.Source.Snapshot.Valid() {
		g.Snapshot = d.Source.Snapshot
	}
	// Only a literal address is safe as a device selector. A display name
	// can contain wildcards, commas or selector operators.
	if ip := d.Device.Mgmt; ip.IsValid() && ip.Zone() == "" {
		g.selector = "ip=" + ip.String()
	}
	r.Gaps = append(r.Gaps, g)
}

func renderScope(out *strings.Builder, r *issueResult) {
	if full := r.ReportSummary; full != nil {
		status := "检查完整"
		if full.Partial {
			status = "检查不完整"
		}
		fmt.Fprintf(out, "原报告 %d 台 / %d 项检查　未结 %d　已豁免 %d　证据缺口 %d　%s\n", full.Devices, full.Checks, full.Open, full.Waived, full.Gaps, status)
	}
	s := r.Summary
	fmt.Fprintf(out, "当前范围 %d 台 / %d 项检查　未结偏差 %d　已豁免 %d　证据缺口 %d（%d 台）\n", s.Devices, s.Checks, s.Open, s.Waived, s.Gaps, s.GapDevices)
	switch {
	case r.ScopePartial:
		fmt.Fprintln(out, "当前范围巡检不完整，缺证部分不能认定合规。")
	case r.SourcePartial:
		fmt.Fprintln(out, "来源标记为不完整，当前范围未发现证据缺口。退出状态沿用来源。")
	}
	if s.Assessed == 0 {
		fmt.Fprintf(out, "没有可计入通过率的设备检查项，不能据此认定合规。停用 %d　不适用 %d　不支持 %d　已豁免 %d\n", s.Disabled, s.NotApplicable, s.Unsupported, s.WaivedChecks)
	}
	if s.ReferenceOnly > 0 {
		fmt.Fprintf(out, "有 %d 台设备的配置仅供参考，不能直接证明修复。\n", s.ReferenceOnly)
		for _, code := range slices.Sorted(maps.Keys(s.ReferenceReasons)) {
			fmt.Fprintf(out, "  %s  %d 台\n", issues.ClosureReason(code), s.ReferenceReasons[code])
		}
	}
	fmt.Fprintf(out, "符合筛选 %d 项，本页 %d 项\n", r.Matched, r.PageCount)
}

func renderGapList(out *strings.Builder, r *issueResult, nav []string) {
	if r.Summary.Gaps == 0 {
		fmt.Fprintln(out, "当前范围没有已记录的证据缺口。")
	}
	if r.Summary.ReferenceOnly > 0 && !r.IncludeReference {
		fmt.Fprintln(out, "查看仅供参考的设备  "+issueCommand("gaps", append(slices.Clone(nav), "--include-reference")...))
	}
	for _, code := range slices.Sorted(maps.Keys(r.Summary.Reasons)) {
		fmt.Fprintf(out, "%s %d 项　", reasonText(code), r.Summary.Reasons[code])
	}
	if len(r.Summary.Reasons) > 0 {
		fmt.Fprintln(out)
	}
	settings := issueSettings(nav, r.Environment)
	seen := map[string]bool{}
	for _, g := range r.Gaps {
		hint := reasonText(g.Code)
		if g.Kind == "reference_only" {
			hint = "仅供参考，" + issues.ClosureReason(g.Code)
		}
		fmt.Fprintf(out, "%s  %s  %s  %s\n", g.Name, sanitize(cmp.Or(g.Rule, "设备配置")), shortIssue(g.Object), hint)
		fmt.Fprintf(out, "  记录时间 %s　时间依据 %s\n", showTime(g.RecordedAt), factText(cmp.Or(string(g.Basis), "未知")))
		if g.Recovery == "platform_support_required" {
			fmt.Fprintln(out, "  核对平台支持  "+cliPrefix()+" "+term.ShellCommand(append([]string{"capabilities"}, settings...)))
			continue
		}
		switch {
		case g.Kind == "reference_only":
			fmt.Fprintln(out, "  请核对原快照或采集批次的逐设备时间与来源，缺少独立观测则保持未结。")
		case g.Recovery == "new_evidence_required":
			fmt.Fprintln(out, "  核对已有配置快照，需要时联系授权人员补采。")
		default:
			fmt.Fprintln(out, "  核对原始配置、对象范围及解析覆盖。")
		}
		if g.selector == "" {
			fmt.Fprintln(out, "  缺少可用的管理地址，请先核实设备身份。")
		} else if !seen[g.Device] {
			seen[g.Device] = true
			args := append([]string{"cache", "status", "--offline", "--select", g.selector}, settings...)
			if g.Snapshot != "" {
				args = append(args, "--snapshot", string(g.Snapshot))
			}
			fmt.Fprintln(out, "  查看已有配置  "+cliPrefix()+" "+term.ShellCommand(args))
		}
	}
}
