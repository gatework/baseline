package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/term"
)

type priorityGroup struct {
	first      issueRow
	count      int
	devices    int
	lastDevice string
}

func (g *priorityGroup) add(d *report.Device, r issues.Risk, part report.Deviation) {
	if g.lastDevice != r.Device {
		g.devices++
		g.lastDevice = r.Device
	}
	if g.count == 0 || issues.CompareRisk(r, g.first.Risk) < 0 {
		g.first = localIssue(d, r, part)
	}
	g.count++
}

func renderOverview(ctx context.Context, out io.Writer, rep report.Report, o checkOptions) error {
	byRule := map[string]*priorityGroup{}
	var counts issueCounts
	var unavailable, unassessed int
	for i := range rep.Devices {
		d := &rep.Devices[i]
		query := issues.Query{IncludeStates: true, List: func(r issues.Risk, part report.Deviation) {
			if !r.Open {
				return
			}
			group := byRule[r.Rule]
			if group == nil {
				group = &priorityGroup{}
				byRule[r.Rule] = group
			}
			group.add(d, r, part)
		}}
		v, err := query.Project(ctx, rep.Environment, d, rep.Checks, rep.GeneratedAt)
		if err != nil {
			return err
		}
		prior := counts.Assessed + counts.WaivedChecks
		counts.count(d, v, rep.GeneratedAt)
		if d.Error != "" || d.Health(rep.Checks).Status() == report.HealthUnavailable {
			unavailable++
			if len(v.Gaps) == 0 {
				counts.GapDevices++
			}
		} else if len(v.Gaps) == 0 && counts.Assessed+counts.WaivedChecks == prior {
			unassessed++
		}
	}
	groups := slices.SortedFunc(maps.Values(byRule), func(a, b *priorityGroup) int {
		return cmp.Or(cmp.Compare(b.first.Rank, a.first.Rank), cmp.Compare(b.devices, a.devices), cmp.Compare(a.first.Rule, b.first.Rule))
	})
	fmt.Fprintf(out, "巡检覆盖　范围 %d 台　完整检查 %d　检查不完整 %d　无法检查 %d　未评估 %d\n", counts.Devices, counts.Devices-counts.GapDevices-unassessed, counts.GapDevices-unavailable, unavailable, unassessed)
	fmt.Fprintf(out, "对象偏差　未结 %d　已豁免 %d　证据缺口 %d\n", counts.Open, counts.Waived, counts.Gaps)
	fmt.Fprintf(out, "规则覆盖　平台不支持 %d　停用 %d　不适用 %d　已豁免 %d\n", counts.Unsupported, counts.Disabled, counts.NotApplicable, counts.WaivedChecks)
	if counts.ReferenceOnly > 0 {
		fmt.Fprintf(out, "仅供复核的配置 %d 台，销项需核验独立观测。\n", counts.ReferenceOnly)
		if rep.PolicyBasis != policyTrial {
			fmt.Fprintln(out, "查看证据限制  "+issueCommand("gaps", append(slices.Clone(o.nav), "--include-reference")...))
		}
	}
	if len(groups) > 0 {
		renderGroups(out, groups, rep.Checks)
	}
	if rep.PolicyBasis == policyTrial {
		fmt.Fprintln(out, "试算结果不能用于销项。请使用正式策略重新检查。")
		return nil
	}
	if o.save == "" {
		fmt.Fprintln(out, "未固定本次结果，下次查询将重新评估。")
		if rep.Environment != "" {
			fmt.Fprintln(out, "固定巡检  "+cliPrefix()+" "+term.ShellCommand(append([]string{"check", "--save", "morning"}, o.nav...)))
		}
	}
	if len(groups) > 0 {
		fmt.Fprintln(out, "查看首项  "+issueCommand("show", append([]string{groups[0].first.Finding}, o.nav...)...))
		if o.save == "" {
			fmt.Fprintln(out, "查看未结  "+issueCommand("list", o.nav...))
		}
	}
	renderGapLink(out, counts, o.nav)
	return nil
}

// Keep one representative per rule so a single noisy device cannot consume
// the front page. Additional objects remain accessible by the stable ID.
func renderGroups(out io.Writer, groups []*priorityGroup, checks []report.Check) {
	titles := make(map[string]string, len(checks))
	for _, c := range checks {
		titles[string(c.ID)] = sanitize(c.Title)
	}
	fmt.Fprintf(out, "\n优先处理（按严重级、影响设备数，显示 %d / %d 个检查项）\n", min(len(groups), 5), len(groups))
	for _, g := range groups[:min(len(groups), 5)] {
		row := g.first
		fmt.Fprintf(out, "  %s  %s  %s　%d 台 / %d 项\n", severityText(row.Severity), titles[row.Rule], sanitize(row.Rule), g.devices, g.count)
		fmt.Fprintf(out, "      %s　%s　%s\n", row.Name, strings.TrimSpace(row.Label), shortIssue(row.Finding))
	}
}
