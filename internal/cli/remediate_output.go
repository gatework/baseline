package cli

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/remediate"
)

func printRepairPlan(cmd *cobra.Command, p remediate.Plan) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "计划 %s\n", p.Digest)
	if p.ReportDigest != "" {
		fmt.Fprintf(out, "原报告摘要 %s\n", p.ReportDigest)
	}
	for i, w := range p.Waves {
		fmt.Fprintf(out, "批次 %d  %s\n", i+1, term.SingleLine(strings.Join(w, ", ")))
	}
	for _, d := range p.Devices {
		if len(d.Actions) == 0 && d.UnusedTargets == 0 {
			continue
		}
		fmt.Fprintf(out, "\n%s  %s\n", term.SingleLine(d.Device.Label()), term.SingleLine(d.Device.Vendor))
		if d.UnusedTargets > 0 {
			fmt.Fprintf(out, "  当前无匹配问题的目标 %d 个\n", d.UnusedTargets)
		}
		for _, a := range d.Actions {
			resource, reason := describeAction(a)
			fmt.Fprintf(out, "  %s  %s  %s  %s  %v\n", a.Status, term.SingleLine(fmt.Sprint(a.Rules)), resource, reason, a.Lines)
			for _, f := range a.Findings {
				fmt.Fprintf(out, "    问题  %s  对象  %s\n", term.SingleLine(f.Finding), term.SingleLine(f.Object))
			}
			for _, s := range a.Stages {
				fmt.Fprintf(out, "    %s  验证 %s\n", term.SingleLine(s.Name), term.SingleLine(s.Verify))
				for _, c := range s.Commands {
					fmt.Fprintf(out, "      %s\n", term.SingleLine(c.Display()))
				}
				for _, c := range s.Rollback {
					fmt.Fprintf(out, "      回退  %s\n", term.SingleLine(c.Display()))
				}
			}
		}
	}
}

func printRepairCapabilities(cmd *cobra.Command, rows []bootstrap.RepairCapability) {
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "平台  检查项  检查  脚本  下发  配置回读（均取决于本机证据）")
	for _, r := range rows {
		fmt.Fprintf(out, "%s  %s  %t  %t  %t  %t\n", r.Platform, term.SingleLine(string(r.Rule)), r.Audit, r.Script, r.Deploy, r.Readback)
		for _, q := range r.Qualifications {
			fmt.Fprintf(out, "  %s  %s  %s  %s\n", term.SingleLine(q.Model), term.SingleLine(q.Version), term.SingleLine(q.Stage), q.Proof)
		}
	}
}

func printDeployment(cmd *cobra.Command, r deploy.Report, environment string) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "执行 %s  计划 %s  %s  %s\n", term.SingleLine(r.Run), term.SingleLine(r.Plan), term.SingleLine(r.Operation), term.SingleLine(r.Status))
	if r.Operation == deploy.ManualRegistration && r.Status == deploy.Registered {
		args := []string{"change", "--verify", r.Run, "--environment", environment}
		fmt.Fprintf(out, "人工整改已登记，未连接设备。待人工执行并获准在线复验后核对配置、业务和持久化。运行状态请独立联查。\n在线复验  %s %s\n", cliPrefix(), term.ShellCommand(args))
		return
	}
	if r.Origin != "" {
		fmt.Fprintln(out, "原执行或登记", term.SingleLine(r.Origin))
	}
	if r.Failure != "" {
		fmt.Fprintln(out, "失败原因", term.SingleLine(string(r.Failure)))
	}
	fmt.Fprintf(out, "计划内动作  可执行 %d  人工 %d  待处理 %d  不适用 %d\n", r.Actions[remediate.Ready], r.Actions[remediate.Manual], r.Actions[remediate.Blocked], r.Actions[remediate.NotApplicable])
	for _, id := range slices.Sorted(maps.Keys(r.Devices)) {
		d := r.Devices[id]
		if d == nil {
			continue
		}
		business := fmt.Sprint(d.BusinessVerified)
		if !d.BusinessRequired {
			business = "仅核配置"
		}
		fmt.Fprintf(out, "%s  配置复验 %t  业务验证 %s  持久化 %t  %s\n", term.SingleLine(id), d.ConfigVerified, business, d.Persisted, term.SingleLine(d.Problem))
		for _, i := range slices.Sorted(maps.Keys(d.Actions)) {
			if a := d.Actions[i]; a != nil {
				fmt.Fprintf(out, "  动作 %d  %s  配置核对 %t  业务探测 %s\n", i+1, term.SingleLine(a.Status), a.ConfigVerified, term.SingleLine(a.Business))
			}
		}
		if d.SaveOnly {
			fmt.Fprintf(out, "  补保存  已请求 %t  已应答 %t\n", d.SaveAttempted, d.SaveAcknowledged)
		}
	}
	for _, w := range r.Deployment.Waves {
		for _, o := range w.Outcomes {
			fmt.Fprintf(out, "  %s  %s  %s\n", term.SingleLine(o.Device.Label()), term.SingleLine(string(o.Record.Status)), term.SingleLine(fmt.Sprint(o.Codes)))
		}
	}
	for _, reason := range r.Deployment.Denied {
		fmt.Fprintln(out, term.SingleLine(reason))
	}
	fmt.Fprintf(out, "未执行设备 %d\n", len(r.Deployment.Pending))
	for _, id := range slices.Sorted(maps.Keys(r.Devices)) {
		if r.Devices[id] == nil {
			continue
		}
		if recovery := r.Devices[id].Recovery; recovery != nil {
			fmt.Fprintf(out, "%s 可审阅的回退脚本  当前摘要 %s  恢复目标 %s\n", term.SingleLine(id), recovery.Before, recovery.Restore)
			for _, c := range recovery.Commands {
				fmt.Fprintf(out, "  %s\n", term.SingleLine(c.Text))
			}
		}
	}
}

func describeAction(a remediate.Action) (resource, reason string) {
	resource = a.Subject
	if a.Port != "" {
		resource += " " + a.Port
		if a.PortShutdown {
			resource += "（管理关闭）"
		}
	}
	return term.SingleLine(resource), term.SingleLine(cmp.Or(repairReasons[a.Reason], a.Reason))
}
