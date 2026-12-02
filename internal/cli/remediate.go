package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	nboot "github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func (a *app) remediationEnv() nboot.Env {
	return nboot.Env{App: bootstrap.Name, Home: a.env.Home, Environ: a.env.Environ}
}

func (a *app) remediationState() string {
	if base := a.remediationEnv().DataDir(); base != "" {
		return filepath.Join(base, "remediation")
	}
	return ""
}

func (a *app) remediateCmd() *cobra.Command {
	group := &cobra.Command{Use: "remediate", Short: "生成、审阅、执行与复验配置修复计划"}
	group.AddCommand(a.repairPlan(), a.repairRecheck(), a.repairShow(), a.repairRun(false), a.repairRun(true), a.repairCapabilities())
	return group
}

func (a *app) repairCapabilities() *cobra.Command {
	return &cobra.Command{Use: "capabilities", Short: "查看各平台逐项检查、脚本、下发和配置回读能力", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		c, err := loadCatalog(cmd.Context(), a)
		if err != nil {
			return err
		}
		rows := bootstrap.RepairCapabilities(c.Metas())
		if a.json {
			return writeResult(cmd, rows)
		}
		printRepairCapabilities(cmd, rows)
		return nil
	}}
}

type repairPlanOptions struct {
	report, targets, output string
	scope                   checkOptions
}

func (a *app) repairPlan() *cobra.Command {
	var o repairPlanOptions
	cmd := &cobra.Command{Use: "plan", Short: "从备份、检查报告和生效策略生成修复计划", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return a.buildRepairPlan(cmd, o) }}
	f := cmd.Flags()
	f.StringVar(&o.report, "report", "", "本次范围对应的检查报告 JSON，省略时重新检查")
	f.StringVar(&o.targets, "targets", "", "按设备 ID 和检查项提供的修复目标 JSON")
	f.StringVarP(&o.output, "out", "o", "", "保存计划的目录")
	f.StringSliceVar(&o.scope.topics, "topic", nil, flagTopic)
	f.StringSliceVar(&o.scope.checks, "check", nil, "选择检查项，可重复或用逗号分隔")
	return cmd
}

func (a *app) buildRepairPlan(cmd *cobra.Command, o repairPlanOptions) error {
	if a.remediationState() == "" {
		return errors.New("无法定位当前用户的私有数据目录")
	}
	if o.output == "" {
		return errors.New("请用 -o 指定计划目录")
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	ids, err := a.checkIDs(cmd.Context(), o.scope)
	if err != nil {
		return err
	}
	saved, ids, err := reviewedScope(o.report, ids)
	if err != nil {
		return err
	}
	targets, err := repairfile.Targets(o.targets)
	if err != nil {
		return err
	}
	app, err := a.build(cmd.Context())
	if err != nil {
		return err
	}
	p, err := app.Remediation(cmd.Context(), sel, ids, saved, targets)
	if err != nil {
		return runError(err)
	}
	binding := deploy.BindCredentials(cmd.Context(), p, a.remediationState(), a.env.Environ["GATEWORK_BASELINE_SECRETS"])
	if errors.Is(binding, deploy.ErrCredentialsUnbound) {
		fmt.Fprintln(cmd.ErrOrStderr(), "密钥来源尚未绑定。可以导出模板，下发前需指定密钥来源重新生成计划。")
	} else if binding != nil {
		return runError(binding)
	}
	if err := repairfile.Write(cmd.Context(), o.output, a.remediationState(), p); err != nil {
		return runError(err)
	}
	return a.repairSummary(cmd, p, o.output)
}

func reviewedScope(file string, ids []assess.RuleID) (*report.Report, []assess.RuleID, error) {
	if file == "" {
		return nil, ids, nil
	}
	rep, err := readReport(file)
	if err != nil {
		return nil, nil, err
	}
	var selected []assess.RuleID
	for _, c := range rep.Checks {
		if len(ids) == 0 || slices.Contains(ids, c.ID) {
			selected = append(selected, c.ID)
		}
	}
	if len(selected) == 0 || len(ids) > 0 && len(selected) != len(ids) {
		return nil, nil, errors.New("所选检查项超出已保存报告的范围")
	}
	return &rep, selected, nil
}

func (a *app) repairShow() *cobra.Command {
	var plan, export string
	cmd := &cobra.Command{Use: "show", Short: "查看逐设备修复原因、分步脚本和业务验收要求", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		p, err := loadRepair(cmd, plan)
		if err != nil {
			return err
		}
		if export != "" {
			if err := repairfile.Export(cmd.Context(), export, p, bootstrap.ScriptContext, describeAction); err != nil {
				return runError(err)
			}
		}
		if a.json {
			return writeResult(cmd, p)
		}
		printRepairPlan(cmd, p)
		return nil
	}}
	cmd.Flags().StringVar(&plan, "plan", "", "已生成的计划目录")
	cmd.Flags().StringVar(&export, "export", "", "保存逐设备、逐阶段原生脚本的目录")
	return cmd
}

func loadRepair(cmd *cobra.Command, dir string) (remediate.Plan, error) {
	if dir == "" {
		return remediate.Plan{}, errors.New("请用 --plan 指定计划目录")
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return remediate.Plan{}, err
	}
	if !sel.Empty() {
		return remediate.Plan{}, errors.New("计划已固定设备范围，请在 remediate plan 时使用 --select 或 --exclude")
	}
	p, err := repairfile.Load(cmd.Context(), dir)
	return p, runError(err)
}

func (a *app) repairRun(verify bool) *cobra.Command {
	var dir, confirm, inventory string
	name, short := "apply", "按已审阅的批次执行并保存设备配置"
	if verify {
		name, short = "verify", "回读设备配置并验证已审阅计划的修复结果"
	}
	cmd := &cobra.Command{Use: name, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		p, err := loadRepair(cmd, dir)
		if err != nil {
			return err
		}
		if !verify && (confirm == "" || confirm != p.Digest) {
			return errors.New("--confirm 必须与已审阅的完整计划摘要一致")
		}
		return a.runRepair(cmd, p, inventory, confirm, verify)
	}}
	cmd.Flags().StringVar(&dir, "plan", "", "已审阅的计划目录")
	cmd.Flags().StringVar(&inventory, "inventory", "", "授权在线设备清单")
	if !verify {
		cmd.Flags().StringVar(&confirm, "confirm", "", "审阅时取得的完整计划摘要")
	}
	return cmd
}

func (a *app) runRepair(cmd *cobra.Command, p remediate.Plan, inventory, confirm string, verify bool) error {
	ctx := cmd.Context()
	if err := repairfile.Issued(ctx, a.remediationState(), p.Digest); err != nil {
		return runError(err)
	}
	opts := deploy.Options{Confirm: confirm, VerifyOnly: verify, StateDir: a.remediationState(), LeaseDir: a.remediationEnv().SharedDir(nboot.LeaseArea)}
	if p.HasStages(verify) {
		if err := a.configureDeploy(cmd, inventory, p, &opts); err != nil {
			return err
		}
	}
	result, err := deploy.Run(ctx, p, opts)
	if a.json {
		if outputErr := writeResult(cmd, result); outputErr != nil {
			return outputErr
		}
	} else {
		printDeployment(cmd, result)
	}
	return runError(err)
}

func (a *app) configureDeploy(cmd *cobra.Command, inventory string, p remediate.Plan, opts *deploy.Options) error {
	ctx := cmd.Context()
	c, err := a.load(ctx)
	if err != nil {
		return err
	}
	if inventory != "" {
		c.Inventory = inventory
	}
	app, err := a.build(ctx)
	if err != nil {
		return err
	}
	selection, err := app.Runner.Select(ctx, device.Selector{})
	if err != nil {
		return runError(err)
	}
	open, err := bootstrap.OpenDeploy(ctx, c, a.remediationEnv(), a.envFile, a.noSettings)
	if err != nil {
		return runError(err)
	}
	opts.Open = open
	opts.Assess = app.LiveAssessment(selection)
	opts.CheckCommunity = app.Runner.CheckProposedCommunity
	opts.Probe = deploy.ProbeCommand(a.env.Environ["GATEWORK_BASELINE_PROBE"])
	opts.Resolve = deploy.BoundFileResolver(a.env.Environ["GATEWORK_BASELINE_SECRETS"], a.remediationState(), p.Digest)
	return nil
}

func (a *app) repairSummary(cmd *cobra.Command, p remediate.Plan, path string) error {
	count := map[remediate.Status]int{}
	for _, d := range p.Devices {
		for _, action := range d.Actions {
			count[action.Status]++
		}
	}
	if a.json {
		return writeResult(cmd, struct {
			Digest    string                   `json:"digest"`
			Directory string                   `json:"directory"`
			Devices   int                      `json:"devices"`
			Waves     int                      `json:"waves"`
			Actions   map[remediate.Status]int `json:"actions"`
		}{p.Digest, path, len(p.Devices), len(p.Waves), count})
	}
	fmt.Fprintf(cmd.OutOrStdout(), "计划 %s\n目录 %s\n设备 %d，批次 %d，可执行 %d，人工 %d，待处理 %d，不适用 %d\n", p.Digest, term.SingleLine(path), len(p.Devices), len(p.Waves), count[remediate.Ready], count[remediate.Manual], count[remediate.Blocked], count[remediate.NotApplicable])
	return nil
}
