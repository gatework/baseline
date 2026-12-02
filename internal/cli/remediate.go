package cli

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	nboot "github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func (a *app) remediationState() string {
	if base := a.runtimeEnv().ToolDir(a.stateEnvironment); base != "" {
		return filepath.Join(base, "remediation")
	}
	return ""
}

func (a *app) changeCmd() *cobra.Command {
	group := &cobra.Command{Use: "change", Short: "生成、审阅、执行与复验配置修复计划"}
	group.AddCommand(a.repairPlan(), a.repairShow(), a.repairRun(false), a.repairRun(true))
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
	f.StringVarP(&o.output, "output", "o", "", "保存计划的目录")
	f.StringSliceVar(&o.scope.topics, "topic", nil, flagTopic)
	f.StringSliceVar(&o.scope.checks, "check", nil, "选择检查项，可重复或用逗号分隔")
	return cmd
}

func (a *app) buildRepairPlan(cmd *cobra.Command, o repairPlanOptions) error {
	if a.remediationState() == "" {
		return errors.New("无法定位当前用户的私有数据目录")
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
	c, err := a.load(cmd.Context())
	if err != nil {
		return err
	}
	profile, err := a.profile(cmd.Context(), c, c.Source == store.LatestDir(c.BackupDir))
	if err != nil {
		return err
	}
	if a.workers > 0 {
		c.Workers = a.workers
	}
	app, err := a.buildConfig(cmd.Context(), c, profile)
	if err != nil {
		return err
	}
	p, err := app.Remediation(cmd.Context(), sel, ids, saved, targets)
	if err != nil {
		return runError(err)
	}
	environment := c.Environment
	if profile != nil {
		environment = profile.Name
	}
	endpoint, err := a.repairSSH(cmd.Context(), c, environment, profile)
	if err != nil {
		return err
	}
	if p, err = p.WithSource(environment, c.Snapshot, endpoint.Port); err != nil {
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
	var export string
	cmd := &cobra.Command{Use: "show <ref>", Short: "查看方案或执行记录", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ref := args[0]
		if raw, err := hex.DecodeString(ref); err == nil && len(raw) == 16 {
			if export != "" {
				return usageError("--export 需要计划摘要或目录")
			}
			r, err := deploy.Show(cmd.Context(), a.remediationState(), ref)
			if err != nil {
				return runError(err)
			}
			if a.json {
				return writeResult(cmd, r)
			}
			printDeployment(cmd, r)
			return nil
		}
		p, err := a.loadRepair(cmd, ref)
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
	cmd.Flags().StringVar(&export, "export", "", "保存逐设备、逐阶段原生脚本的目录")
	return cmd
}

func (a *app) loadRepair(cmd *cobra.Command, dir string) (remediate.Plan, error) {
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return remediate.Plan{}, err
	}
	if !sel.Empty() {
		return remediate.Plan{}, usageError("计划已固定设备范围，请在 change plan 时使用 --select 或 --exclude")
	}
	if evidence.Digest(dir).Valid() {
		p, err := repairfile.ByDigest(cmd.Context(), a.remediationState(), dir)
		return p, runError(err)
	}
	p, err := repairfile.Load(cmd.Context(), dir)
	return p, runError(err)
}

func (a *app) repairRun(verify bool) *cobra.Command {
	var confirm, inventory string
	name, short := "apply <plan>", "按已审阅的批次执行并保存设备配置"
	if verify {
		name, short = "verify <attempt>", "回读原执行绑定的设备并核对配置、业务和持久化"
	}
	cmd := &cobra.Command{Use: name, Short: short, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ref, origin := args[0], ""
		if verify {
			r, err := deploy.Show(cmd.Context(), a.remediationState(), ref)
			if err != nil {
				return runError(err)
			}
			if r.Operation != "apply" {
				return usageError("复验需要原下发的执行 ID")
			}
			ref, origin = r.Plan, r.Run
		}
		p, err := a.loadRepair(cmd, ref)
		if err != nil {
			return err
		}
		if !verify && confirm != p.Digest {
			return usageError("--confirm 必须与已审阅的完整计划摘要一致")
		}
		// Older exported manifests have an issuance receipt but no private
		// payload. Store the validated copy before starting an attempt.
		if !verify && !evidence.Digest(ref).Valid() {
			if err := repairfile.Issued(cmd.Context(), a.remediationState(), p.Digest); err != nil {
				return runError(err)
			}
			if err := repairfile.Write(cmd.Context(), "", a.remediationState(), p); err != nil {
				return runError(err)
			}
		}
		return a.runRepair(cmd, p, inventory, confirm, verify, origin)
	}}
	cmd.Flags().StringVar(&inventory, "inventory", "", "授权在线设备清单")
	if !verify {
		cmd.Flags().StringVar(&confirm, "confirm", "", "审阅时取得的完整计划摘要")
	}
	return cmd
}

func (a *app) runRepair(cmd *cobra.Command, p remediate.Plan, inventory, confirm string, verify bool, execution string) error {
	ctx := cmd.Context()
	if err := repairfile.Issued(ctx, a.remediationState(), p.Digest); err != nil {
		return runError(err)
	}
	opts := deploy.Options{Origin: execution, Confirm: confirm, VerifyOnly: verify, StateDir: a.remediationState(), LeaseDir: a.runtimeEnv().SharedDir(nboot.LeaseArea)}
	opts.Configure = func(opts *deploy.Options) error { return a.configureDeploy(cmd, inventory, p, opts) }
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
	if a.read.Offline {
		return usageError("在线下发与复验不能使用 --offline")
	}
	if a.snapshotID != "" && p.Snapshot != "" && a.snapshotID != p.Snapshot || a.read.Environment != "" && p.Environment != "" && a.read.Environment != p.Environment {
		return errors.New("当前快照或设备环境与原计划不同")
	}
	a.snapshotID, a.read.Environment = cmp.Or(p.Snapshot, a.snapshotID), cmp.Or(p.Environment, a.read.Environment)
	c, err := a.load(ctx)
	if err != nil {
		return err
	}
	envFile := a.envFile
	var profile *nboot.Environment
	if p.Environment != "" {
		profile, err = a.runtimeEnv().ReadEnvironment(ctx, p.Environment, "")
		if err != nil {
			return err
		}
		if profile == nil {
			return errors.New("原设备环境不可用")
		}
		c.Inventory = cmp.Or(inventory, profile.Inventory)
		envFile = cmp.Or(envFile, profile.EnvFile)
	} else if inventory != "" {
		c.Inventory = inventory
	}
	endpoint, err := a.repairSSH(ctx, c, p.Environment, profile)
	if err != nil {
		return err
	}
	if endpoint.Port != cmp.Or(p.SSHPort, 22) {
		return errors.New("当前 SSH 端口与审阅计划不同")
	}
	app, err := a.buildLoaded(ctx, c)
	if err != nil {
		return err
	}
	selection, err := app.Runner.Select(ctx, device.Selector{})
	if err != nil {
		return runError(err)
	}
	open, err := bootstrap.OpenDeploy(ctx, c, a.runtimeEnv(), envFile, a.noSettings, endpoint)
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

// repairSSH resolves the same endpoint for fixed snapshots, cached plans and execution.
func (a *app) repairSSH(ctx context.Context, c bootstrap.Config, environment string, profile *nboot.Environment) (nboot.SSHSettings, error) {
	settings := nboot.SSHSettings{Port: int(c.SSH.Port), KnownHosts: c.SSH.KnownHosts}
	if environment != "" && profile == nil {
		var err error
		profile, err = a.runtimeEnv().ReadEnvironment(ctx, environment, "")
		if err != nil {
			return settings, err
		}
		if profile == nil {
			return settings, errors.New("原设备环境不可用")
		}
	}
	if profile != nil {
		settings = profile.SSH
	}
	settings.Port = cmp.Or(settings.Port, 22)
	return settings, nil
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
			Directory string                   `json:"directory,omitempty"`
			Devices   int                      `json:"devices"`
			Waves     int                      `json:"waves"`
			Actions   map[remediate.Status]int `json:"actions"`
		}{p.Digest, path, len(p.Devices), len(p.Waves), count})
	}
	fmt.Fprintf(cmd.OutOrStdout(), "计划 %s\n", p.Digest)
	if path != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "目录 %s\n", term.SingleLine(path))
	}
	fmt.Fprintf(cmd.OutOrStdout(), "设备 %d，批次 %d，可执行 %d，人工 %d，待处理 %d，不适用 %d\n", len(p.Devices), len(p.Waves), count[remediate.Ready], count[remediate.Manual], count[remediate.Blocked], count[remediate.NotApplicable])
	return nil
}
