package cli

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	envindex "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func (a *app) remediationState() string {
	layout := a.runtimeEnv()
	if layout.Managed() {
		return layout.Paths(a.stateEnvironment).Changes()
	}
	if base := layout.ToolDir(a.stateEnvironment); base != "" {
		return filepath.Join(base, "remediation")
	}
	return ""
}

type changeOptions struct {
	plan                         bool
	show, apply, verify, confirm string
	export, inventory            string
	repair                       repairPlanOptions
}

func (a *app) changeCmd() *cobra.Command {
	var o changeOptions
	cmd := &cobra.Command{
		Use: "change", Short: "生成、审阅、执行与复验配置修复计划",
		Example: "  baseline change --plan --snapshot SNAPSHOT_ID --check ntp.servers\n" +
			"  baseline change --show REF\n  baseline change --apply PLAN_ID --confirm DIGEST --ticket TICKET_ID\n  baseline change --verify ATTEMPT",
		Args: o.validate,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := a.settings(cmd.Context())
			if err != nil {
				return err
			}
			a.stateEnvironment, _, _, err = a.runtimeEnv().SuiteProfile(cmd.Context(), a.read.Environment, c.Environment)
			if err != nil {
				return err
			}
			switch {
			case o.plan && o.repair.resume != "":
				return a.resumePlan(cmd, o.repair.resume, o.repair.output)
			case o.plan:
				return a.buildRepairPlan(cmd, o.repair)
			case o.show != "":
				return a.showRepair(cmd, o.show, o.export)
			case o.apply != "":
				return a.executeRepair(cmd, o.apply, o.inventory, o.confirm, false)
			default:
				return a.executeRepair(cmd, o.verify, o.inventory, "", true)
			}
		},
	}
	f := cmd.Flags()
	f.BoolVar(&o.plan, "plan", false, "生成逐设备修复计划")
	f.StringVar(&o.show, "show", "", "审阅计划摘要、导出目录或执行记录 `REF`")
	f.StringVar(&o.apply, "apply", "", "执行已审阅的 `PLAN_ID`")
	f.StringVar(&o.verify, "verify", "", "只读复验原执行 `ATTEMPT`")
	f.String("ticket", "", "已批准的变更工单号")
	f.StringVar(&o.confirm, "confirm", "", "下发时确认的完整计划 `DIGEST`")
	f.StringVar(&o.inventory, "inventory", "", "下发或复验使用的授权在线设备清单")
	f.StringVar(&o.export, "export", "", "审阅时保存逐设备、逐阶段原生脚本的目录")
	f.StringVar(&o.repair.resume, "resume", "", "按原签发用户、环境和完整计划摘要恢复本地发布，不重新采集或下发")
	f.StringVar(&o.repair.report, "report", "", "规划使用的检查报告 JSON，省略时重新检查")
	f.StringVar(&o.repair.targets, "targets", "", "按设备 ID 和检查项提供的修复目标 JSON")
	f.StringVarP(&o.repair.output, "output", "o", "", "保存计划的目录")
	f.StringSliceVar(&o.repair.scope.topics, "topic", nil, flagTopic)
	f.StringSliceVar(&o.repair.scope.checks, "check", nil, "选择检查项，可重复或用逗号分隔")
	cmd.MarkFlagsMutuallyExclusive("plan", "show", "apply", "verify")
	ncli.DescribeChangeActions(cmd, nil, []string{"confirm", "ticket"})
	return cmd
}

func (o *changeOptions) validate(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageError("change 不接受位置参数 %q，请使用操作选项", args[0])
	}
	if err := cmd.ValidateFlagGroups(); err != nil {
		return usageError("%s", err)
	}
	if !o.plan && strings.TrimSpace(o.show) == "" && o.apply == "" && o.verify == "" {
		return usageError("请选择 --plan、--show REF、--apply PLAN_ID 或 --verify ATTEMPT")
	}
	if strings.HasPrefix(o.show, "-") {
		return usageError("--show 需要计划摘要、导出目录或执行记录；目录名以 - 开头时请使用 ./ 前缀")
	}
	online := o.apply != "" || o.verify != ""
	for _, group := range []struct {
		allowed bool
		flags   string
	}{
		{o.plan, "resume report targets output topic check select exclude live"},
		{o.show != "", "export"},
		{online, "inventory"},
		{o.apply != "", "confirm ticket"},
		{!online, "offline"},
		{o.show == "", "env-file snapshot policy parallel"},
	} {
		if group.allowed {
			continue
		}
		for flag := range strings.FieldsSeq(group.flags) {
			if cmd.Flags().Changed(flag) {
				return usageError("--%s 不适用于所选变更操作", flag)
			}
		}
	}
	switch {
	case o.apply != "":
		if !evidence.Digest(o.apply).Valid() {
			return usageError("--apply 与 --confirm 需要完整的计划摘要")
		}
		if err := ncli.ConfirmDigest(evidence.Digest(o.apply), o.confirm); err != nil {
			return err
		}
		ticket, _ := cmd.Flags().GetString("ticket")
		ticket = strings.TrimSpace(ticket)
		if ticket == "" || ticket == "TICKET_ID" || len(ticket) > 128 || term.SingleLine(ticket) != ticket {
			return usageError("下发需要有效的 --ticket 工单号")
		}
		return nil
	case o.verify != "" && !attemptID(o.verify):
		return usageError("--verify 需要 32 位小写十六进制执行 ID")
	case o.show != "" && attemptID(o.show) && cmd.Flags().Changed("export"):
		return usageError("--export 需要计划摘要或目录")
	case o.plan && cmd.Flags().Changed("resume"):
		return validateResume(cmd, o.repair.resume)
	case o.plan:
		var err error
		o.repair.selection, err = ncli.DeviceSelector(cmd)
		return err
	}
	return nil
}

func attemptID(ref string) bool {
	raw, err := hex.DecodeString(ref)
	return err == nil && len(raw) == 16 && hex.EncodeToString(raw) == ref
}

func writeChangeResult(cmd *cobra.Command, action string, v any) error {
	return runError(ncli.WriteResult(cmd.OutOrStdout(), "baseline.change."+action+".v1", v, nil))
}

func (a *app) repairCapabilities() *cobra.Command {
	return &cobra.Command{Use: "capabilities", Short: "查看各平台逐项检查、脚本、下发和配置回读能力", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		c, err := a.settings(cmd.Context())
		if err != nil {
			return err
		}
		rows, err := bootstrap.Capabilities(cmd.Context(), c.Policy)
		if err != nil {
			return err
		}
		if a.json {
			return writeResult(cmd, rows)
		}
		printRepairCapabilities(cmd, rows)
		return nil
	}}
}

type repairPlanOptions struct {
	report, targets, output, resume string
	scope                           checkOptions
	selection                       device.Selector
}

func (a *app) buildRepairPlan(cmd *cobra.Command, o repairPlanOptions) error {
	if a.remediationState() == "" {
		return errors.New("无法定位当前用户的私有数据目录")
	}
	ids, err := a.checkIDs(cmd.Context(), o.scope)
	if err != nil {
		return err
	}
	saved, ids, err := a.reviewedScope(cmd.Context(), o.report, ids, o.selection)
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
	app, err := a.buildConfig(cmd.Context(), c, profile)
	if err != nil {
		return err
	}
	p, err := app.Remediation(cmd.Context(), o.selection, ids, saved, targets)
	if err != nil {
		return runError(err)
	}
	environment := c.Environment
	if profile != nil {
		environment = profile.Name
	}
	if saved != nil && saved.Environment != "" && saved.Environment != environment {
		return rejectedReport("report_environment_mismatch", "原报告与计划环境不一致")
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
		fmt.Fprintln(cmd.ErrOrStderr(), msgUnboundSource)
	} else if binding != nil {
		return runError(binding)
	}
	publisher, err := a.planPublisher(cmd.Context())
	if err != nil {
		return runError(err)
	}
	return a.publishPlan(cmd, publisher, p, o.output, errors.Is(binding, deploy.ErrCredentialsUnbound))
}

func (a *app) reviewedScope(ctx context.Context, file string, ids []assess.RuleID, sel device.Selector) (*report.Report, []assess.RuleID, error) {
	if file == "" {
		return nil, ids, nil
	}
	rep, err := a.selectedReport(ctx, file, false, sel.Match)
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

func (a *app) showRepair(cmd *cobra.Command, ref, export string) error {
	if attemptID(ref) {
		r, err := deploy.Show(cmd.Context(), a.remediationState(), ref)
		if err != nil {
			return runError(err)
		}
		if a.env.OperatorEnvironment != "" {
			if !evidence.Digest(r.Plan).Valid() {
				return errors.New("执行记录缺少有效计划摘要")
			}
			if _, err := a.loadRepair(cmd, r.Plan); err != nil {
				return err
			}
		}
		if a.json {
			return writeChangeResult(cmd, "show", r)
		}
		printDeployment(cmd, r)
		return nil
	}
	p, err := a.loadRepair(cmd, ref)
	if err != nil {
		return err
	}
	if operator.ReviewingChange(cmd.Context()) {
		if p.Environment != a.env.OperatorEnvironment {
			return errors.New("baseline: managed plan environment mismatch")
		}
		var ds []device.Device
		for _, d := range p.Devices {
			ds = append(ds, d.Device)
		}
		return operator.ReviewChange(cmd.Context(), p.Digest, ds, "deploy", p)
	}
	if export != "" {
		if err := repairfile.Export(cmd.Context(), export, p, bootstrap.ScriptContext, describeAction); err != nil {
			return runError(err)
		}
	}
	if a.json {
		return writeChangeResult(cmd, "show", p)
	}
	printRepairPlan(cmd, p)
	return nil
}

func (a *app) loadRepair(cmd *cobra.Command, dir string) (remediate.Plan, error) {
	var p remediate.Plan
	var err error
	if evidence.Digest(dir).Valid() {
		p, err = repairfile.ByDigest(cmd.Context(), a.remediationState(), dir)
	} else {
		p, err = repairfile.Load(cmd.Context(), dir)
	}
	if err == nil {
		err = a.validatePlanScope(cmd.Context(), p)
	}
	return p, runError(err)
}

func (a *app) executeRepair(cmd *cobra.Command, ref, inventory, confirm string, verify bool) error {
	origin := ""
	if verify {
		r, err := deploy.Show(cmd.Context(), a.remediationState(), ref)
		if err != nil {
			return runError(err)
		}
		if r.Operation != "apply" || !evidence.Digest(r.Plan).Valid() {
			return usageError("复验需要原下发的执行 ID")
		}
		ref, origin = r.Plan, r.Run
	}
	p, err := a.loadRepair(cmd, ref)
	if err != nil {
		return runError(err)
	}
	return a.runRepair(cmd, p, inventory, confirm, verify, origin)
}

func (a *app) runRepair(cmd *cobra.Command, p remediate.Plan, inventory, confirm string, verify bool, execution string) error {
	ctx := cmd.Context()
	if err := repairfile.Issued(ctx, a.remediationState(), p.Digest); err != nil {
		return runError(err)
	}
	if p.Environment != "" && p.Environment != a.stateEnvironment {
		return errors.New("计划与当前执行环境不一致")
	}
	if !verify {
		if err := bootstrap.ValidateWriteScope(p); err != nil {
			return runError(err)
		}
	}
	opts := deploy.Options{Origin: execution, Confirm: confirm, VerifyOnly: verify, StateDir: a.remediationState(), LeaseDir: a.runtimeEnv().SharedDir(nboot.LeaseArea)}
	if !verify {
		actor, err := user.Current()
		if err != nil || actor.Username == "" || a.env.OperatorEnvironment != "" {
			return errors.New("仅限本机人工确认后下发")
		}
		opts.Actor = actor.Username
		ticket, _ := cmd.Flags().GetString("ticket")
		opts.Ticket = strings.TrimSpace(ticket)
	}
	opts.Configure = func(opts *deploy.Options) error { return a.configureDeploy(cmd, inventory, p, opts) }
	result, err := deploy.Run(ctx, p, opts)
	if !verify {
		for _, wave := range result.Deployment.Waves {
			for _, o := range wave.Outcomes {
				if o.Record.Sent() {
					a.delivery.Sent(result.Run)
				}
			}
		}
		for _, d := range result.Devices {
			if d != nil && d.SaveAttempted {
				a.delivery.Sent(result.Run)
			}
		}
	}
	return a.finishRepair(cmd, p.Environment, result, err)
}

func (a *app) finishRepair(cmd *cobra.Command, environment string, result deploy.Report, err error) error {
	if result.Run != "" {
		persist, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), apply.DefaultPersistTimeout)
		err = errors.Join(err, envindex.IndexChange(persist, a.runtimeEnv().DatabaseTarget(environment), environment, "baseline", result.Plan, result.Run, result.Status))
		cancel()
	}
	if a.json {
		err = errors.Join(err, writeChangeResult(cmd, result.Operation, result))
	} else {
		printDeployment(cmd, result)
	}
	if result.Operation == "apply" && (result.Failure == failure.CodeUnconfirmed || (a.delivery.WasSent() && (err != nil || result.Status != "complete"))) {
		return errors.Join(errReviewRequired, err)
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
	opts.Policy, err = c.ChangePolicy()
	if err != nil {
		return err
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

type planSummary struct {
	Publication repairfile.Publication   `json:"publication"`
	Digest      string                   `json:"digest"`
	Directory   string                   `json:"directory,omitempty"`
	Devices     int                      `json:"devices"`
	Waves       int                      `json:"waves"`
	Actions     map[remediate.Status]int `json:"actions"`
	Readiness   string                   `json:"readiness"`
	Reasons     []string                 `json:"reasons"`
}

// A plan can be reviewed even if no device is qualified for execution.
// No summary state substitutes for a ticket or an execution-time gate.
func (a *app) repairSummary(cmd *cobra.Command, p remediate.Plan, path string, unbound bool, publication repairfile.Publication) error {
	count := map[remediate.Status]int{}
	for _, d := range p.Devices {
		for _, action := range d.Actions {
			count[action.Status]++
		}
	}
	summary := planSummary{Publication: publication, Digest: p.Digest, Directory: path, Devices: len(p.Devices), Waves: len(p.Waves), Actions: count, Readiness: "requires_approval", Reasons: []string{}}
	if !publication.Completed {
		summary.Reasons = append(summary.Reasons, "publication_incomplete")
	}
	if unbound {
		summary.Reasons = append(summary.Reasons, "credentials_unbound")
	}
	if count[remediate.Manual] > 0 {
		summary.Reasons = append(summary.Reasons, "manual_actions")
	}
	if count[remediate.Blocked] > 0 {
		summary.Reasons = append(summary.Reasons, "blocked_actions")
	}
	if count[remediate.Ready] == 0 || len(p.Waves) == 0 {
		summary.Reasons = append(summary.Reasons, "no_executable_actions")
	}
	if len(summary.Reasons) > 0 {
		summary.Readiness = "review_only"
	}
	if a.json {
		return writeChangeResult(cmd, "plan", summary)
	}
	var text strings.Builder
	if summary.Readiness == "review_only" {
		fmt.Fprintln(&text, "仅供审阅", strings.Join(summary.Reasons, ", "))
	}
	fmt.Fprintf(&text, "计划 %s\n", p.Digest)
	if path != "" {
		fmt.Fprintf(&text, "目录 %s\n", term.SingleLine(path))
	}
	fmt.Fprintf(&text, "设备 %d，批次 %d，可执行 %d，人工 %d，待处理 %d，不适用 %d\n", len(p.Devices), len(p.Waves), count[remediate.Ready], count[remediate.Manual], count[remediate.Blocked], count[remediate.NotApplicable])
	_, err := fmt.Fprint(cmd.OutOrStdout(), text.String())
	return runError(err)
}
