package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	nboot "github.com/gatework/netops/v2/bootstrap"

	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/inventory"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
)

// Exit codes.
const (
	ExitOK         = term.ExitOK
	ExitFindings   = term.ExitFindings // open findings at or above --fail-on
	ExitUsage      = term.ExitUsage
	ExitError      = ExitUsage
	ExitIncomplete = term.ExitError // some devices could not be checked
)

var (
	errReviewRequired = errors.New("设备变更结果未确认，请按执行 ID 复核，勿重复下发")
	errRuntime        = errors.New("操作未完成")
	errFindings       = errors.New("cli: findings at or above the threshold")
	errIncomplete     = errors.New("cli: some devices could not be checked")
)

// ClockInspector decodes pinned observations for a local unified CLI invocation.
type ClockInspector = bootstrap.ClockInspector

// Env is the process environment of a run.
type Env struct {
	foregroundCollection bool
	InspectClock         ClockInspector

	linked bool // Caller owns result delivery. Local artifacts are unavailable.
	// OperatorEnvironment binds a linked request to the service environment.
	OperatorEnvironment string
	Stdout, Stderr      io.Writer
	// Environ and Home locate the active environment and its baseline.yml.
	Environ map[string]string
	Home    string
	Now     func() time.Time
	// WriteFile publishes a new draft exclusively, without replacing existing files.
	WriteFile func(path string, data []byte) error
}

type app struct {
	resolved                   *bootstrap.Config
	formalPolicy               bootstrap.Policy
	delivery                   *ncli.Delivery
	envFile                    string
	read                       ncli.ReadOptions
	env                        Env
	config, snapshotID, policy string
	stateEnvironment           string
	trialDigest                evidence.Digest
	noSettings, json           bool
	partialLive, quiet         bool
	workers                    int
}

// processLimits defers admission only for a standalone, read-only collect.
// Linked calls keep their caller's limits, including when run without a profile.
func (e *Env) processLimits(ctx context.Context, args []string) (context.Context, error) {
	e.foregroundCollection = !e.linked && e.OperatorEnvironment == "" && e.Environ["GATEWORK_SERVICE_LIMITS"] != "1" &&
		ncli.ProcessOptions(NativeCommands, args).Command == "collect"
	if e.linked || e.foregroundCollection {
		return ctx, nil
	}
	var limits bootstrap.ServiceLimits
	return limits.Local(ctx)
}

// Run executes the command line args and returns the exit code.
func Run(ctx context.Context, args []string, env Env) (exitCode int) {
	ctx, err := env.processLimits(ctx, args)
	if err != nil {
		return ncli.ExitCode(err)
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.WriteFile == nil {
		env.WriteFile = func(path string, data []byte) error {
			return settings.InstallCopy(ctx, path, data, false, false)
		}
	}
	delivery := ncli.NewDelivery(env.Stdout, env.Stderr)
	output := delivery.Output
	defer delivery.Finish(&exitCode)
	env.Stdout = output
	a := &app{env: env, delivery: delivery}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()

	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	cmd, err := ncli.Execute(ctx, root)
	if code, ok := patrol.ExitCode(err); ok {
		return code
	}
	err = ClassifyError(err)
	ncli.ConfigureFailure(output, cmd, args, err)
	switch {
	case errors.Is(err, errReviewRequired):
		fmt.Fprintln(env.Stderr, output.Diagnostic(term.ExitUndecided, errReviewRequired.Error()))
		return term.ExitUndecided
	case errors.Is(ctx.Err(), context.Canceled):
		return ncli.ExitCode(ctx.Err())
	case errors.Is(err, ncli.ErrNoData):
		fmt.Fprintln(env.Stderr, output.Diagnostic(ExitIncomplete, term.SingleLine(err.Error())))
		return ExitIncomplete
	case a.partialLive && (err == nil || errors.Is(err, errFindings)):
		return ExitIncomplete
	case err == nil:
		return ncli.ExitCode(nil)
	case errors.Is(err, policy.ErrInvalid), errors.Is(err, workflow.ErrUnknownTopic), errors.Is(err, workflow.ErrUnknownCheck), errors.Is(err, workflow.ErrNoChecks):
		fmt.Fprintln(env.Stderr, output.Diagnostic(ncli.ExitCode(ncli.ErrUsage), errText(err)))
		return ncli.ExitCode(ncli.ErrUsage)
	case errors.Is(err, errRuntime), errors.Is(err, inventory.ErrNoTargets), errors.Is(err, workflow.ErrNoTargets):
		fmt.Fprintln(env.Stderr, output.Diagnostic(ExitIncomplete, errText(err)))
		return ExitIncomplete
	case errors.Is(err, errFindings):
		return ExitFindings
	case errors.Is(err, errIncomplete):
		return ExitIncomplete
	default:
		fmt.Fprintln(env.Stderr, output.Diagnostic(ncli.ExitCode(err), errText(err)))
		return ncli.ExitCode(err)
	}
}

// ClassifyError attaches the same public diagnostics to CLI and typed operations.
func ClassifyError(err error) error {
	switch field, ok := errors.AsType[nboot.FieldError](err); {
	case ok:
		err = term.WithIssue(errors.Join(nboot.ErrConfig, err), term.Issue{Code: "invalid_config", Field: string(field), Reason: "invalid_value"})
	case failure.Primary(err) == failure.CodeUnsupported:
		err = term.WithIssue(err, term.Issue{Code: "unsupported", Reason: "unsupported_capability"})
	case errors.Is(err, workflow.ErrUnknownTopic):
		err = ncli.WithIssue(err, "topic", "unknown")
	case errors.Is(err, workflow.ErrUnknownCheck):
		err = ncli.WithIssue(err, "check", "unknown")
	case errors.Is(err, workflow.ErrNoChecks):
		err = ncli.WithIssue(err, "check", "no_match")
	case errors.Is(err, workflow.ErrNoTargets), errors.Is(err, inventory.ErrNoTargets):
		err = term.WithIssue(err, term.Issue{Code: "no_targets", Field: "select", Reason: "no_match"})
	}
	return err
}

func (a *app) validateFlags(cmd *cobra.Command, _ []string) error {
	if impact, _ := cmd.Flags().GetBool("impact"); impact {
		ncli.SetResultSchema(cmd, "baseline.policy.impact.v1")
	}
	collect, _ := cmd.Flags().GetBool("collect")
	if err := a.validatePolicySource(cmd, collect); err != nil {
		return err
	}
	if cmd.Flags().Changed("parallel") && (a.workers < 1 || a.workers > nboot.MaxActiveDevices) {
		return ncli.WithIssue(usageError("--parallel 必须在 1 和 %d 之间", nboot.MaxActiveDevices), "parallel", "out_of_range")
	}
	if a.read.Live && (cmd.Name() == "collect" || collect || cmd.Flags().Changed("max-age")) {
		return ncli.WithIssue(usageError("--live 与采集或缓存复用选项冲突"), "live", "conflict")
	}
	if collect && a.snapshotID != "" {
		return ncli.WithIssue(usageError("--snapshot 与 --collect 冲突"), "snapshot", "conflict")
	}
	preview, _ := cmd.Flags().GetBool("dry-run")
	if a.read.Offline && (cmd.Name() == "collect" && !preview || collect) {
		return fmt.Errorf("%w：--offline 不能与采集同时使用", ncli.ErrUsage)
	}
	return nil
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use: "baseline", Short: shortRoot, Long: longRoot, Version: ncli.Version(),
		SilenceUsage: true, SilenceErrors: true,
	}

	root.Example = "  baseline cache import ./backups --environment lab\n  baseline check --environment lab --offline --topic snmp"
	if !a.env.linked {
		prefix := cliPrefix()
		root.Example = "  " + prefix + " status\n  " + prefix + " standard show --check ntp.servers\n  " + prefix + " check --offline\n  " + prefix + " check --save morning\n  " + prefix + " issues list --from morning"
		root.AddCommand(a.issuesCmd())
	}
	root.PersistentPreRunE = a.validateFlags
	f := root.PersistentFlags()
	f.StringVar(&a.envFile, "env-file", "", "设备凭据文件")
	a.read.BindPersistent(root)

	f.StringVar(&a.config, "settings", "", flagConfig)
	f.BoolVar(&a.noSettings, "no-settings", false, flagNoSettings)
	f.StringVar(&a.snapshotID, "snapshot", "", "固定配置备份快照 ID")
	f.StringVarP(&a.policy, "policy", "p", "", flagPolicy)
	f.Lookup("select").Usage = flagSelect
	f.BoolVar(&a.quiet, "quiet", false, "隐藏采集与检查进度")
	f.IntVar(&a.workers, "parallel", 0, flagWorkers)
	f.BoolVar(&a.json, "json", false, flagJSON)
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.MarkFlagsMutuallyExclusive("snapshot", "live")
	root.AddCommand(a.statusCmd(), a.waiversCmd(), a.standardCmd())
	duty := patrol.Command("baseline", ReadPatrol, a.runtimeEnv())
	review := patrol.ReviewCommand("baseline", ReadPatrol, a.runtimeEnv())
	for _, cmd := range []*cobra.Command{duty, review} {
		ncli.ExcludeInheritedFlags(cmd, "settings", "no-settings", "env-file", "snapshot", "policy", "select", "exclude", "parallel", "live")
	}
	root.AddCommand(a.settingsCommand(), duty, review)
	root.AddCommand(a.changeCmd(), a.repairRecheck(), a.repairCapabilities(), a.cacheCmd(cachecmd.Command), a.cacheCmd(cachecmd.Snapshots), a.collectCmd(), a.checkCmd("check"), a.checkCmd("report"), a.coverageCmd(), a.surveyCmd(), a.explainCmd(), a.checksCmd())
	(ncli.Workflows{
		Query:    []string{"status", "standard", "waivers", "checks", "coverage", "explain", "capabilities"},
		Inspect:  []string{"patrol", "review", "check", "issues", "survey", "report"},
		Collect:  []string{"collect"},
		Evidence: []string{"cache", "snapshot"},
		Change:   []string{"change", "recheck"},
		Settings: []string{"settings"},
	}).Apply(root)
	ncli.Configure(root)
	for _, name := range []string{"select", "exclude"} {
		flag := f.Lookup(name)
		if selectors, ok := flag.Value.(pflag.SliceValue); ok {
			flag.Value = regionSelectionFlag{flag.Value, selectors}
		}
	}
	return root
}

// Allow the same region shorthand in command-line selections and policy scopes.
type regionSelectionFlag struct {
	pflag.Value
	pflag.SliceValue
}

func (f regionSelectionFlag) GetSlice() []string {
	exprs := f.SliceValue.GetSlice()
	for i, expr := range exprs {
		exprs[i] = policy.NormalizeSelector(expr)
	}
	return exprs
}

// settings reads tool defaults without opening a configured snapshot.
func (a *app) settings(ctx context.Context) (bootstrap.Config, error) {
	if a.resolved != nil {
		return *a.resolved, ctx.Err()
	}
	c, err := bootstrap.LoadSettings(ctx, a.config, a.env.Environ, a.env.Home, a.noSettings)
	if err != nil {
		return c, fmt.Errorf("%w: %w", nboot.ErrConfig, err)
	}
	if a.env.OperatorEnvironment != "" {
		c = a.bindSettings(c)
	}
	if a.policy != "" {
		body, _, err := nboot.ReadFile(ctx, a.policy, false)
		if err != nil {
			return c, fmt.Errorf("%w: %w", nboot.FieldError("policy"), err)
		}
		a.formalPolicy = c.Policy
		c = c.WithPolicy(bootstrap.Policy{Inline: body})
		a.trialDigest = evidence.DigestOf(body)
	}
	if a.runtimeEnv().Managed() {
		c.Logger = ncli.OperationLogger(ctx)
	} else {
		c.Logger, err = nboot.OperationLogger(a.env.Stderr, a.env.Environ["GATEWORK_LOG_LEVEL"])
		if err != nil {
			return c, err
		}
		if requestID := term.RequestID(ctx); requestID != "" {
			c.Logger = c.Logger.With("request_id", requestID)
		}
	}
	c.Workers = operator.LimitParallel(ctx, cmp.Or(a.workers, c.Workers), c.Workers)
	a.resolved = &c
	return c, nil
}

// inspectionSettings shares an immutable policy and catalog across filtering,
// collection and evaluation. A command never rereads a policy midway through.
func (a *app) inspectionSettings(ctx context.Context) (bootstrap.Config, error) {
	c, err := a.settings(ctx)
	if err != nil {
		return c, err
	}
	if err := c.Compile(ctx); err != nil {
		return c, err
	}
	a.resolved = &c
	return c, nil
}

func (a *app) load(ctx context.Context) (bootstrap.Config, error) {
	c, err := a.inspectionSettings(ctx)
	if err != nil {
		return c, err
	}
	if a.read.Live {
		c.Snapshot = ""
	}
	if id := cmp.Or(a.snapshotID, c.Snapshot); id != "" {
		set, err := cachecmd.Pinned(ctx, a.runtimeEnv(), a.read.Environment, c.Environment, id)
		if err != nil {
			return c, err
		}
		if a.env.OperatorEnvironment != "" && a.snapshotID == "" && set.Manifest.Kind != "configuration" {
			return c, usageError("默认基线快照需要 configuration 证据；运行态快照请显式指定")
		}
		c.Pinned = set
		c.Source, c.Environment, c.Snapshot = set.ConfigDir(), set.Manifest.Environment, set.ID
		if set.Manifest.Kind == "runtime" {
			c.Source = set.RuntimeDir()
		}
	}
	return c, nil
}

// build loads the configuration and wires the application.
func (a *app) build(ctx context.Context) (*bootstrap.App, error) {
	c, err := a.load(ctx)
	if err != nil {
		return nil, err
	}
	return a.buildLoaded(ctx, c)
}

func (a *app) buildLoaded(ctx context.Context, c bootstrap.Config) (*bootstrap.App, error) {
	profile, err := a.profile(ctx, c, c.Source == store.LatestDir(c.BackupDir))
	if err != nil {
		return nil, err
	}
	return a.buildConfig(ctx, c, profile)
}

func (a *app) buildConfig(ctx context.Context, c bootstrap.Config, profile *nboot.Environment) (*bootstrap.App, error) {
	logger := c.Logger
	if profile != nil {
		mode := a.read.Mode()
		if a.env.OperatorEnvironment != "" && !a.read.Live {
			mode = cache.ModeOffline
		}
		return bootstrap.BuildEnvironment(ctx, c, a.runtimeEnv(), *profile, mode, logger, a.env.Now)
	}
	if a.read.Live {
		return nil, fmt.Errorf("%w：--live 需要清单环境，独立采集请使用 --collect", ncli.ErrUsage)
	}
	return bootstrap.BuildAt(ctx, c, logger, a.env.Now)
}

func (a *app) runtimeEnv() nboot.Env {
	return nboot.Env{App: bootstrap.Name, Home: a.env.Home, Environ: a.env.Environ}
}

// scratchDir is resolved only when work spills to disk. Standalone callers
// retain the bootstrap default. A managed request must stay in its module.
func (a *app) scratchDir() (string, error) {
	layout := a.runtimeEnv()
	if !layout.Managed() {
		return "", nil
	}
	dir := layout.TempDir(cmp.Or(a.env.OperatorEnvironment, a.read.Environment))
	if dir == "" {
		return "", nboot.FieldError("environment")
	}
	if err := nboot.CheckManagedPath(layout.DataRoot(), dir); err != nil {
		return "", err
	}
	if err := disk.PrepareDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

func (a *app) profile(ctx context.Context, c bootstrap.Config, discoverDefault bool) (*nboot.Environment, error) {
	if a.env.OperatorEnvironment != "" && a.snapshotID == "" && c.Snapshot == "" {
		return a.operatorProfile(ctx)
	}
	if a.snapshotID != "" || c.Snapshot != "" || (a.read.Environment == "" && c.Environment == "" && a.env.Environ["GATEWORK_ENVIRONMENT"] == "" && !a.read.Live && !a.runtimeEnv().Managed() && (!discoverDefault || a.noSettings)) {
		return nil, nil //nolint:nilnil // Standalone sources run without a network profile.
	}
	profile, err := a.runtimeEnv().ReadEnvironment(ctx, a.read.Environment, c.Environment)
	if profile != nil && a.envFile != "" {
		profile.EnvFile = a.envFile
	}
	return profile, err
}

func (a *app) cacheCmd(group cachecmd.Factory) *cobra.Command {
	parent := group(func(cmd *cobra.Command) (cachecmd.Scope, error) {
		if a.read.Live || a.snapshotID != "" {
			return cachecmd.Scope{}, fmt.Errorf("%w: 环境缓存操作与 --live 或 --snapshot 冲突", ncli.ErrUsage)
		}
		cfg, err := a.settings(cmd.Context())
		if err != nil {
			return cachecmd.Scope{}, err
		}
		profile, err := a.runtimeEnv().ReadEnvironment(cmd.Context(), a.read.Environment, cfg.Environment)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		if profile == nil {
			return cachecmd.Scope{}, fmt.Errorf("%w: 请使用 --environment 指定设备环境", ncli.ErrUsage)
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		return cachecmd.OpenEnvironment(cmd.Context(), a.runtimeEnv(), *profile, device.Selector{}, func(d device.Device) bool {
			return sel.Match(cfg.Classify(d))
		})
	})
	if parent.Name() == "snapshot" {
		a.scopeSnapshots(parent)
	}
	if parent.Name() == "cache" {
		status, _, _ := parent.Find([]string{"status"})
		var collection bool
		status.Flags().BoolVar(&collection, "collection", false, "查看最近一次配置采集的逐设备回执和覆盖")
		shared := status.RunE
		status.RunE = func(cmd *cobra.Command, args []string) error {
			if !collection && a.snapshotID == "" && a.env.OperatorEnvironment != "" {
				c, err := a.settings(cmd.Context())
				if err != nil {
					return err
				}
				if c.Snapshot != "" {
					return a.status(cmd, args)
				}
			}
			if collection || a.snapshotID != "" {
				return a.status(cmd, args)
			}
			return shared(cmd, args)
		}
	}
	return parent
}

func runError(err error) error {
	if err == nil || errors.Is(err, policy.ErrInvalid) {
		return err
	}
	return fmt.Errorf("%w: %w", errRuntime, err)
}

func writeResult(cmd *cobra.Command, value any) error {
	return runError(ncli.WriteCommandResult(cmd, value, nil))
}

func (a *app) validatePolicySource(cmd *cobra.Command, collect bool) error {
	if bound := a.env.OperatorEnvironment; bound != "" {
		if a.read.Environment != "" && a.read.Environment != bound {
			return usageError("请求与服务绑定的环境不同")
		}
		if a.policy != "" && (collect || a.read.Live || cmd.Name() != "check" && cmd.Name() != "report") {
			return usageError("候选策略仅供离线试算")
		}
	}
	if a.policy != "" && (collect || a.read.Live || cmd.Name() == "collect" || cmd.Name() == "change" || cmd.Name() == "recheck") {
		return ncli.WithIssue(usageError("候选策略仅供离线试算，正式操作请使用 --settings"), "policy", "conflict")
	}
	return nil
}
