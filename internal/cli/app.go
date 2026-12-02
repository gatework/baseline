package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/cli/settings"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/disk"
	"github.com/gatework/netops/term"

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
	errRuntime    = errors.New("操作未完成")
	errFindings   = errors.New("cli: findings at or above the threshold")
	errIncomplete = errors.New("cli: some devices could not be checked")
)

// Env is the process environment of a run.
type Env struct {
	Stdout, Stderr io.Writer
	// Environ and Home locate ~/.gatework/baseline.yml; both may be empty.
	Environ map[string]string
	Home    string
	Now     func() time.Time
	// WriteFile writes a file the user asked for (draft policy).
	WriteFile func(path string, data []byte) error
}

type app struct {
	environment   string
	live, offline bool
	noSettings    bool
	quiet         bool
	json          bool
	envFile       string
	env           Env
	config        string
	source        string
	policy        string
	workers       int
}

// Run executes the command line args and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.WriteFile == nil {
		env.WriteFile = func(path string, data []byte) error { _, err := disk.WriteFile(ctx, path, data); return err }
	}
	stdout := ncli.CheckedWriter(env.Stdout)
	env.Stdout = stdout
	a := &app{env: env}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()
	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	err := root.ExecuteContext(ctx)
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return term.ExitInterrupted
	case stdout.Err() != nil:
		fmt.Fprintln(env.Stderr, "写入标准输出失败：", stdout.Err())
		return ExitIncomplete
	case err == nil:
		return ExitOK
	case errors.Is(err, errRuntime), errors.Is(err, inventory.ErrNoTargets), errors.Is(err, workflow.ErrNoTargets):
		fmt.Fprintln(env.Stderr, errText(err))
		return ExitIncomplete
	case errors.Is(err, errFindings):
		return ExitFindings
	case errors.Is(err, errIncomplete):
		return ExitIncomplete
	default:
		fmt.Fprintln(env.Stderr, errText(err))
		return ExitError
	}
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use: "baseline", Short: shortRoot, Long: longRoot, Version: ncli.Version(),
		SilenceUsage: true, SilenceErrors: true,
	}

	root.AddGroup(&cobra.Group{ID: "data", Title: "采集与数据"}, &cobra.Group{ID: "audit", Title: "合规检查"})
	root.Example = "  baseline check --collect\n  baseline check --topic snmp\n  baseline check --select hostname=LAB1-10-SW01 --export 设备合规.xlsx"
	root.SetGlobalNormalizationFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		switch name {
		case "config":
			return "settings"
		case "workers":
			return "parallel"
		default:
			return pflag.NormalizedName(name)
		}
	})
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		collect, _ := cmd.Flags().GetBool("collect")
		if a.offline && (cmd.Name() == "collect" || collect) {
			return fmt.Errorf("%w：--offline 不能与采集同时使用", ncli.ErrUsage)
		}
		return nil
	}
	f := root.PersistentFlags()
	f.StringVar(&a.environment, "environment", "", "设备清单与缓存所属环境")
	f.BoolVar(&a.offline, "offline", false, "只读取本地证据")
	f.BoolVar(&a.live, "live", false, "实时读取环境设备的运行配置")
	root.MarkFlagsMutuallyExclusive("offline", "live")
	f.BoolVar(&a.quiet, "quiet", false, "隐藏采集与检查进度")
	f.BoolVar(&a.json, "json", false, "以 JSON 输出")
	f.StringVar(&a.envFile, "env-file", "", "凭据文件")
	f.StringVarP(&a.config, "settings", "c", "", "工具运行设置 YAML 文件")
	f.BoolVar(&a.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	f.StringVarP(&a.source, "source", "s", "", flagSource)
	f.StringVarP(&a.policy, "policy", "p", "", flagPolicy)
	f.StringArray("select", nil, flagSelect)
	f.IntVar(&a.workers, "parallel", 0, flagWorkers)
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.MarkFlagsMutuallyExclusive("source", "live")
	root.AddCommand(settings.DocumentCommand(a.runtimeEnv(), func(_ context.Context, doc nboot.SettingsFile) error {
		return bootstrap.ValidateSettings(doc, a.runtimeEnv())
	}))
	root.AddCommand(ncli.RetiredCommand("health", "baseline check"), a.collectionStatus(), a.cacheCmd(), a.collectCmd(), a.checkCmd("check"), a.checkCmd("report"), a.coverageCmd(), a.surveyCmd(), a.explainCmd(), a.checksCmd())
	for _, child := range root.Commands() {
		switch child.Name() {
		case "collection", "cache", "collect", "survey":
			child.GroupID = "data"
		case "report", "check", "checks", "coverage", "explain":
			child.GroupID = "audit"
		}
	}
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

// load reads the discovered or named baseline.yml and applies the flag
// overrides.
func (a *app) load(ctx context.Context) (bootstrap.Config, error) {
	c, err := bootstrap.LoadSettings(ctx, a.config, a.env.Environ, a.env.Home, a.noSettings)
	if err != nil {
		return c, err
	}
	if a.source != "" {
		c.Source = a.source
	}
	if a.policy != "" {
		c.Policy = bootstrap.Policy{Path: a.policy}
	}
	return c, nil
}

// build loads the configuration and wires the application.
func (a *app) build(ctx context.Context) (*bootstrap.App, error) {
	c, err := a.load(ctx)
	if err != nil {
		return nil, err
	}
	if a.workers > 0 {
		c.Workers = a.workers
	}
	profile, err := a.profile(ctx, c, c.Source == store.LatestDir(c.BackupDir))
	if err != nil {
		return nil, err
	}
	return a.buildConfig(ctx, c, profile)
}

func (a *app) buildConfig(ctx context.Context, c bootstrap.Config, profile *nboot.Environment) (*bootstrap.App, error) {
	logger := slog.New(slog.DiscardHandler)
	if profile != nil {
		mode := cache.ModeOffline
		if a.live {
			mode = cache.ModeLive
		}
		return bootstrap.BuildEnvironment(ctx, c, a.runtimeEnv(), *profile, mode, logger, a.env.Now)
	}
	if a.live {
		return nil, fmt.Errorf("%w：--live 需要清单环境，独立采集请使用 --collect", ncli.ErrUsage)
	}
	return bootstrap.BuildAt(c, logger, a.env.Now)
}

func (a *app) runtimeEnv() nboot.Env {
	return nboot.Env{App: bootstrap.Name, Home: a.env.Home, Environ: a.env.Environ}
}

func (a *app) profile(ctx context.Context, c bootstrap.Config, discoverDefault bool) (*nboot.Environment, error) {
	if a.source != "" || (a.environment == "" && c.Environment == "" && a.env.Environ["GATEWORK_ENVIRONMENT"] == "" && !a.live && (!discoverDefault || a.noSettings)) {
		return nil, nil //nolint:nilnil // Standalone sources run without a network profile.
	}
	profile, err := a.runtimeEnv().ReadEnvironment(ctx, a.environment, c.Environment)
	if profile != nil && a.envFile != "" {
		profile.EnvFile = a.envFile
	}
	return profile, err
}

func (a *app) cacheCmd() *cobra.Command {
	return cachecmd.Command(func(cmd *cobra.Command) (cachecmd.Scope, error) {
		if a.live || a.source != "" {
			return cachecmd.Scope{}, fmt.Errorf("%w: 环境缓存操作与 --live 或 --source 冲突", ncli.ErrUsage)
		}
		cfg, err := a.load(cmd.Context())
		if err != nil {
			return cachecmd.Scope{}, err
		}
		profile, err := a.profile(cmd.Context(), cfg, true)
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
		return cachecmd.Open(cmd.Context(), *profile, sel, nil)
	})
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
