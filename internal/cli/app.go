package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/cli/settings"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/disk"
	"github.com/gatework/netops/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
)

// Exit codes follow the shared operator command contract.
const (
	ExitOK         = term.ExitOK
	ExitFindings   = term.ExitFindings
	ExitError      = term.ExitError
	ExitUsage      = term.ExitUsage
	ExitIncomplete = term.ExitError
)

var (
	errFindings   = errors.New("findings")
	errIncomplete = errors.New("incomplete")
	errRuntime    = errors.New("execution")
)

// Env supplies the process streams, settings environment, clock and draft writer.
type Env struct {
	Stdout, Stderr io.Writer
	Environ        map[string]string
	Home           string
	Now            func() time.Time
	WriteFile      func(path string, data []byte) error
}

type app struct {
	envFile, environment   string
	live, offline          bool
	env                    Env
	config, source, policy string
	noSettings, json       bool
	selects                []string
	workers                int
}

// Run executes a command and returns its process exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.WriteFile == nil {
		env.WriteFile = func(path string, data []byte) error { _, err := disk.WriteFile(ctx, path, data); return err }
	}
	a := &app{env: env}
	root := a.root() //nolint:contextcheck // Cobra propagates ctx via ExecuteContext.
	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	err := root.ExecuteContext(ctx)
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return term.ExitInterrupted
	case err == nil:
		return ExitOK
	case errors.Is(err, errFindings):
		return ExitFindings
	case errors.Is(err, errIncomplete):
		return ExitIncomplete
	}
	fmt.Fprintln(env.Stderr, term.SingleLine(errText(err)))
	if errors.Is(err, errRuntime) || errors.Is(err, workflow.ErrNoTargets) {
		return ExitIncomplete
	}
	return ExitUsage
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{Use: "baseline", Short: shortRoot, Long: longRoot, Version: ncli.Version(), SilenceUsage: true, SilenceErrors: true}
	root.SetGlobalNormalizationFunc(func(_ *pflag.FlagSet, s string) pflag.NormalizedName {
		if s == "config" {
			s = "settings"
		}
		return pflag.NormalizedName(s)
	})
	f := root.PersistentFlags()
	f.StringVar(&a.envFile, "env-file", "", "设备凭据文件")
	f.StringVar(&a.environment, "environment", "", "设备清单与缓存所属环境")
	f.BoolVar(&a.offline, "offline", false, "只读取本地证据")
	f.BoolVar(&a.live, "live", false, "实时读取运行配置")
	root.MarkFlagsMutuallyExclusive("offline", "live")

	f.StringVarP(&a.config, "settings", "c", "", flagConfig)
	f.BoolVar(&a.noSettings, "no-settings", false, flagNoSettings)
	f.StringVarP(&a.source, "source", "s", "", flagSource)
	f.StringVarP(&a.policy, "policy", "p", "", flagPolicy)
	f.StringArrayVar(&a.selects, "select", nil, flagSelect)
	f.IntVar(&a.workers, "workers", 0, flagWorkers)
	f.BoolVar(&a.json, "json", false, flagJSON)
	root.MarkFlagsMutuallyExclusive("source", "live")
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.AddCommand(settings.Command(nboot.Env{App: bootstrap.Name, Environ: a.env.Environ, Home: a.env.Home}, settings.Schema[bootstrap.Config]))
	root.AddCommand(a.cacheCmd(), a.checkCmd(), a.coverageCmd(), a.surveyCmd(), a.explainCmd(), a.checksCmd())
	ncli.Configure(root)
	flag := f.Lookup("select")
	if selectors, ok := flag.Value.(pflag.SliceValue); ok {
		flag.Value = regionSelectionFlag{flag.Value, selectors}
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
	if a.workers != 0 {
		c.Workers = a.workers
	}
	return c, nil
}

func (a *app) build(ctx context.Context) (*bootstrap.App, error) {
	c, err := a.load(ctx)
	if err != nil {
		return nil, err
	}
	if a.source == "" && (a.environment != "" || c.Environment != "" || a.env.Environ["GATEWORK_ENVIRONMENT"] != "" || c.Source == "" || a.live) {
		mode := cache.ModeAuto
		if a.live {
			mode = cache.ModeLive
		} else if a.offline {
			mode = cache.ModeOffline
		}
		return bootstrap.BuildEnvironment(ctx, c, nboot.Env{App: bootstrap.Name, Home: a.env.Home, Environ: a.env.Environ}, a.environment, a.envFile, mode, nil, a.env.Now)
	}
	return bootstrap.BuildAt(c, nil, a.env.Now)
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
		env := nboot.Env{App: bootstrap.Name, Home: a.env.Home, Environ: a.env.Environ}
		profile, err := env.ReadEnvironment(cmd.Context(), a.environment, cfg.Environment)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		if profile == nil {
			return cachecmd.Scope{}, fmt.Errorf("%w: 请使用 --environment 指定设备环境", ncli.ErrUsage)
		}
		sel, err := a.selector()
		if err != nil {
			return cachecmd.Scope{}, err
		}
		return cachecmd.Open(cmd.Context(), *profile, sel, nil)
	})
}

func (a *app) selector() (device.Selector, error) { return policy.ParseSelector(a.selects...) }

func runError(err error) error {
	if err == nil || errors.Is(err, policy.ErrInvalid) {
		return err
	}
	return fmt.Errorf("%w: %w", errRuntime, err)
}

func writeResult(cmd *cobra.Command, value any) error {
	return runError(ncli.WriteCommandResult(cmd, value, nil))
}
