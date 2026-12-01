package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	nboot "github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/settings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/term"

	"github.com/gatework/baseline/internal/bootstrap"
)

// Exit codes.
const (
	ExitOK         = 0
	ExitFindings   = term.ExitFindings // open findings at or above --fail-on
	ExitError      = 2
	ExitIncomplete = term.ExitError // some devices could not be checked
)

var (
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
	envFile       string
	environment   string
	live, offline bool
	noSettings    bool
	env           Env
	config        string
	source        string
	policy        string
	selects       []string
	workers       int
}

// Run executes the command line args and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	a := &app{env: env}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()
	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	err := root.ExecuteContext(ctx)
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(ctx.Err(), context.Canceled):
		return term.ExitInterrupted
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
	f := root.PersistentFlags()
	f.StringVar(&a.envFile, "env-file", "", "设备凭据文件")
	f.StringVar(&a.environment, "environment", "", "设备清单与缓存所属环境")
	f.BoolVar(&a.offline, "offline", false, "只读取本地证据")
	f.BoolVar(&a.live, "live", false, "实时读取运行配置")
	root.MarkFlagsMutuallyExclusive("offline", "live")

	f.StringVar(&a.config, "settings", "", "工具运行设置 YAML 文件")
	f.BoolVar(&a.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	f.StringVarP(&a.config, "config", "c", "", flagConfig)
	f.StringVarP(&a.source, "source", "s", "", flagSource)
	root.MarkFlagsMutuallyExclusive("source", "live")
	f.StringVarP(&a.policy, "policy", "p", "", flagPolicy)
	f.StringArrayVar(&a.selects, "select", nil, flagSelect)
	f.IntVar(&a.workers, "workers", 0, flagWorkers)
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.MarkFlagsMutuallyExclusive("config", "no-settings")
	root.AddCommand(settings.Command(nboot.Env{App: "baseline", Environ: a.env.Environ, Home: a.env.Home}, settings.Schema[bootstrap.Config]))
	root.AddCommand(a.checkCmd(), a.coverageCmd(), a.surveyCmd(), a.explainCmd(), a.checksCmd())
	localize(root)
	return root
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
	logger := slog.New(slog.DiscardHandler)
	if a.source == "" && (a.environment != "" || c.Environment != "" || a.env.Environ["GATEWORK_ENVIRONMENT"] != "" || c.Source == "" || a.live) {
		mode := cache.ModeAuto
		if a.live {
			mode = cache.ModeLive
		} else if a.offline {
			mode = cache.ModeOffline
		}
		return bootstrap.BuildEnvironment(ctx, c, nboot.Env{App: "baseline", Home: a.env.Home, Environ: a.env.Environ}, a.environment, a.envFile, mode, logger)
	}
	return bootstrap.Build(c, logger)
}

func (a *app) selector() (device.Selector, error) { return device.ParseSelector(a.selects...) }
