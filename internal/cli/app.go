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
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/settings"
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
	noSettings bool
	quiet      bool
	json       bool
	envFile    string
	env        Env
	config     string
	source     string
	policy     string
	workers    int
}

// Run executes the command line args and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.WriteFile == nil {
		env.WriteFile = func(path string, data []byte) error { _, err := disk.WriteFile(ctx, path, data); return err }
	}
	a := &app{env: env}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()
	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	err := root.ExecuteContext(ctx)
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return term.ExitInterrupted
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
	f := root.PersistentFlags()
	f.BoolVar(&a.quiet, "quiet", false, "隐藏采集与检查进度")
	f.BoolVar(&a.json, "json", false, "以 JSON 输出")
	f.StringVar(&a.envFile, "env-file", "", "凭据文件")
	f.StringVar(&a.config, "settings", "", "工具运行设置 YAML 文件")
	f.BoolVar(&a.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	f.StringVarP(&a.config, "config", "c", "", flagConfig)
	f.StringVarP(&a.source, "source", "s", "", flagSource)
	f.StringVarP(&a.policy, "policy", "p", "", flagPolicy)
	f.StringArray("select", nil, flagSelect)
	f.IntVar(&a.workers, "parallel", 0, flagWorkers)
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.MarkFlagsMutuallyExclusive("config", "no-settings")
	root.AddCommand(settings.Command(nboot.Env{App: "baseline", Environ: a.env.Environ, Home: a.env.Home}, settings.Schema[bootstrap.Config]))
	root.AddCommand(ncli.RetiredCommand("health", "baseline check"), a.collectionStatus(), a.collectCmd(), a.checkCmd("check"), a.checkCmd("report"), a.coverageCmd(), a.surveyCmd(), a.explainCmd(), a.checksCmd())
	for _, child := range root.Commands() {
		switch child.Name() {
		case "collection", "collect", "survey":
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
	return bootstrap.BuildAt(c, slog.New(slog.DiscardHandler), a.env.Now)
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
