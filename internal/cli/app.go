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
	ncli "github.com/gatework/netops/cli"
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
	f.StringVarP(&a.config, "settings", "c", "", flagConfig)
	f.BoolVar(&a.noSettings, "no-settings", false, flagNoSettings)
	f.StringVarP(&a.source, "source", "s", "", flagSource)
	f.StringVarP(&a.policy, "policy", "p", "", flagPolicy)
	f.StringArrayVar(&a.selects, "select", nil, flagSelect)
	f.IntVar(&a.workers, "workers", 0, flagWorkers)
	f.BoolVar(&a.json, "json", false, flagJSON)
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.AddCommand(settings.Command(nboot.Env{App: bootstrap.Name, Environ: a.env.Environ, Home: a.env.Home}, settings.Schema[bootstrap.Config]))
	root.AddCommand(a.checkCmd(), a.coverageCmd(), a.surveyCmd(), a.explainCmd(), a.checksCmd())
	ncli.Configure(root)
	return root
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
	return bootstrap.BuildAt(c, nil, a.env.Now)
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
