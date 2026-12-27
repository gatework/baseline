// Command baseline checks network device configurations against a configurable baseline.
package main

import (
	"context"
	"os"

	ncboot "github.com/gatework/baseline/internal/bootstrap"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/baseline/internal/cli"
)

func main() { os.Exit(ncli.RunAppProcess("baseline", cli.OperatorCommands, nil, run)) }

func run(ctx context.Context) int {
	var limits ncboot.ServiceLimits
	ctx, err := limits.Local(ctx)
	if err != nil {
		return ncli.ExitCode(err)
	}
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, os.Args[1:], cli.Env{
		Stdout: os.Stdout, Stderr: os.Stderr, Environ: bootstrap.Environ(os.Environ()), Home: home,
	})
}
