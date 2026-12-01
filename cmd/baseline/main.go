// Command baseline checks network device configurations against a configurable baseline.
package main

import (
	"context"
	"os"

	"github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"

	"github.com/gatework/baseline/internal/cli"
)

func main() { os.Exit(ncli.RunProcess(run)) }

func run(ctx context.Context) int {
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, os.Args[1:], cli.Env{
		Stdout: os.Stdout, Stderr: os.Stderr, Environ: bootstrap.Environ(os.Environ()), Home: home,
	})
}
