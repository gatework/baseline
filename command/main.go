// Package command provides the shared process entry point for baseline.
package command

import (
	"context"
	"os"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/baseline/internal/cli"
)

// Main runs one baseline invocation.
func Main(args []string) int {
	return ncli.RunAppProcessArgs("baseline", args, Commands, nil, func(ctx context.Context) int {
		return run(ctx, args)
	})
}

func run(ctx context.Context, args []string) int {
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, args, cli.Env{
		Stdout: os.Stdout, Stderr: os.Stderr, Environ: bootstrap.Environ(os.Environ()), Home: home,
	})
}

// Commands exposes a fresh tree for offline discovery without starting the application.
func Commands() *cobra.Command {
	root := cli.OperatorCommands()
	return root
}
