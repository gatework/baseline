package cli

import (
	"context"
	"io"
	"os"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
)

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command { return (&app{}).root() }

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	return RunOperatorEnvironment(ctx, "", args, out, errOut)
}

// RunOperatorEnvironment executes one request against the server-selected environment.
func RunOperatorEnvironment(ctx context.Context, environment string, args []string, out, errOut io.Writer) int {
	home, _ := os.UserHomeDir()
	return Run(ctx, args, Env{OperatorEnvironment: environment, Stdout: out, Stderr: errOut, Environ: nboot.Environ(os.Environ()), Home: home})
}
