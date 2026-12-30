package cli

import (
	"context"
	"io"
	"os"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
)

// NativeCommands includes local report files, which are never linked operations.
func NativeCommands() *cobra.Command { return (&app{}).root() }

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command { return (&app{env: Env{linked: true}}).root() }

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	return RunOperatorEnvironment(ctx, "", args, out, errOut)
}

// RunOperatorEnvironment executes one request against the server-selected environment.
func RunOperatorEnvironment(ctx context.Context, environment string, args []string, out, errOut io.Writer) int {
	home, _ := os.UserHomeDir()
	environ := nboot.Environ(os.Environ())
	if environ["GATEWORK_HOME"] != "" && environ["GATEWORK_ENVIRONMENT"] == "" {
		environ["GATEWORK_ENVIRONMENT"] = ncli.InvocationEnvironment(OperatorCommands, args, environment)
	}
	return Run(ctx, args, Env{linked: true, OperatorEnvironment: environment, Stdout: out, Stderr: errOut, Environ: environ, Home: home})
}
