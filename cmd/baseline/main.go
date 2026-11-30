// Command baseline checks network device configurations against a
// configurable, multi-vendor baseline.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/gatework/netops/bootstrap"
	nterm "github.com/gatework/netops/term"

	"github.com/gatework/baseline/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := nterm.RunQuiet(ctx, os.Stdin, os.Stderr, run)
	stop()
	os.Exit(code)
}

func run(ctx context.Context) int {
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, os.Args[1:], cli.Env{
		Stdout: os.Stdout, Stderr: os.Stderr, Environ: bootstrap.Environ(os.Environ()), Home: home,
		WriteFile: func(path string, data []byte) error { return os.WriteFile(path, data, 0o600) },
	})
}
