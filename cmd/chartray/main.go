// Command chartray is a security X-ray for third-party Helm charts.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Wamgleb/chartray/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	root := cli.NewRootCmd(os.Stdout, os.Stderr)
	err := root.ExecuteContext(ctx)
	switch code := cli.ExitCode(err); code {
	case cli.ExitOK:
	case cli.ExitPolicy:
		fmt.Fprintln(os.Stderr, "chartray:", err)
	default:
		fmt.Fprintln(os.Stderr, "Error:", err)
	}
	os.Exit(cli.ExitCode(err))
}
