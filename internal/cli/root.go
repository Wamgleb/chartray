// Package cli wires the chartray command line.
package cli

import (
	"errors"
	"fmt"
	"io"
	"runtime/debug"

	"github.com/spf13/cobra"
)

// Build information, set with -ldflags at release time.
var (
	version = "dev"
	commit  = ""
	date    = ""
)

// Exit codes.
const (
	ExitOK = 0
	// ExitError means chartray could not finish (bad input, render error).
	ExitError = 1
	// ExitPolicy means the scan finished and found problems at or above
	// the --fail-on threshold.
	ExitPolicy = 2
)

// PolicyError is returned when findings reach the --fail-on threshold.
type PolicyError struct{ Msg string }

func (e *PolicyError) Error() string { return e.Msg }

// ExitCode maps an error returned by Execute to a process exit code.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var pe *PolicyError
	if errors.As(err, &pe) {
		return ExitPolicy
	}
	return ExitError
}

// Version returns the chartray version string.
func Version() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

// NewRootCmd builds the root command.
func NewRootCmd(out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   "chartray",
		Short: "Security X-ray for third-party Helm charts",
		Long: `chartray shows what a Helm chart will deploy into your cluster, with which
privileges, what it exposes and what runs in its images.

It renders the chart with the Helm v4 SDK, exactly like 'helm template', and
analyzes the rendered objects. No cluster access is needed for 'scan'.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(out)
	root.SetErr(errOut)
	root.AddCommand(newScanCmd(), newAuditCmd(), newDiffCmd(), newRenderCmd(), newRulesCmd(), newVersionCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the chartray version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			fmt.Fprintf(cmd.OutOrStdout(), "chartray %s", Version())
			if commit != "" {
				fmt.Fprintf(cmd.OutOrStdout(), " (%s", commit)
				if date != "" {
					fmt.Fprintf(cmd.OutOrStdout(), ", %s", date)
				}
				fmt.Fprint(cmd.OutOrStdout(), ")")
			}
			fmt.Fprintln(cmd.OutOrStdout())
			return nil
		},
	}
}
