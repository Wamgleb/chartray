package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/report"
)

func newScanCmd() *cobra.Command {
	var (
		cf     chartFlags
		output string
		failOn string
	)
	cmd := &cobra.Command{
		Use:   "scan CHART",
		Short: "Render a chart and analyze it without a cluster",
		Long: `Render a chart exactly like 'helm template' and analyze the rendered objects.

CHART is a chart directory, a packaged .tgz, an oci:// reference, or a chart
name together with --repo (or repo/chart for a repository added with helm).`,
		Example: `  chartray scan ./mychart -f values.yaml
  chartray scan oci://ghcr.io/org/charts/app --version 1.2.3 -o json
  chartray scan ingress-nginx --repo https://kubernetes.github.io/ingress-nginx --fail-on high`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format := strings.ToLower(output)
			if format != "table" && format != "json" {
				return fmt.Errorf("unknown output format %q (want table or json)", output)
			}
			var threshold *finding.Severity
			if failOn != "" && !strings.EqualFold(failOn, "none") {
				s, err := finding.ParseSeverity(failOn)
				if err != nil {
					return fmt.Errorf("--fail-on: %w", err)
				}
				threshold = &s
			}

			ch, res, err := cf.load(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			fs := analyze.Run(res.Objects, analyze.DefaultRules(), &analyze.Context{Namespace: res.Namespace})

			md := ch.Chart.Metadata
			rep := report.New(
				report.Tool{Name: "chartray", Version: Version()},
				report.Chart{
					Name: md.Name, Version: md.Version, AppVersion: md.AppVersion, APIVersion: md.APIVersion,
					Ref: ch.Ref, SourceKind: string(ch.Kind), KubeVersion: md.KubeVersion, Deprecated: md.Deprecated,
				},
				res, fs,
			)

			out := cmd.OutOrStdout()
			switch format {
			case "json":
				err = report.WriteJSON(out, rep)
			default:
				err = report.WriteTable(out, rep)
			}
			if err != nil {
				return err
			}
			if threshold != nil && finding.AnyAtOrAbove(fs, *threshold) {
				return &PolicyError{Msg: fmt.Sprintf("findings at or above severity %q", threshold.String())}
			}
			return nil
		},
	}
	cf.add(cmd.Flags())
	cmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table or json")
	cmd.Flags().StringVar(&failOn, "fail-on", "none", "exit with code 2 when a finding has this severity or higher (info, low, medium, high, critical, none)")
	return cmd
}
