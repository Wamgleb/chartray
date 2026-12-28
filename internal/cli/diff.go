package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/diff"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/suppress"
)

func newDiffCmd() *cobra.Command {
	var (
		cf         chartFlags
		output     string
		failOn     string
		ruleFiles  []string
		ignoreFile string
		oldVersion string
		newVersion string
		oldValues  []string
		newValues  []string
	)
	cmd := &cobra.Command{
		Use:   "diff OLD_CHART [NEW_CHART]",
		Short: "Show what changes for security between two versions of a chart",
		Long: `Render and analyze two charts with the same values and release settings and
show new and fixed findings, API access, exposure, images, Pod Security levels
and objects that differ.

Pass two chart references (directories, archives, OCI references), or one
reference with --old-version and --new-version.`,
		Example: `  chartray diff ./chart-v1 ./chart-v2 -f values.yaml
  chartray diff ingress-nginx --repo https://kubernetes.github.io/ingress-nginx --old-version 4.11.0 --new-version 4.12.0
  chartray diff oci://ghcr.io/org/charts/app --old-version 1.2.0 --new-version 1.3.0 -o markdown --fail-on high`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			oldRef, newRef := args[0], args[0]
			if len(args) == 2 {
				newRef = args[1]
			} else if oldVersion == "" || newVersion == "" {
				return fmt.Errorf("with one chart, set both --old-version and --new-version")
			}
			format := strings.ToLower(output)
			switch format {
			case "table", "json", "markdown":
			default:
				return fmt.Errorf("unknown output format %q (want table, json or markdown)", output)
			}
			var threshold *finding.Severity
			if failOn != "" && !strings.EqualFold(failOn, "none") {
				s, err := finding.ParseSeverity(failOn)
				if err != nil {
					return fmt.Errorf("--fail-on: %w", err)
				}
				threshold = &s
			}
			an, err := analyze.New(analyze.Options{RuleFiles: ruleFiles})
			if err != nil {
				return err
			}
			if err := cf.setupTrivy(); err != nil {
				return err
			}
			var ign *suppress.IgnoreFile
			if ignoreFile != "" {
				if ign, err = suppress.LoadIgnoreFile(ignoreFile); err != nil {
					return err
				}
			}

			oldFlags, newFlags := cf, cf
			oldFlags.values.ValueFiles = append(append([]string{}, cf.values.ValueFiles...), oldValues...)
			newFlags.values.ValueFiles = append(append([]string{}, cf.values.ValueFiles...), newValues...)
			if oldVersion != "" {
				oldFlags.src.Version = oldVersion
			}
			if newVersion != "" {
				newFlags.src.Version = newVersion
			}
			oldScan, err := oldFlags.scan(cmd.Context(), oldRef, an, nil, ign, finding.SeverityInfo)
			if err != nil {
				return fmt.Errorf("old chart: %w", err)
			}
			newScan, err := newFlags.scan(cmd.Context(), newRef, an, nil, ign, finding.SeverityInfo)
			if err != nil {
				return fmt.Errorf("new chart: %w", err)
			}
			d := diff.Compare(oldScan.report, newScan.report)

			out := cmd.OutOrStdout()
			switch format {
			case "json":
				err = diff.WriteJSON(out, d)
			case "markdown":
				err = diff.WriteMarkdown(out, d)
			default:
				err = diff.WriteTable(out, d)
			}
			if err != nil {
				return err
			}
			if threshold != nil && finding.AnyAtOrAbove(d.Findings.Added, *threshold) {
				return &PolicyError{Msg: fmt.Sprintf("the new version adds findings at or above severity %q", threshold.String())}
			}
			return nil
		},
	}
	cf.add(cmd.Flags())
	cf.addTrivy(cmd.Flags())
	fs := cmd.Flags()
	fs.StringVarP(&output, "output", "o", "table", "output format: table, json or markdown")
	fs.StringVar(&failOn, "fail-on", "none", "exit with code 2 when the new version adds a finding of this severity or higher")
	fs.StringArrayVar(&ruleFiles, "rules", nil, "extra CEL rule file (YAML), can be repeated")
	fs.StringVar(&ignoreFile, "ignore-file", "", "YAML file of ignores, applied to both versions")
	fs.StringVar(&oldVersion, "old-version", "", "chart version for the old side (overrides --version)")
	fs.StringVar(&newVersion, "new-version", "", "chart version for the new side (overrides --version)")
	fs.StringSliceVar(&oldValues, "old-values", nil, "extra values file for the old side only")
	fs.StringSliceVar(&newValues, "new-values", nil, "extra values file for the new side only")
	return cmd
}
