package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
	"github.com/Wamgleb/chartray/pkg/report"
	"github.com/Wamgleb/chartray/pkg/source"
	"github.com/Wamgleb/chartray/pkg/suppress"
	"github.com/Wamgleb/chartray/pkg/trivy"
)

// now is replaced in tests.
var now = time.Now

func newScanCmd() *cobra.Command {
	var (
		cf            chartFlags
		output        string
		failOn        string
		ruleFiles     []string
		baselineFile  string
		writeBaseline string
		ignoreFile    string
		minSeverity   string
		maxFindings   int
	)
	cmd := &cobra.Command{
		Use:   "scan CHART",
		Short: "Render a chart and analyze it without a cluster",
		Long: `Render a chart exactly like 'helm template' and analyze the rendered objects:
pod security settings, effective RBAC permissions of every workload, Service,
Ingress and NetworkPolicy wiring, external exposure, admission webhooks and
the Pod Security Standards level of every workload.

CHART is a chart directory, a packaged .tgz, an oci:// reference, or a chart
name together with --repo (or repo/chart for a repository added with helm).`,
		Example: `  chartray scan ./mychart -f values.yaml
  chartray scan oci://ghcr.io/org/charts/app --version 1.2.3 -o json
  chartray scan ./mychart -o sarif --fail-on high > chartray.sarif
  chartray scan ./mychart -o markdown > PASSPORT.md
  chartray scan ./mychart --baseline chartray-baseline.json --ignore-file .chartray-ignore.yaml`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format := strings.ToLower(output)
			switch format {
			case "table", "json", "sarif", "markdown":
			default:
				return fmt.Errorf("unknown output format %q (want table, json, sarif or markdown)", output)
			}
			var threshold *finding.Severity
			if failOn != "" && !strings.EqualFold(failOn, "none") {
				s, err := finding.ParseSeverity(failOn)
				if err != nil {
					return fmt.Errorf("--fail-on: %w", err)
				}
				threshold = &s
			}
			minSev, err := finding.ParseSeverity(minSeverity)
			if err != nil {
				return fmt.Errorf("--min-severity: %w", err)
			}
			an, err := analyze.New(analyze.Options{RuleFiles: ruleFiles})
			if err != nil {
				return err
			}
			if err := cf.setupTrivy(); err != nil {
				return err
			}
			var base *suppress.Baseline
			if baselineFile != "" {
				if base, err = suppress.LoadBaseline(baselineFile); err != nil {
					return err
				}
			}
			var ign *suppress.IgnoreFile
			if ignoreFile != "" {
				if ign, err = suppress.LoadIgnoreFile(ignoreFile); err != nil {
					return err
				}
			}

			sr, err := cf.scan(cmd.Context(), args[0], an, base, ign, minSev)
			if err != nil {
				return err
			}
			rep, all, active, warnings := sr.report, sr.all, sr.active, sr.warnings
			if writeBaseline != "" {
				if err := suppress.WriteBaseline(writeBaseline, suppress.NewBaseline(all)); err != nil {
					return fmt.Errorf("writing baseline: %w", err)
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "chartray: wrote %d finding(s) to baseline %s\n", len(all), writeBaseline)
			}

			out := cmd.OutOrStdout()
			switch format {
			case "json":
				err = report.WriteJSON(out, rep)
			case "sarif":
				err = report.WriteSARIF(out, rep)
			case "markdown":
				err = report.WriteMarkdown(out, rep, report.MarkdownOptions{MaxFindings: maxFindings})
			default:
				err = report.WriteTable(out, rep)
			}
			if err != nil {
				return err
			}
			if format != "table" {
				for _, w := range warnings {
					fmt.Fprintf(cmd.ErrOrStderr(), "chartray: warning: %s\n", w)
				}
			}
			if threshold != nil && finding.AnyAtOrAbove(active, *threshold) {
				return &PolicyError{Msg: fmt.Sprintf("findings at or above severity %q", threshold.String())}
			}
			return nil
		},
	}
	cf.add(cmd.Flags())
	cf.addTrivy(cmd.Flags())
	fs := cmd.Flags()
	fs.StringVarP(&output, "output", "o", "table", "output format: table, json, sarif or markdown (chart passport)")
	fs.IntVar(&maxFindings, "max-findings", 0, "markdown: list at most this many findings (0 = all)")
	fs.StringVar(&failOn, "fail-on", "none", "exit with code 2 when an unsuppressed finding has this severity or higher (info, low, medium, high, critical, none)")
	fs.StringVar(&minSeverity, "min-severity", "info", "hide findings below this severity in the output (does not affect --fail-on)")
	fs.StringArrayVar(&ruleFiles, "rules", nil, "extra CEL rule file (YAML), can be repeated")
	fs.StringVar(&baselineFile, "baseline", "", "hide findings listed in this baseline file (or a previous JSON report)")
	fs.StringVar(&writeBaseline, "write-baseline", "", "write all current findings to this baseline file")
	fs.StringVar(&ignoreFile, "ignore-file", "", "YAML file of ignores, each with a rule, a reason and an expiry date")
	return cmd
}

// sourceBase is the chart directory relative to the working directory, for
// SARIF file locations.
func sourceBase(ch *source.Chart) string {
	if ch.Kind != source.KindDirectory {
		return ""
	}
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(wd, ch.Path)
	if err != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}

type scanResult struct {
	report   *report.Report
	all      []finding.Finding
	active   []finding.Finding
	warnings []suppress.Warning
}

// scan loads, renders and analyzes one chart and builds its report.
func (cf *chartFlags) scan(ctx context.Context, ref string, an *analyze.Analyzer, base *suppress.Baseline, ign *suppress.IgnoreFile, minSev finding.Severity) (*scanResult, error) {
	ch, res, err := cf.load(ctx, ref)
	if err != nil {
		return nil, err
	}
	g := graph.Build(res.Objects, res.Namespace)
	all := an.Run(g)
	rules := an.Rules()
	var trivyWarnings []suppress.Warning
	if cf.trivy != nil {
		images := report.ImagesOf(g)
		templates := map[string]string{}
		for _, w := range g.Workloads() {
			t, _ := graph.PodTemplate(&g.Objects[w])
			for _, c := range graph.Containers(t) {
				if img, _ := c.Spec["image"].(string); img != "" && templates[img] == "" {
					templates[img] = g.Objects[w].Template
				}
			}
		}
		tf, warns := cf.trivy.Scan(ctx, images, templates)
		all = append(all, tf...)
		finding.Sort(all)
		for _, w := range warns {
			trivyWarnings = append(trivyWarnings, suppress.Warning(w))
		}
		rules = append(rules, trivy.Rules()...)
	}
	active, hidden, warnings := suppress.Apply(all, base, ign, now())
	warnings = append(warnings, trivyWarnings...)
	shown := active[:0:0]
	for _, f := range active {
		if f.Severity >= minSev {
			shown = append(shown, f)
		}
	}
	md := ch.Chart.Metadata
	rep := report.New(report.Input{
		Tool: report.Tool{Name: "chartray", Version: Version()},
		Chart: report.Chart{
			Name: md.Name, Version: md.Version, AppVersion: md.AppVersion, APIVersion: md.APIVersion,
			Ref: ch.Ref, SourceKind: string(ch.Kind), KubeVersion: md.KubeVersion, Deprecated: md.Deprecated,
		},
		Render:     res,
		Graph:      g,
		Findings:   shown,
		Suppressed: hidden,
		Warnings:   warnings,
		Rules:      rules,
		SourceBase: sourceBase(ch),
	})
	return &scanResult{report: rep, all: all, active: active, warnings: warnings}, nil
}
