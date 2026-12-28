package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/cli/values"
	"helm.sh/helm/v4/pkg/getter"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/audit"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/live"
	"github.com/Wamgleb/chartray/pkg/render"
	"github.com/Wamgleb/chartray/pkg/report"
	"github.com/Wamgleb/chartray/pkg/source"
	"github.com/Wamgleb/chartray/pkg/suppress"
)

// connectCluster is replaced in tests.
var connectCluster = func(s *cli.EnvSettings) (live.Cluster, error) { return live.Connect(s) }

func newAuditCmd() *cobra.Command {
	var (
		namespace      string
		kubeContext    string
		kubeconfig     string
		revision       int
		chartRef       string
		src            source.Options
		vals           values.Options
		output         string
		failOn         string
		minSeverity    string
		ruleFiles      []string
		baselineFile   string
		ignoreFile     string
		ignoreManagers []string
		maxFindings    int
	)
	cmd := &cobra.Command{
		Use:   "audit RELEASE",
		Short: "Check an installed release against the cluster (read-only)",
		Long: `Read a Helm release from the cluster and compare three states: the local chart
(with --chart), the manifest Helm recorded, and the live objects. Drift is
weighted by security impact and attributed to field managers. The audit also
checks Service endpoints, namespace Pod Security labels and runs every scan
rule on the live objects, resolving roles that bindings reference.

The audit only reads: get and list on the release's objects, HPAs,
EndpointSlices, pods behind them, the namespace and referenced roles, plus
the Helm release secret.`,
		Example: `  chartray audit ingress-nginx -n ingress-nginx
  chartray audit app -n prod --chart ./charts/app -f values-prod.yaml
  chartray audit app -n prod -o sarif --fail-on high`,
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

			settings := cli.New()
			if namespace != "" {
				settings.SetNamespace(namespace)
			}
			if kubeContext != "" {
				settings.KubeContext = kubeContext
			}
			if kubeconfig != "" {
				settings.KubeConfig = kubeconfig
			}
			cluster, err := connectCluster(settings)
			if err != nil {
				return err
			}

			opts := audit.Options{Release: args[0], Namespace: settings.Namespace(), Revision: revision, IgnoreManagers: ignoreManagers}
			if chartRef != "" {
				rel, err := cluster.Release(args[0], revision)
				if err != nil {
					return err
				}
				ch, err := source.Load(chartRef, src, settings)
				if err != nil {
					return err
				}
				v, err := vals.MergeValues(getter.All(settings))
				if err != nil {
					return fmt.Errorf("merging values: %w", err)
				}
				kv, _ := cluster.ServerVersion()
				desired, err := render.Render(cmd.Context(), ch.Chart, render.Options{
					ReleaseName: rel.Name, Namespace: rel.Namespace, Values: v, KubeVersion: kv, IsUpgrade: true,
				})
				if err != nil {
					return fmt.Errorf("rendering --chart: %w", err)
				}
				opts.Desired = desired
			}

			res, err := audit.Run(cmd.Context(), cluster, an, opts)
			if err != nil {
				return err
			}
			active, hidden, warnings := suppress.Apply(res.Findings, base, ign, now())
			shown := active[:0:0]
			for _, f := range active {
				if f.Severity >= minSev {
					shown = append(shown, f)
				}
			}
			rel := res.Release
			md := rel.Chart.Metadata
			rr := &render.Result{ReleaseName: rel.Name, Namespace: rel.Namespace, KubeVersion: res.KubeVersion, Objects: res.Live}
			rep := report.New(report.Input{
				Tool: report.Tool{Name: "chartray", Version: Version()},
				Chart: report.Chart{
					Name: md.Name, Version: md.Version, AppVersion: md.AppVersion, APIVersion: md.APIVersion,
					Ref: fmt.Sprintf("release %s/%s, revision %d", rel.Namespace, rel.Name, rel.Version), SourceKind: "release",
				},
				Render: rr, Graph: res.Graph, Findings: shown, Suppressed: hidden, Warnings: warnings,
				Rules: append(an.Rules(), audit.Rules()...),
			})
			if res.Drift != nil {
				rep.Drift = res.Drift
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
			if threshold != nil && finding.AnyAtOrAbove(active, *threshold) {
				return &PolicyError{Msg: fmt.Sprintf("findings at or above severity %q", threshold.String())}
			}
			return nil
		},
	}
	fs := cmd.Flags()
	fs.StringVarP(&namespace, "namespace", "n", "", "namespace of the release (default: HELM_NAMESPACE or kubeconfig)")
	fs.StringVar(&kubeContext, "kube-context", "", "kubeconfig context")
	fs.StringVar(&kubeconfig, "kubeconfig", "", "path to the kubeconfig file")
	fs.IntVar(&revision, "revision", 0, "release revision (default: latest)")
	fs.StringVar(&chartRef, "chart", "", "local chart to compare with the release (directory, .tgz, OCI or repo chart)")
	fs.StringVar(&src.RepoURL, "repo", "", "chart repository URL for --chart")
	fs.StringVar(&src.Version, "version", "", "chart version for --chart")
	fs.StringSliceVarP(&vals.ValueFiles, "values", "f", nil, "values file for --chart (can be repeated)")
	fs.StringArrayVar(&vals.Values, "set", nil, "set values for --chart")
	fs.StringVarP(&output, "output", "o", "table", "output format: table, json, sarif or markdown")
	fs.StringVar(&failOn, "fail-on", "none", "exit with code 2 when an unsuppressed finding has this severity or higher")
	fs.StringVar(&minSeverity, "min-severity", "info", "hide findings below this severity in the output")
	fs.StringArrayVar(&ruleFiles, "rules", nil, "extra CEL rule file (YAML), can be repeated")
	fs.StringVar(&baselineFile, "baseline", "", "hide findings listed in this baseline file")
	fs.StringVar(&ignoreFile, "ignore-file", "", "YAML file of ignores with reasons and expiry dates")
	fs.StringArrayVar(&ignoreManagers, "ignore-manager", nil, "drop drift owned only by this field manager (can be repeated), e.g. a GitOps controller")
	fs.IntVar(&maxFindings, "max-findings", 0, "markdown: list at most this many findings (0 = all)")
	return cmd
}
