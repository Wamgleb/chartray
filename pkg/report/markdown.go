package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
)

// MarkdownOptions tune the passport.
type MarkdownOptions struct {
	// MaxFindings caps the findings table; 0 means all.
	MaxFindings int
}

// WriteMarkdown writes the chart passport: what the chart installs, with
// which identity and privileges, what it exposes, and what is wrong with it.
// It fits a wiki page or a pull request comment.
func WriteMarkdown(w io.Writer, r *Report, opts MarkdownOptions) error {
	p := &mdWriter{w: w}
	c := r.Chart
	p.f("# Chart passport: %s %s\n\n", md(c.Name), md(c.Version))
	p.f("| | |\n|---|---|\n")
	if c.AppVersion != "" {
		p.f("| App version | %s |\n", md(c.AppVersion))
	}
	p.f("| Source | `%s` (%s) |\n", code(c.Ref), c.SourceKind)
	p.f("| Rendered as | release `%s` in namespace `%s`, Kubernetes %s |\n", code(r.Render.ReleaseName), code(r.Render.Namespace), md(r.Render.KubeVersion))
	if c.KubeVersion != "" {
		p.f("| Chart requires Kubernetes | `%s` |\n", code(c.KubeVersion))
	}
	if c.Deprecated {
		p.f("| Status | **deprecated chart** |\n")
	}
	p.f("| Scanned by | chartray %s |\n\n", md(r.Tool.Version))

	// Verdict.
	counts := r.Summary.Findings
	p.f("## Summary\n\n")
	p.f("%d findings: **%d critical**, **%d high**, %d medium, %d low, %d info",
		len(r.Findings), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"])
	if r.Summary.Suppressed > 0 {
		p.f(" (%d suppressed by baseline or ignore file)", r.Summary.Suppressed)
	}
	p.f(".\n\n")
	var top []finding.Finding
	for _, f := range r.Findings {
		if f.Severity >= finding.SeverityHigh {
			top = append(top, f)
		}
	}
	if len(top) > 0 {
		p.f("Most important:\n\n")
		for i, f := range top {
			if i == 10 {
				p.f("- and %d more high or critical findings below\n", len(top)-10)
				break
			}
			p.f("- **%s** `%s` %s: %s\n", strings.ToUpper(f.Severity.String()), f.RuleID, code2(f.Resource.String()), md(f.Evidence))
		}
		p.f("\n")
	}
	for _, warn := range r.Warnings {
		p.f("> **Warning:** %s\n\n", md(string(warn)))
	}

	// Inventory.
	p.f("## What it installs\n\n")
	kinds := make([]string, 0, len(r.Summary.ByKind))
	for k := range r.Summary.ByKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	p.f("%d objects: ", r.Summary.Objects)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		parts = append(parts, fmt.Sprintf("%s %d", k, r.Summary.ByKind[k]))
	}
	p.f("%s.\n\n", strings.Join(parts, ", "))

	var cluster []ObjectRef
	charts := map[string]bool{}
	for _, o := range r.Objects {
		if graph.IsClusterScoped(o.Kind) {
			cluster = append(cluster, o)
		}
		if len(o.Chart) > 1 {
			charts[strings.Join(o.Chart, " → ")] = true
		}
	}
	if len(cluster) > 0 {
		p.f("Cluster-wide objects (they affect the whole cluster, not only the release namespace):\n\n")
		for _, o := range cluster {
			p.f("- %s `%s`\n", o.Kind, code(o.Name))
		}
		p.f("\n")
	}
	if len(charts) > 0 {
		names := make([]string, 0, len(charts))
		for n := range charts {
			names = append(names, n)
		}
		sort.Strings(names)
		p.f("Subcharts that render objects: %s.\n\n", md(strings.Join(names, "; ")))
	}

	// Workloads.
	if len(r.Workloads) > 0 {
		p.f("## Workloads\n\n")
		p.f("| Workload | Service account | Token | Pod Security level | Blocks the next level |\n|---|---|---|---|---|\n")
		for _, wl := range r.Workloads {
			name := wl.Kind + "/" + wl.Name
			if len(wl.HookEvents) > 0 {
				name += " (hook: " + strings.Join(wl.HookEvents, ", ") + ")"
			}
			token := "not mounted"
			if wl.AutomountToken {
				token = "mounted"
			}
			blockers := wl.PSS.Baseline
			if len(blockers) == 0 {
				blockers = wl.PSS.Restricted
			}
			p.f("| %s | `%s` | %s | %s | %s |\n", md(name), code(wl.ServiceAccount), token, wl.PSS.Level, md(limitList(blockers, 4)))
		}
		p.f("\n")
	}

	// Access.
	if len(r.Access) > 0 {
		p.f("## Kubernetes API access\n\n")
		for _, a := range r.Access {
			p.f("**ServiceAccount `%s`**", code(a.ServiceAccount))
			if !a.InChart {
				p.f(" (not created by the chart)")
			}
			if len(a.Workloads) > 0 {
				p.f(", used by %s", md(strings.Join(a.Workloads, ", ")))
			}
			p.f("\n\n")
			if len(a.Capabilities) == 0 {
				if len(a.Bindings) == 0 {
					p.f("- no roles bound in the chart\n")
				} else {
					p.f("- nothing dangerous in its roles\n")
				}
			}
			for _, cp := range a.Capabilities {
				scope := "cluster-wide"
				if cp.Scope != "cluster" {
					scope = "in namespace " + cp.Scope
				}
				p.f("- %s, %s (%s)\n", md(cp.Title), scope, cp.Severity)
			}
			for _, b := range a.Bindings {
				p.f("- via %s\n", md(b))
			}
			p.f("\n")
		}
	}

	// Exposure.
	p.f("## Network exposure\n\n")
	if len(r.Exposure) == 0 {
		p.f("Nothing is exposed outside the cluster by the chart's Services or routes.\n\n")
	} else {
		p.f("| Service | Type | Ports | Routes | Workloads |\n|---|---|---|---|---|\n")
		for _, e := range r.Exposure {
			typ := e.Type
			if e.Internal {
				typ += " (internal)"
			}
			p.f("| `%s` | %s | %s | %s | %s |\n", code(e.Name), md(typ), md(strings.Join(e.Ports, ", ")),
				md(dash(strings.Join(e.Routes, ", "))), md(dash(strings.Join(e.Workloads, ", "))))
		}
		p.f("\n")
	}

	// Images.
	if len(r.Images) > 0 {
		p.f("## Images\n\n| Image | Pinned by digest | Used by |\n|---|---|---|\n")
		for _, im := range r.Images {
			pinned := "no"
			if im.Pinned {
				pinned = "yes"
			}
			p.f("| `%s` | %s | %s |\n", code(im.Ref), pinned, md(strings.Join(im.Workloads, ", ")))
		}
		p.f("\n")
	}

	// Hooks.
	if len(r.Hooks) > 0 {
		p.f("## Helm hooks\n\nThese run outside the normal release lifecycle and are easy to miss in review.\n\n")
		for _, h := range r.Hooks {
			p.f("- %s `%s` on %s\n", h.Kind, code(h.Name), md(strings.Join(h.Events, ", ")))
		}
		p.f("\n")
	}

	// Findings.
	p.f("## Findings\n\n")
	if len(r.Findings) == 0 {
		p.f("No findings.\n")
		return p.err
	}
	p.f("| Severity | Rule | Resource | Detail |\n|---|---|---|---|\n")
	for i, f := range r.Findings {
		if opts.MaxFindings > 0 && i == opts.MaxFindings {
			p.f("\n%d more findings are in the JSON report.\n", len(r.Findings)-opts.MaxFindings)
			break
		}
		p.f("| %s | `%s` | %s | %s |\n", f.Severity, f.RuleID, code2(f.Resource.String()), md(f.Evidence))
	}
	return p.err
}

type mdWriter struct {
	w   io.Writer
	err error
}

func (m *mdWriter) f(format string, args ...any) {
	if m.err != nil {
		return
	}
	_, m.err = fmt.Fprintf(m.w, format, args...)
}

// md escapes text taken from the chart for a Markdown table cell: charts are
// third-party content and must not inject markup into a PR comment.
var mdEscaper = strings.NewReplacer(
	"\\", "\\\\", "|", "\\|", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]",
	"<", "&lt;", ">", "&gt;", "\n", " ", "\r", " ",
)

func md(s string) string { return mdEscaper.Replace(s) }

// code makes text safe inside single backticks.
func code(s string) string {
	s = strings.NewReplacer("`", "'", "\n", " ", "\r", " ", "|", "\\|").Replace(s)
	return s
}

func code2(s string) string { return "`" + code(s) + "`" }

func limitList(items []string, n int) string {
	if len(items) == 0 {
		return "-"
	}
	if len(items) <= n {
		return strings.Join(items, "; ")
	}
	return strings.Join(items[:n], "; ") + fmt.Sprintf("; and %d more", len(items)-n)
}
