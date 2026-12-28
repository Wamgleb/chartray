// Package report builds the scan report and writes it as a terminal table
// or as versioned JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/render"
)

// SchemaVersion is the version of the JSON report schema. It changes when a
// field is removed or its meaning changes; adding fields does not bump it.
const SchemaVersion = "chartray.dev/report/v1alpha1"

// Report is the result of one scan.
type Report struct {
	SchemaVersion string            `json:"schemaVersion"`
	Tool          Tool              `json:"tool"`
	Chart         Chart             `json:"chart"`
	Render        RenderInfo        `json:"render"`
	Summary       Summary           `json:"summary"`
	Objects       []ObjectRef       `json:"objects"`
	Findings      []finding.Finding `json:"findings"`
}

// Tool describes the chartray build.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Chart describes the scanned chart.
type Chart struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	AppVersion  string `json:"appVersion,omitempty"`
	APIVersion  string `json:"apiVersion"`
	Ref         string `json:"ref"`
	SourceKind  string `json:"sourceKind"`
	KubeVersion string `json:"kubeVersion,omitempty"` // Chart.yaml constraint
	Deprecated  bool   `json:"deprecated,omitempty"`
}

// RenderInfo records the inputs that shaped the render.
type RenderInfo struct {
	ReleaseName string `json:"releaseName"`
	Namespace   string `json:"namespace"`
	KubeVersion string `json:"kubeVersion,omitempty"`
}

// Summary counts objects and findings.
type Summary struct {
	Objects  int            `json:"objects"`
	ByKind   map[string]int `json:"byKind"`
	Findings map[string]int `json:"findings"`
}

// ObjectRef is the inventory entry for a rendered object. It never carries
// object content, so Secret data cannot leak through it.
type ObjectRef struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Namespace  string   `json:"namespace,omitempty"`
	Name       string   `json:"name"`
	Template   string   `json:"template"`
	Chart      []string `json:"chart,omitempty"`
	Hook       []string `json:"hookEvents,omitempty"`
	CRD        bool     `json:"crd,omitempty"`
}

// New assembles a report.
func New(tool Tool, chart Chart, res *render.Result, fs []finding.Finding) *Report {
	r := &Report{
		SchemaVersion: SchemaVersion,
		Tool:          tool,
		Chart:         chart,
		Render: RenderInfo{
			ReleaseName: res.ReleaseName,
			Namespace:   res.Namespace,
			KubeVersion: res.KubeVersion,
		},
		Objects:  make([]ObjectRef, 0, len(res.Objects)),
		Findings: fs,
	}
	if r.Findings == nil {
		r.Findings = []finding.Finding{}
	}
	byKind := map[string]int{}
	for _, o := range res.Objects {
		ns := o.Namespace
		r.Objects = append(r.Objects, ObjectRef{
			APIVersion: o.APIVersion, Kind: o.Kind, Namespace: ns, Name: o.Name,
			Template: o.Template, Chart: o.Chart, Hook: o.HookEvents, CRD: o.CRD,
		})
		byKind[o.Kind]++
	}
	counts := map[string]int{}
	for s, n := range finding.CountBySeverity(fs) {
		counts[s.String()] = n
	}
	r.Summary = Summary{Objects: len(res.Objects), ByKind: byKind, Findings: counts}
	return r
}

// WriteJSON writes the report as indented JSON.
func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteTable writes a human-readable summary and findings table.
func WriteTable(w io.Writer, r *Report) error {
	fmt.Fprintf(w, "Chart:   %s %s", r.Chart.Name, r.Chart.Version)
	if r.Chart.AppVersion != "" {
		fmt.Fprintf(w, " (app %s)", r.Chart.AppVersion)
	}
	fmt.Fprintf(w, "\nSource:  %s (%s)\n", r.Chart.Ref, r.Chart.SourceKind)
	fmt.Fprintf(w, "Release: %s in namespace %s", r.Render.ReleaseName, r.Render.Namespace)
	if r.Render.KubeVersion != "" {
		fmt.Fprintf(w, ", Kubernetes %s", r.Render.KubeVersion)
	}
	fmt.Fprintln(w)

	kinds := make([]string, 0, len(r.Summary.ByKind))
	for k := range r.Summary.ByKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		parts = append(parts, fmt.Sprintf("%s %d", k, r.Summary.ByKind[k]))
	}
	fmt.Fprintf(w, "Objects: %d", r.Summary.Objects)
	if len(parts) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(parts, ", "))
	}
	fmt.Fprintln(w)

	sevs := finding.Severities()
	counts := make([]string, 0, len(sevs))
	for i := len(sevs) - 1; i >= 0; i-- {
		counts = append(counts, fmt.Sprintf("%s %d", sevs[i], r.Summary.Findings[sevs[i].String()]))
	}
	fmt.Fprintf(w, "Findings: %d (%s)\n", len(r.Findings), strings.Join(counts, ", "))

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "\nNo findings.")
		return nil
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tRULE\tRESOURCE\tTEMPLATE\tDETAIL")
	for _, f := range r.Findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			strings.ToUpper(f.Severity.String()), f.RuleID, f.Resource, f.Template, f.Evidence)
	}
	return tw.Flush()
}
