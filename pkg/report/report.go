// Package report builds the scan report and writes it as a terminal table,
// versioned JSON or SARIF 2.1.0.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
	"github.com/Wamgleb/chartray/pkg/render"
	"github.com/Wamgleb/chartray/pkg/suppress"
)

// SchemaVersion is the version of the JSON report schema. It changes when a
// field is removed or its meaning changes; adding fields does not bump it.
const SchemaVersion = "chartray.dev/report/v1alpha1"

// Report is the result of one scan.
type Report struct {
	SchemaVersion string                `json:"schemaVersion"`
	Tool          Tool                  `json:"tool"`
	Chart         Chart                 `json:"chart"`
	Render        RenderInfo            `json:"render"`
	Summary       Summary               `json:"summary"`
	Workloads     []Workload            `json:"workloads"`
	Exposure      []ExposedService      `json:"exposure"`
	Objects       []ObjectRef           `json:"objects"`
	Findings      []finding.Finding     `json:"findings"`
	Suppressed    []suppress.Suppressed `json:"suppressed"`
	Warnings      []suppress.Warning    `json:"warnings,omitempty"`

	rules []analyze.Meta
	base  string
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
	Objects    int            `json:"objects"`
	ByKind     map[string]int `json:"byKind"`
	Findings   map[string]int `json:"findings"`
	Suppressed int            `json:"suppressed"`
}

// Workload is a pod-running object with its identity and isolation.
type Workload struct {
	Kind           string            `json:"kind"`
	Namespace      string            `json:"namespace"`
	Name           string            `json:"name"`
	Template       string            `json:"template"`
	Chart          []string          `json:"chart,omitempty"`
	HookEvents     []string          `json:"hookEvents,omitempty"`
	ServiceAccount string            `json:"serviceAccount"`
	AutomountToken bool              `json:"automountToken"`
	Images         []string          `json:"images"`
	PSS            analyze.PSSResult `json:"pss"`
	// SelectedBy lists the Services that send traffic to the workload.
	SelectedBy []string `json:"selectedBy,omitempty"`
	// IsolatedBy lists the NetworkPolicies of the chart that apply to it.
	IsolatedBy []string `json:"isolatedBy,omitempty"`
}

// ExposedService is a Service reachable from outside the cluster network.
type ExposedService struct {
	Namespace string   `json:"namespace"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Internal  bool     `json:"internal,omitempty"`
	Ports     []string `json:"ports"`
	Workloads []string `json:"workloads,omitempty"`
	// Routes lists the Ingresses and routes in the chart that point to it.
	Routes []string `json:"routes,omitempty"`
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

// Input collects everything a report is built from.
type Input struct {
	Tool       Tool
	Chart      Chart
	Render     *render.Result
	Graph      *graph.Graph
	Findings   []finding.Finding
	Suppressed []suppress.Suppressed
	Warnings   []suppress.Warning
	Rules      []analyze.Meta
	// SourceBase is the chart directory relative to the working directory,
	// used to turn template paths into file paths for SARIF. Empty for
	// archives and remote charts.
	SourceBase string
}

// New assembles a report.
func New(in Input) *Report {
	res, g := in.Render, in.Graph
	r := &Report{
		SchemaVersion: SchemaVersion,
		Tool:          in.Tool,
		Chart:         in.Chart,
		Render:        RenderInfo{ReleaseName: res.ReleaseName, Namespace: res.Namespace, KubeVersion: res.KubeVersion},
		Workloads:     []Workload{},
		Exposure:      []ExposedService{},
		Objects:       make([]ObjectRef, 0, len(res.Objects)),
		Findings:      in.Findings,
		Suppressed:    in.Suppressed,
		Warnings:      in.Warnings,
		rules:         in.Rules,
		base:          in.SourceBase,
	}
	if r.Findings == nil {
		r.Findings = []finding.Finding{}
	}
	if r.Suppressed == nil {
		r.Suppressed = []suppress.Suppressed{}
	}
	byKind := map[string]int{}
	for i, o := range g.Objects {
		r.Objects = append(r.Objects, ObjectRef{
			APIVersion: o.APIVersion, Kind: o.Kind, Namespace: g.NamespaceOf(i), Name: o.Name,
			Template: o.Template, Chart: o.Chart, Hook: o.HookEvents, CRD: o.CRD,
		})
		byKind[o.Kind]++
	}
	for _, w := range g.Workloads() {
		r.Workloads = append(r.Workloads, workloadOf(g, w))
	}
	r.Exposure = exposureOf(g)
	counts := map[string]int{}
	for s, n := range finding.CountBySeverity(r.Findings) {
		counts[s.String()] = n
	}
	r.Summary = Summary{Objects: len(g.Objects), ByKind: byKind, Findings: counts, Suppressed: len(r.Suppressed)}
	return r
}

func workloadOf(g *graph.Graph, w int) Workload {
	o := &g.Objects[w]
	t, _ := graph.PodTemplate(o)
	wl := Workload{
		Kind: o.Kind, Namespace: g.NamespaceOf(w), Name: o.Name, Template: o.Template, Chart: o.Chart,
		HookEvents: o.HookEvents, ServiceAccount: graph.ServiceAccountName(t), AutomountToken: g.AutomountToken(w),
		Images: []string{}, PSS: analyze.EvaluatePSS(t),
	}
	for _, c := range graph.Containers(t) {
		if img, _ := c.Spec["image"].(string); img != "" {
			wl.Images = append(wl.Images, img)
		}
	}
	for _, e := range g.In(w, graph.Selects) {
		wl.SelectedBy = append(wl.SelectedBy, g.Objects[e.From].Name)
	}
	for _, e := range g.In(w, graph.Isolates) {
		wl.IsolatedBy = append(wl.IsolatedBy, g.Objects[e.From].Name)
	}
	return wl
}

func exposureOf(g *graph.Graph) []ExposedService {
	out := []ExposedService{}
	for _, s := range g.OfKind("Service") {
		spec := graph.MapAt(g.Objects[s].Raw, "spec")
		typ, _ := spec["type"].(string)
		ext, _ := spec["externalIPs"].([]any)
		routes := g.In(s, graph.RoutesTo)
		if typ != "LoadBalancer" && typ != "NodePort" && len(ext) == 0 && len(routes) == 0 {
			continue
		}
		if typ == "" {
			typ = "ClusterIP"
		}
		es := ExposedService{
			Namespace: g.NamespaceOf(s), Name: g.Objects[s].Name, Type: typ,
			Internal: typ == "LoadBalancer" && analyze.IsInternalLB(graph.StringMap(graph.MapAt(g.Objects[s].Raw, "metadata", "annotations"))),
			Ports:    []string{},
		}
		if len(ext) > 0 {
			es.Type += "+externalIPs"
		}
		ports, _ := spec["ports"].([]any)
		for _, p := range ports {
			pm, _ := p.(map[string]any)
			proto, _ := pm["protocol"].(string)
			if proto == "" {
				proto = "TCP"
			}
			es.Ports = append(es.Ports, fmt.Sprintf("%v/%s", pm["port"], proto))
		}
		for _, e := range g.Out(s, graph.Selects) {
			es.Workloads = append(es.Workloads, g.Objects[e.To].Kind+"/"+g.Objects[e.To].Name)
		}
		for _, e := range routes {
			es.Routes = append(es.Routes, g.Objects[e.From].Kind+"/"+g.Objects[e.From].Name)
		}
		out = append(out, es)
	}
	return out
}

// WriteJSON writes the report as indented JSON.
func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteTable writes a human-readable report.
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

	if len(r.Workloads) > 0 {
		fmt.Fprintln(w, "\nWORKLOADS")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "WORKLOAD\tSERVICE ACCOUNT\tTOKEN\tPSS\tSERVICES\tNETPOL")
		for _, wl := range r.Workloads {
			name := wl.Kind + "/" + wl.Name
			if len(wl.HookEvents) > 0 {
				name += " (hook)"
			}
			token := "no"
			if wl.AutomountToken {
				token = "mounted"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", name, wl.ServiceAccount, token, wl.PSS.Level,
				dash(strings.Join(wl.SelectedBy, ",")), dash(strings.Join(wl.IsolatedBy, ",")))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	if len(r.Exposure) > 0 {
		fmt.Fprintln(w, "\nEXPOSED OUTSIDE THE CLUSTER")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SERVICE\tTYPE\tPORTS\tROUTES\tWORKLOADS")
		for _, e := range r.Exposure {
			typ := e.Type
			if e.Internal {
				typ += " (internal)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", e.Name, typ, strings.Join(e.Ports, ","),
				dash(strings.Join(e.Routes, ",")), dash(strings.Join(e.Workloads, ",")))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	sevs := finding.Severities()
	counts := make([]string, 0, len(sevs))
	for i := len(sevs) - 1; i >= 0; i-- {
		counts = append(counts, fmt.Sprintf("%s %d", sevs[i], r.Summary.Findings[sevs[i].String()]))
	}
	fmt.Fprintf(w, "\nFindings: %d (%s)", len(r.Findings), strings.Join(counts, ", "))
	if r.Summary.Suppressed > 0 {
		fmt.Fprintf(w, ", %d suppressed", r.Summary.Suppressed)
	}
	fmt.Fprintln(w)
	for _, warn := range r.Warnings {
		fmt.Fprintf(w, "Warning: %s\n", warn)
	}

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "\nNo findings.")
		return nil
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tRULE\tRESOURCE\tDETAIL")
	for _, f := range r.Findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", strings.ToUpper(f.Severity.String()), f.RuleID, f.Resource, f.Evidence)
	}
	return tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
