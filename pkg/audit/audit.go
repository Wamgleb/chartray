// Package audit checks an installed Helm release against the cluster:
// three-way drift (local chart, recorded release, live objects) with noise
// filtering and HPA awareness, who changed what (managedFields), Service
// endpoints, namespace Pod Security labels, and the static rules applied to
// the live objects with roles resolved from the cluster.
package audit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	release "helm.sh/helm/v4/pkg/release/v1"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/drift"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
	"github.com/Wamgleb/chartray/pkg/live"
	"github.com/Wamgleb/chartray/pkg/render"
)

// Options configure an audit.
type Options struct {
	Release   string
	Namespace string
	// Revision 0 audits the latest revision.
	Revision int
	// Desired is an optional local render of the chart, for the
	// "chart vs release" comparison.
	Desired *render.Result
	// HelmManagers are field managers that stand for Helm itself. A change
	// owned only by them was made at admission or by API defaults.
	HelmManagers []string
	// IgnoreManagers drop drift owned only by these managers.
	IgnoreManagers []string
}

// ObjectDrift is the drift of one object.
type ObjectDrift struct {
	Resource finding.Resource `json:"resource"`
	Template string           `json:"template,omitempty"`
	// Compared says which states: "release→cluster" or "chart→release".
	Compared string         `json:"compared"`
	Missing  bool           `json:"missing,omitempty"`
	Added    bool           `json:"added,omitempty"`
	Changes  []drift.Change `json:"changes,omitempty"`
}

// Result is the outcome of an audit.
type Result struct {
	Release     *release.Release
	KubeVersion string
	Recorded    []render.Object
	// Live holds the release's objects as they are in the cluster, plus
	// external roles referenced by its bindings.
	Live     []render.Object
	Graph    *graph.Graph
	Drift    []ObjectDrift
	Findings []finding.Finding
}

// Rules describes the findings of this package, for SARIF and docs.
func Rules() []analyze.Meta {
	return []analyze.Meta{
		{ID: "CR-DRIFT-001", Title: "Object was changed in the cluster after the release", Severity: finding.SeverityHigh, Category: "drift",
			Description: "A field of a live object differs from the manifest Helm recorded. The finding names the field manager that owns the change."},
		{ID: "CR-DRIFT-002", Title: "Object of the release is missing in the cluster", Severity: finding.SeverityHigh, Category: "drift"},
		{ID: "CR-DRIFT-003", Title: "Local chart differs from the installed release", Severity: finding.SeverityMedium, Category: "drift",
			Description: "The chart and values given with --chart render differently from what the release recorded."},
		{ID: "CR-DRIFT-004", Title: "Replicas outside the HorizontalPodAutoscaler range", Severity: finding.SeverityLow, Category: "drift"},
		{ID: "CR-LIVE-001", Title: "Service has no ready endpoints", Severity: finding.SeverityMedium, Category: "network"},
		{ID: "CR-LIVE-002", Title: "Service sends traffic to pods outside the release", Severity: finding.SeverityHigh, Category: "network"},
		{ID: "CR-LIVE-003", Title: "Namespace Pod Security level rejects or warns about a workload", Severity: finding.SeverityHigh, Category: "pod"},
		{ID: "CR-LIVE-004", Title: "LoadBalancer has an external address", Severity: finding.SeverityInfo, Category: "network"},
	}
}

func meta(id string) analyze.Meta {
	for _, m := range Rules() {
		if m.ID == id {
			return m
		}
	}
	return analyze.Meta{ID: id}
}

// Run audits a release.
func Run(ctx context.Context, c live.Cluster, an *analyze.Analyzer, opts Options) (*Result, error) {
	if len(opts.HelmManagers) == 0 {
		opts.HelmManagers = []string{"helm", "Helm"}
	}
	rel, err := c.Release(opts.Release, opts.Revision)
	if err != nil {
		return nil, err
	}
	ns := rel.Namespace
	if ns == "" {
		ns = opts.Namespace
	}
	res := &Result{Release: rel}
	if v, err := c.ServerVersion(); err == nil {
		res.KubeVersion = v
	}

	recorded, err := render.ParseManifest(rel.Manifest, nil)
	if err != nil {
		return nil, fmt.Errorf("release manifest: %w", err)
	}
	res.Recorded = recorded
	recGraph := graph.Build(recorded, ns)

	// Live objects.
	var liveObjs []render.Object
	for i, o := range recorded {
		obj, err := c.Get(ctx, o.APIVersion, o.Kind, recGraph.NamespaceOf(i), o.Name)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", recGraph.Ref(i), err)
		}
		if obj == nil {
			res.Drift = append(res.Drift, ObjectDrift{Resource: resourceOf(recGraph, i), Template: o.Template, Compared: "release→cluster", Missing: true})
			continue
		}
		lo := o
		lo.Raw = obj
		liveObjs = append(liveObjs, lo)
	}

	// Roles that the release's bindings use but the release does not ship.
	seen := map[string]bool{}
	for _, o := range liveObjs {
		if o.Kind != "RoleBinding" && o.Kind != "ClusterRoleBinding" {
			continue
		}
		kind, name := graph.RoleRef(&o)
		roleNS := ""
		if kind == "Role" {
			roleNS = o.Namespace
			if roleNS == "" {
				roleNS = ns
			}
		}
		key := kind + "/" + roleNS + "/" + name
		if seen[key] || recGraph.Find(kind, roleNS, name) >= 0 {
			continue
		}
		seen[key] = true
		obj, err := c.Get(ctx, "rbac.authorization.k8s.io/v1", kind, roleNS, name)
		if err != nil || obj == nil {
			continue
		}
		liveObjs = append(liveObjs, render.Object{APIVersion: "rbac.authorization.k8s.io/v1", Kind: kind, Name: name, Namespace: roleNS, Raw: obj, External: true, Template: "(cluster)"})
	}
	res.Live = liveObjs
	g := graph.Build(liveObjs, ns)
	res.Graph = g

	// Static rules on live objects. Findings about external objects (for
	// example wildcards inside cluster-admin) are not the release's.
	for _, f := range an.Run(g) {
		i := g.Find(f.Resource.Kind, f.Resource.Namespace, f.Resource.Name)
		if i >= 0 && g.Objects[i].External {
			continue
		}
		res.Findings = append(res.Findings, f)
	}

	hpa, err := hpaTargets(ctx, c, ns)
	if err != nil {
		return nil, err
	}
	res.driftFindings(recGraph, g, hpa, opts)
	if opts.Desired != nil {
		res.chartDrift(opts.Desired, recGraph)
	}
	if err := res.endpointFindings(ctx, c, g); err != nil {
		return nil, err
	}
	if err := res.namespacePSS(ctx, c, g, ns); err != nil {
		return nil, err
	}
	res.lbFindings(g)

	for i := range res.Findings {
		res.Findings[i].Fingerprint = res.Findings[i].ComputeFingerprint()
	}
	finding.Sort(res.Findings)
	return res, nil
}

func resourceOf(g *graph.Graph, i int) finding.Resource {
	o := &g.Objects[i]
	return finding.Resource{APIVersion: o.APIVersion, Kind: o.Kind, Namespace: g.NamespaceOf(i), Name: o.Name}
}

func newFinding(id string, g *graph.Graph, i int, sev finding.Severity, path, evidence, remediation string) finding.Finding {
	m := meta(id)
	return finding.Finding{
		RuleID: id, Title: m.Title, Severity: sev, Category: m.Category,
		Resource: resourceOf(g, i), Template: g.Objects[i].Template, Path: path,
		Evidence: evidence, Remediation: remediation, Sources: []finding.Source{finding.SourceChartray},
	}
}

// --- drift ---------------------------------------------------------------------------

type hpaRange struct {
	name     string
	min, max int
}

func hpaTargets(ctx context.Context, c live.Cluster, ns string) (map[string]hpaRange, error) {
	list, err := c.List(ctx, "autoscaling/v2", "HorizontalPodAutoscaler", ns, "")
	if err != nil {
		return nil, fmt.Errorf("listing HPAs: %w", err)
	}
	out := map[string]hpaRange{}
	for _, h := range list {
		spec := graph.MapAt(h, "spec")
		ref := graph.MapAt(spec, "scaleTargetRef")
		kind, _ := ref["kind"].(string)
		name, _ := ref["name"].(string)
		hname, _ := graph.MapAt(h, "metadata")["name"].(string)
		min := toInt(spec["minReplicas"])
		if min == 0 {
			min = 1
		}
		out[kind+"/"+name] = hpaRange{name: hname, min: min, max: toInt(spec["maxReplicas"])}
	}
	return out, nil
}

func toInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int64:
		return int(n)
	case int:
		return n
	}
	return 0
}

// changeSeverity weights a drifted field by its security impact.
func changeSeverity(kind string, p drift.Path) finding.Severity {
	switch {
	case p.HasPrefix("metadata"):
		return finding.SeverityInfo
	case kind == "Role" || kind == "ClusterRole" || kind == "RoleBinding" || kind == "ClusterRoleBinding":
		return finding.SeverityHigh
	case kind == "NetworkPolicy" || kind == "MutatingWebhookConfiguration" || kind == "ValidatingWebhookConfiguration":
		return finding.SeverityHigh
	case kind == "Service" && (p.Has("type") || p.Has("externalIPs") || p.Has("loadBalancerSourceRanges") || p.Has("ports") || p.Has("selector")):
		return finding.SeverityHigh
	}
	for _, k := range []string{"securityContext", "hostNetwork", "hostPID", "hostIPC", "hostPath", "serviceAccountName", "serviceAccount", "automountServiceAccountToken", "image", "command", "args"} {
		if p.Has(k) {
			return finding.SeverityHigh
		}
	}
	for _, k := range []string{"containers", "initContainers", "volumes", "env", "envFrom", "volumeMounts", "ports"} {
		if p.Has(k) {
			return finding.SeverityMedium
		}
	}
	return finding.SeverityLow
}

func onlyManagers(owners, set []string) bool {
	if len(owners) == 0 {
		return false
	}
	for _, o := range owners {
		found := false
		for _, s := range set {
			if o == s {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (r *Result) driftFindings(rec, g *graph.Graph, hpa map[string]hpaRange, opts Options) {
	for _, d := range r.Drift {
		if d.Missing {
			i := rec.Find(d.Resource.Kind, d.Resource.Namespace, d.Resource.Name)
			sev := finding.SeverityMedium
			if d.Resource.Kind == "NetworkPolicy" || d.Resource.Kind == "PodDisruptionBudget" {
				sev = finding.SeverityHigh
			}
			r.Findings = append(r.Findings, newFinding("CR-DRIFT-002", rec, i, sev, "",
				fmt.Sprintf("%s was deleted or never created; Helm still lists it in the release", d.Resource),
				"Find out who removed it; a helm upgrade would create it again."))
		}
	}
	recIdx := map[string]int{}
	for i := range rec.Objects {
		recIdx[rec.Ref(i)] = i
	}
	for i := range g.Objects {
		o := &g.Objects[i]
		if o.External {
			continue
		}
		ri, ok := recIdx[g.Ref(i)]
		if !ok {
			continue
		}
		changes := drift.Compare(normalizeExpected(rec.Objects[ri].Raw), o.Raw)
		h, scaled := hpa[o.Kind+"/"+o.Name]
		var kept []drift.Change
		for _, c := range changes {
			c.Managers = drift.Owners(o.Raw, c.Path)
			if scaled && c.Path.String() == "spec.replicas" {
				n := toInt(graph.MapAt(o.Raw, "spec")["replicas"])
				if h.max > 0 && (n < h.min || n > h.max) {
					r.Findings = append(r.Findings, newFinding("CR-DRIFT-004", g, i, finding.SeverityLow, "spec.replicas",
						fmt.Sprintf("replicas %d outside HorizontalPodAutoscaler %s range %d..%d", n, h.name, h.min, h.max),
						"Check the HPA and whatever else sets replicas."))
				}
				continue
			}
			if onlyManagers(c.Managers, opts.IgnoreManagers) {
				continue
			}
			kept = append(kept, c)
		}
		if len(kept) == 0 {
			continue
		}
		kept = maskChanges(o.Kind, kept)
		r.Drift = append(r.Drift, ObjectDrift{Resource: resourceOf(g, i), Template: o.Template, Compared: "release→cluster", Changes: kept})
		for _, c := range kept {
			sev := changeSeverity(o.Kind, c.Path)
			who := "unknown manager"
			if len(c.Managers) > 0 {
				who = strings.Join(c.Managers, ", ")
			}
			if onlyManagers(c.Managers, opts.HelmManagers) && c.Kind != drift.Removed {
				// Helm's own apply owns it: an admission webhook or API
				// defaulting changed it, not a person.
				sev = finding.SeverityInfo
				who += " (set at admission or by API defaults)"
			}
			var ev string
			switch c.Kind {
			case drift.Added:
				ev = fmt.Sprintf("%s added in the cluster by %s: %s", c.Field, who, c.Actual)
			case drift.Removed:
				ev = fmt.Sprintf("%s removed in the cluster (release had %s)", c.Field, c.Expected)
			default:
				ev = fmt.Sprintf("%s changed by %s: %s → %s", c.Field, who, c.Expected, c.Actual)
			}
			r.Findings = append(r.Findings, newFinding("CR-DRIFT-001", g, i, sev, c.Field, ev,
				"Put the change into the chart values, or revert it with helm upgrade."))
		}
	}
	sort.SliceStable(r.Drift, func(a, b int) bool { return r.Drift[a].Resource.String() < r.Drift[b].Resource.String() })
}

// maskChanges hides values that may be secret: Secret data, environment
// variables, and full objects (an added container could carry env values).
func maskChanges(kind string, cs []drift.Change) []drift.Change {
	for i := range cs {
		c := &cs[i]
		secret := (kind == "Secret" && (c.Path.Has("data") || c.Path.Has("stringData"))) || c.Path.Has("env") || c.Path.Has("envFrom")
		c.Expected = maskValue(c.Expected, secret)
		c.Actual = maskValue(c.Actual, secret)
	}
	return cs
}

func maskValue(v string, secret bool) string {
	if v == "" {
		return v
	}
	if secret {
		return "(hidden)"
	}
	if strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[") {
		var m map[string]any
		if json.Unmarshal([]byte(v), &m) == nil {
			var parts []string
			for _, k := range []string{"name", "image"} {
				if s, ok := m[k].(string); ok {
					parts = append(parts, k+"="+s)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " ")
			}
		}
		return "(object)"
	}
	return v
}

// normalizeExpected turns what a manifest says into what the API server
// stores, so that write-only forms are not drift. Secret stringData is
// stored base64-encoded in data.
func normalizeExpected(obj map[string]any) map[string]any {
	sd, ok := obj["stringData"].(map[string]any)
	if !ok || obj["kind"] != "Secret" {
		return obj
	}
	out := make(map[string]any, len(obj))
	for k, v := range obj {
		out[k] = v
	}
	data := map[string]any{}
	if d, ok := obj["data"].(map[string]any); ok {
		for k, v := range d {
			data[k] = v
		}
	}
	for k, v := range sd {
		data[k] = base64.StdEncoding.EncodeToString([]byte(fmt.Sprint(v)))
	}
	delete(out, "stringData")
	out["data"] = data
	return out
}

func (r *Result) chartDrift(desired *render.Result, rec *graph.Graph) {
	dg := graph.Build(desired.Objects, rec.Namespace)
	recIdx := map[string]int{}
	for i := range rec.Objects {
		if !rec.Objects[i].Hook {
			recIdx[rec.Ref(i)] = i
		}
	}
	seen := map[string]bool{}
	for i := range dg.Objects {
		if dg.Objects[i].Hook {
			continue
		}
		ref := dg.Ref(i)
		seen[ref] = true
		ri, ok := recIdx[ref]
		if !ok {
			r.Drift = append(r.Drift, ObjectDrift{Resource: resourceOf(dg, i), Template: dg.Objects[i].Template, Compared: "chart→release", Added: true})
			r.Findings = append(r.Findings, newFinding("CR-DRIFT-003", dg, i, finding.SeverityLow, "",
				ref+" is in the local chart but not in the release", "Run helm upgrade, or check the values you passed."))
			continue
		}
		changes := maskChanges(dg.Objects[i].Kind, drift.Compare(normalizeExpected(dg.Objects[i].Raw), normalizeExpected(rec.Objects[ri].Raw)))
		if len(changes) == 0 {
			continue
		}
		r.Drift = append(r.Drift, ObjectDrift{Resource: resourceOf(dg, i), Template: dg.Objects[i].Template, Compared: "chart→release", Changes: changes})
		fields := make([]string, 0, len(changes))
		sev := finding.SeverityInfo
		for _, c := range changes {
			fields = append(fields, c.Field)
			if s := changeSeverity(dg.Objects[i].Kind, c.Path); s > sev {
				sev = s
			}
		}
		if sev > finding.SeverityMedium {
			sev = finding.SeverityMedium
		}
		r.Findings = append(r.Findings, newFinding("CR-DRIFT-003", dg, i, sev, "",
			fmt.Sprintf("local chart renders %d field(s) differently from the release: %s", len(fields), limit(fields, 5)),
			"Run helm upgrade, or check the values you passed."))
	}
	for ref, ri := range recIdx {
		if !seen[ref] {
			r.Drift = append(r.Drift, ObjectDrift{Resource: resourceOf(rec, ri), Template: rec.Objects[ri].Template, Compared: "chart→release", Missing: true})
			r.Findings = append(r.Findings, newFinding("CR-DRIFT-003", rec, ri, finding.SeverityLow, "",
				ref+" is in the release but no longer in the local chart; helm upgrade would delete it", "Check that the removal is intended."))
		}
	}
}

func limit(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" and %d more", len(xs)-n)
}

// --- endpoints ---------------------------------------------------------------------------

func (r *Result) endpointFindings(ctx context.Context, c live.Cluster, g *graph.Graph) error {
	owners := map[string]bool{} // workload kind/name in the release
	for _, w := range g.Workloads() {
		owners[g.Objects[w].Kind+"/"+g.Objects[w].Name] = true
	}
	for _, s := range g.OfKind("Service") {
		if len(graph.ServiceSelector(&g.Objects[s])) == 0 {
			continue
		}
		ns := g.NamespaceOf(s)
		slices, err := c.List(ctx, "discovery.k8s.io/v1", "EndpointSlice", ns, "kubernetes.io/service-name="+g.Objects[s].Name)
		if err != nil {
			return fmt.Errorf("listing EndpointSlices: %w", err)
		}
		ready := 0
		foreign := map[string]bool{}
		for _, sl := range slices {
			eps, _ := sl["endpoints"].([]any)
			for _, e := range eps {
				em, _ := e.(map[string]any)
				if b, ok := graph.MapAt(em, "conditions")["ready"].(bool); !ok || b {
					ready++
				}
				ref := graph.MapAt(em, "targetRef")
				if k, _ := ref["kind"].(string); k != "Pod" {
					continue
				}
				pod, _ := ref["name"].(string)
				if pod == "" {
					continue
				}
				p, err := c.Get(ctx, "v1", "Pod", ns, pod)
				if err != nil {
					return err
				}
				if p != nil && !ownedBy(ctx, c, p, ns, owners) {
					foreign[pod] = true
				}
			}
		}
		if ready == 0 {
			r.Findings = append(r.Findings, newFinding("CR-LIVE-001", g, s, finding.SeverityMedium, "",
				"no ready endpoints: the selector matches no ready pod", "Check the selector and the pods' readiness."))
		}
		if len(foreign) > 0 {
			names := make([]string, 0, len(foreign))
			for p := range foreign {
				names = append(names, p)
			}
			sort.Strings(names)
			r.Findings = append(r.Findings, newFinding("CR-LIVE-002", g, s, finding.SeverityHigh, "spec.selector",
				fmt.Sprintf("endpoints include pods that no workload of the release owns: %s", limit(names, 5)),
				"Make the selector specific to this release, for example with app.kubernetes.io/instance."))
		}
	}
	return nil
}

// ownedBy follows pod → ReplicaSet → Deployment, or pod → StatefulSet,
// DaemonSet or Job, and reports whether a release workload owns the pod.
func ownedBy(ctx context.Context, c live.Cluster, pod map[string]any, ns string, owners map[string]bool) bool {
	refs, _ := graph.MapAt(pod, "metadata")["ownerReferences"].([]any)
	for _, ref := range refs {
		rm, _ := ref.(map[string]any)
		kind, _ := rm["kind"].(string)
		name, _ := rm["name"].(string)
		if owners[kind+"/"+name] {
			return true
		}
		if kind == "ReplicaSet" {
			rs, err := c.Get(ctx, "apps/v1", "ReplicaSet", ns, name)
			if err == nil && rs != nil && ownedBy(ctx, c, rs, ns, owners) {
				return true
			}
		}
	}
	md := graph.MapAt(pod, "metadata")
	name, _ := md["name"].(string)
	return owners["Pod/"+name]
}

// --- namespace Pod Security -----------------------------------------------------------

var pssOrder = map[string]int{analyze.PSSPrivileged: 0, analyze.PSSBaseline: 1, analyze.PSSRestricted: 2}

func (r *Result) namespacePSS(ctx context.Context, c live.Cluster, g *graph.Graph, ns string) error {
	nsObj, err := c.Get(ctx, "v1", "Namespace", "", ns)
	if err != nil {
		return fmt.Errorf("reading namespace: %w", err)
	}
	if nsObj == nil {
		return nil
	}
	labels := graph.StringMap(graph.MapAt(nsObj, "metadata", "labels"))
	for _, w := range g.Workloads() {
		if g.Objects[w].Hook {
			continue
		}
		t, _ := graph.PodTemplate(&g.Objects[w])
		lvl := analyze.EvaluatePSS(t)
		for _, mode := range []string{"enforce", "warn", "audit"} {
			want := labels["pod-security.kubernetes.io/"+mode]
			if want == "" || pssOrder[lvl.Level] >= pssOrder[want] {
				continue
			}
			sev := finding.SeverityLow
			what := "the API server warns on every change"
			if mode == "enforce" {
				sev, what = finding.SeverityHigh, "new pods will be rejected, so a restart or rollout breaks it"
			} else if mode == "audit" {
				what = "violations go to the audit log"
			}
			blockers := lvl.Baseline
			if want == analyze.PSSRestricted && len(blockers) == 0 {
				blockers = lvl.Restricted
			}
			r.Findings = append(r.Findings, newFinding("CR-LIVE-003", g, w, sev, "#"+mode,
				fmt.Sprintf("namespace %s has %s=%s but the workload is %s; %s (%s)", ns, mode, want, lvl.Level, what, limit(blockers, 3)),
				"Fix the blocking fields in the chart values, or run the workload in another namespace."))
			break
		}
	}
	return nil
}

// --- load balancers --------------------------------------------------------------------

func (r *Result) lbFindings(g *graph.Graph) {
	for _, s := range g.OfKind("Service") {
		ing, _ := graph.MapAt(g.Objects[s].Raw, "status", "loadBalancer")["ingress"].([]any)
		var addrs []string
		for _, i := range ing {
			im, _ := i.(map[string]any)
			if ip, _ := im["ip"].(string); ip != "" {
				addrs = append(addrs, ip)
			}
			if h, _ := im["hostname"].(string); h != "" {
				addrs = append(addrs, h)
			}
		}
		if len(addrs) > 0 {
			r.Findings = append(r.Findings, newFinding("CR-LIVE-004", g, s, finding.SeverityInfo, "status.loadBalancer",
				"reachable at "+strings.Join(addrs, ", "), "Confirm who should reach this address."))
		}
	}
}
