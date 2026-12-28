// Package graph links rendered objects into a typed graph: which Service
// selects which workload, which ServiceAccount a workload runs as, which
// bindings grant which roles, what a workload mounts, what routes traffic
// to a Service and which NetworkPolicies isolate a workload.
//
// Cross-resource rules (effective RBAC, dangling Services, exposure) work on
// this graph instead of on single objects.
package graph

import (
	"fmt"
	"sort"

	"github.com/Wamgleb/chartray/pkg/render"
)

// EdgeKind names a relation between two objects.
type EdgeKind string

const (
	// Selects: Service → workload whose pod template matches its selector.
	Selects EdgeKind = "selects"
	// UsesServiceAccount: workload → ServiceAccount it runs as.
	UsesServiceAccount EdgeKind = "uses-sa"
	// Grants: RoleBinding/ClusterRoleBinding → Role/ClusterRole.
	Grants EdgeKind = "grants"
	// BindsSubject: RoleBinding/ClusterRoleBinding → ServiceAccount subject.
	BindsSubject EdgeKind = "binds"
	// Mounts: workload → Secret, ConfigMap or PersistentVolumeClaim.
	Mounts EdgeKind = "mounts"
	// RoutesTo: Ingress/HTTPRoute/GRPCRoute → Service.
	RoutesTo EdgeKind = "routes-to"
	// Isolates: NetworkPolicy → workload selected by its podSelector.
	Isolates EdgeKind = "isolates"
	// Aggregates: aggregating ClusterRole → ClusterRole it picks up.
	Aggregates EdgeKind = "aggregates"
	// CallsService: webhook configuration or APIService → Service.
	CallsService EdgeKind = "calls"
)

// Edge is a directed relation between two objects.
type Edge struct {
	From   int      `json:"from"`
	To     int      `json:"to"`
	Kind   EdgeKind `json:"kind"`
	Detail string   `json:"detail,omitempty"`
}

// Graph is the object graph of one rendered chart.
type Graph struct {
	Objects []render.Object
	// Namespace is the release namespace.
	Namespace string
	Edges     []Edge

	out map[int][]int // object → edge indexes leaving it
	in  map[int][]int // object → edge indexes entering it
	ids map[string]int
}

// Build links the objects of a render result.
func Build(objs []render.Object, namespace string) *Graph {
	g := &Graph{
		Objects:   objs,
		Namespace: namespace,
		out:       map[int][]int{},
		in:        map[int][]int{},
		ids:       map[string]int{},
	}
	for i := range objs {
		key := g.key(objs[i].Kind, g.NamespaceOf(i), objs[i].Name)
		if _, dup := g.ids[key]; !dup {
			g.ids[key] = i
		}
	}
	g.linkWorkloads()
	g.linkServices()
	g.linkRBAC()
	g.linkRoutes()
	g.linkNetworkPolicies()
	g.linkAggregation()
	g.linkWebhooks()
	return g
}

func (g *Graph) key(kind, ns, name string) string { return kind + "/" + ns + "/" + name }

func (g *Graph) add(from, to int, kind EdgeKind, detail string) {
	g.Edges = append(g.Edges, Edge{From: from, To: to, Kind: kind, Detail: detail})
	idx := len(g.Edges) - 1
	g.out[from] = append(g.out[from], idx)
	g.in[to] = append(g.in[to], idx)
}

// Find returns the index of the object with this kind, namespace and name,
// or -1. For cluster-scoped kinds pass an empty namespace.
func (g *Graph) Find(kind, namespace, name string) int {
	if IsClusterScoped(kind) {
		namespace = ""
	}
	if i, ok := g.ids[g.key(kind, namespace, name)]; ok {
		return i
	}
	return -1
}

// Out returns the edges of a kind leaving object i.
func (g *Graph) Out(i int, kind EdgeKind) []Edge {
	var es []Edge
	for _, e := range g.out[i] {
		if g.Edges[e].Kind == kind {
			es = append(es, g.Edges[e])
		}
	}
	return es
}

// In returns the edges of a kind entering object i.
func (g *Graph) In(i int, kind EdgeKind) []Edge {
	var es []Edge
	for _, e := range g.in[i] {
		if g.Edges[e].Kind == kind {
			es = append(es, g.Edges[e])
		}
	}
	return es
}

// NamespaceOf returns the effective namespace of object i: its own, the
// release namespace, or "" for cluster-scoped kinds.
func (g *Graph) NamespaceOf(i int) string {
	o := &g.Objects[i]
	if IsClusterScoped(o.Kind) {
		return ""
	}
	if o.Namespace != "" {
		return o.Namespace
	}
	return g.Namespace
}

// Ref formats object i as Kind/namespace/name.
func (g *Graph) Ref(i int) string {
	o := &g.Objects[i]
	if ns := g.NamespaceOf(i); ns != "" {
		return fmt.Sprintf("%s/%s/%s", o.Kind, ns, o.Name)
	}
	return fmt.Sprintf("%s/%s", o.Kind, o.Name)
}

// Workloads returns the indexes of objects that carry a pod template.
func (g *Graph) Workloads() []int {
	var ws []int
	for i := range g.Objects {
		if _, ok := PodTemplate(&g.Objects[i]); ok {
			ws = append(ws, i)
		}
	}
	return ws
}

// OfKind returns the indexes of objects of the given kinds.
func (g *Graph) OfKind(kinds ...string) []int {
	var out []int
	for i := range g.Objects {
		for _, k := range kinds {
			if g.Objects[i].Kind == k {
				out = append(out, i)
				break
			}
		}
	}
	return out
}

// --- pod templates -----------------------------------------------------------

// Template is the pod template of a workload.
type Template struct {
	Labels map[string]string
	Spec   map[string]any
	// SpecPath is the path of Spec inside the object.
	SpecPath string
	// Annotations of the pod template.
	Annotations map[string]string
}

// PodTemplate returns the pod template of a workload.
func PodTemplate(obj *render.Object) (Template, bool) {
	var meta, spec map[string]any
	var path string
	switch obj.Kind {
	case "Pod":
		meta, spec, path = MapAt(obj.Raw, "metadata"), MapAt(obj.Raw, "spec"), "spec"
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job":
		meta = MapAt(obj.Raw, "spec", "template", "metadata")
		spec, path = MapAt(obj.Raw, "spec", "template", "spec"), "spec.template.spec"
	case "CronJob":
		meta = MapAt(obj.Raw, "spec", "jobTemplate", "spec", "template", "metadata")
		spec, path = MapAt(obj.Raw, "spec", "jobTemplate", "spec", "template", "spec"), "spec.jobTemplate.spec.template.spec"
	default:
		return Template{}, false
	}
	if spec == nil {
		return Template{}, false
	}
	return Template{
		Labels:      StringMap(MapAt(meta, "labels")),
		Annotations: StringMap(MapAt(meta, "annotations")),
		Spec:        spec,
		SpecPath:    path,
	}, true
}

// Container is a container, init container or ephemeral container.
type Container struct {
	Spec map[string]any
	Path string
	Name string
	// Kind is "initContainers", "containers" or "ephemeralContainers".
	Kind string
}

// Containers returns every container of a pod spec.
func Containers(t Template) []Container {
	var out []Container
	for _, field := range []string{"initContainers", "containers", "ephemeralContainers"} {
		list, _ := t.Spec[field].([]any)
		for i, c := range list {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			name, _ := cm["name"].(string)
			out = append(out, Container{Spec: cm, Path: fmt.Sprintf("%s.%s[%d]", t.SpecPath, field, i), Name: name, Kind: field})
		}
	}
	return out
}

// ServiceAccountName returns the ServiceAccount a pod spec runs as.
func ServiceAccountName(t Template) string {
	if s, _ := t.Spec["serviceAccountName"].(string); s != "" {
		return s
	}
	if s, _ := t.Spec["serviceAccount"].(string); s != "" {
		return s
	}
	return "default"
}

// AutomountToken reports whether the pod gets a ServiceAccount token. The
// pod setting wins over the ServiceAccount's; the default is true.
func (g *Graph) AutomountToken(workload int) bool {
	t, ok := PodTemplate(&g.Objects[workload])
	if !ok {
		return false
	}
	if v, ok := t.Spec["automountServiceAccountToken"].(bool); ok {
		return v
	}
	for _, e := range g.Out(workload, UsesServiceAccount) {
		if v, ok := g.Objects[e.To].Raw["automountServiceAccountToken"].(bool); ok {
			return v
		}
	}
	return true
}

func (g *Graph) linkWorkloads() {
	for _, w := range g.Workloads() {
		t, _ := PodTemplate(&g.Objects[w])
		ns := g.NamespaceOf(w)
		if sa := g.Find("ServiceAccount", ns, ServiceAccountName(t)); sa >= 0 {
			g.add(w, sa, UsesServiceAccount, "")
		}
		vols, _ := t.Spec["volumes"].([]any)
		for _, v := range vols {
			vm, _ := v.(map[string]any)
			g.linkVolume(w, ns, vm)
		}
		for _, c := range Containers(t) {
			g.linkEnvRefs(w, ns, c)
		}
	}
}

func (g *Graph) linkVolume(w int, ns string, vm map[string]any) {
	vname, _ := vm["name"].(string)
	if s := MapAt(vm, "secret"); s != nil {
		if n, _ := s["secretName"].(string); n != "" {
			if t := g.Find("Secret", ns, n); t >= 0 {
				g.add(w, t, Mounts, "volume "+vname)
			}
		}
	}
	if c := MapAt(vm, "configMap"); c != nil {
		if n, _ := c["name"].(string); n != "" {
			if t := g.Find("ConfigMap", ns, n); t >= 0 {
				g.add(w, t, Mounts, "volume "+vname)
			}
		}
	}
	if p := MapAt(vm, "persistentVolumeClaim"); p != nil {
		if n, _ := p["claimName"].(string); n != "" {
			if t := g.Find("PersistentVolumeClaim", ns, n); t >= 0 {
				g.add(w, t, Mounts, "volume "+vname)
			}
		}
	}
	if pr := MapAt(vm, "projected"); pr != nil {
		srcs, _ := pr["sources"].([]any)
		for _, s := range srcs {
			sm, _ := s.(map[string]any)
			if sec := MapAt(sm, "secret"); sec != nil {
				if n, _ := sec["name"].(string); n != "" {
					if t := g.Find("Secret", ns, n); t >= 0 {
						g.add(w, t, Mounts, "projected volume "+vname)
					}
				}
			}
			if cm := MapAt(sm, "configMap"); cm != nil {
				if n, _ := cm["name"].(string); n != "" {
					if t := g.Find("ConfigMap", ns, n); t >= 0 {
						g.add(w, t, Mounts, "projected volume "+vname)
					}
				}
			}
		}
	}
}

func (g *Graph) linkEnvRefs(w int, ns string, c Container) {
	envs, _ := c.Spec["env"].([]any)
	for _, e := range envs {
		em, _ := e.(map[string]any)
		if r := MapAt(em, "valueFrom", "secretKeyRef"); r != nil {
			if n, _ := r["name"].(string); n != "" {
				if t := g.Find("Secret", ns, n); t >= 0 {
					g.add(w, t, Mounts, "env of container "+c.Name)
				}
			}
		}
		if r := MapAt(em, "valueFrom", "configMapKeyRef"); r != nil {
			if n, _ := r["name"].(string); n != "" {
				if t := g.Find("ConfigMap", ns, n); t >= 0 {
					g.add(w, t, Mounts, "env of container "+c.Name)
				}
			}
		}
	}
	from, _ := c.Spec["envFrom"].([]any)
	for _, e := range from {
		em, _ := e.(map[string]any)
		if r := MapAt(em, "secretRef"); r != nil {
			if n, _ := r["name"].(string); n != "" {
				if t := g.Find("Secret", ns, n); t >= 0 {
					g.add(w, t, Mounts, "envFrom of container "+c.Name)
				}
			}
		}
		if r := MapAt(em, "configMapRef"); r != nil {
			if n, _ := r["name"].(string); n != "" {
				if t := g.Find("ConfigMap", ns, n); t >= 0 {
					g.add(w, t, Mounts, "envFrom of container "+c.Name)
				}
			}
		}
	}
}

// --- services ------------------------------------------------------------------

// ServiceSelector returns a Service's selector, or nil when it has none.
func ServiceSelector(obj *render.Object) map[string]string {
	return StringMap(MapAt(obj.Raw, "spec", "selector"))
}

// Matches reports whether labels satisfy a non-empty equality selector.
func Matches(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func (g *Graph) linkServices() {
	for _, s := range g.OfKind("Service") {
		sel := ServiceSelector(&g.Objects[s])
		if len(sel) == 0 {
			continue
		}
		ns := g.NamespaceOf(s)
		for _, w := range g.Workloads() {
			if g.NamespaceOf(w) != ns {
				continue
			}
			t, _ := PodTemplate(&g.Objects[w])
			if Matches(sel, t.Labels) {
				g.add(s, w, Selects, "")
			}
		}
	}
}

// --- RBAC ----------------------------------------------------------------------

// Subject is a RoleBinding or ClusterRoleBinding subject.
type Subject struct {
	Kind      string
	Name      string
	Namespace string
}

func (s Subject) String() string {
	if s.Namespace != "" {
		return fmt.Sprintf("%s %s/%s", s.Kind, s.Namespace, s.Name)
	}
	return fmt.Sprintf("%s %s", s.Kind, s.Name)
}

// Subjects returns the subjects of a binding. A ServiceAccount subject
// without a namespace takes the binding's namespace.
func (g *Graph) Subjects(binding int) []Subject {
	list, _ := g.Objects[binding].Raw["subjects"].([]any)
	var out []Subject
	for _, s := range list {
		sm, _ := s.(map[string]any)
		sub := Subject{Kind: str(sm["kind"]), Name: str(sm["name"]), Namespace: str(sm["namespace"])}
		if sub.Kind == "ServiceAccount" && sub.Namespace == "" {
			sub.Namespace = g.NamespaceOf(binding)
		}
		out = append(out, sub)
	}
	return out
}

// RoleRef returns the kind and name of the role a binding grants.
func RoleRef(obj *render.Object) (kind, name string) {
	r := MapAt(obj.Raw, "roleRef")
	return str(r["kind"]), str(r["name"])
}

func (g *Graph) linkRBAC() {
	for _, b := range g.OfKind("RoleBinding", "ClusterRoleBinding") {
		kind, name := RoleRef(&g.Objects[b])
		ns := g.NamespaceOf(b)
		if kind == "ClusterRole" {
			ns = ""
		}
		if r := g.Find(kind, ns, name); r >= 0 {
			g.add(b, r, Grants, "")
		}
		for _, s := range g.Subjects(b) {
			if s.Kind != "ServiceAccount" {
				continue
			}
			if sa := g.Find("ServiceAccount", s.Namespace, s.Name); sa >= 0 {
				g.add(b, sa, BindsSubject, "")
			}
		}
	}
}

// BindingsFor returns the bindings whose subjects include the ServiceAccount
// ns/name, whether or not the ServiceAccount itself is in the chart.
func (g *Graph) BindingsFor(ns, name string) []int {
	var out []int
	for _, b := range g.OfKind("RoleBinding", "ClusterRoleBinding") {
		for _, s := range g.Subjects(b) {
			if s.Kind == "ServiceAccount" && s.Namespace == ns && s.Name == name {
				out = append(out, b)
				break
			}
		}
	}
	return out
}

// --- routes ----------------------------------------------------------------------

// Backend is a Service reference from a route.
type Backend struct {
	Service string
	Port    any // number or name; nil when unset
	Path    string
}

// Backends returns the Service backends of an Ingress, HTTPRoute or GRPCRoute.
func Backends(obj *render.Object) []Backend {
	var out []Backend
	switch obj.Kind {
	case "Ingress":
		if d := MapAt(obj.Raw, "spec", "defaultBackend", "service"); d != nil {
			out = append(out, Backend{Service: str(d["name"]), Port: portOf(MapAt(d, "port")), Path: "spec.defaultBackend"})
		}
		rules, _ := MapAt(obj.Raw, "spec")["rules"].([]any)
		for ri, r := range rules {
			paths, _ := MapAt(asMap(r), "http")["paths"].([]any)
			for pi, p := range paths {
				if s := MapAt(asMap(p), "backend", "service"); s != nil {
					out = append(out, Backend{
						Service: str(s["name"]), Port: portOf(MapAt(s, "port")),
						Path: fmt.Sprintf("spec.rules[%d].http.paths[%d].backend", ri, pi),
					})
				}
			}
		}
	case "HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute":
		rules, _ := MapAt(obj.Raw, "spec")["rules"].([]any)
		for ri, r := range rules {
			refs, _ := asMap(r)["backendRefs"].([]any)
			for bi, b := range refs {
				bm := asMap(b)
				if k := str(bm["kind"]); k != "" && k != "Service" {
					continue
				}
				if gr := str(bm["group"]); gr != "" {
					continue
				}
				out = append(out, Backend{Service: str(bm["name"]), Port: bm["port"], Path: fmt.Sprintf("spec.rules[%d].backendRefs[%d]", ri, bi)})
			}
		}
	}
	return out
}

func portOf(p map[string]any) any {
	if p == nil {
		return nil
	}
	if n, ok := p["number"]; ok {
		return n
	}
	if n, ok := p["name"]; ok {
		return n
	}
	return nil
}

func (g *Graph) linkRoutes() {
	for _, r := range g.OfKind("Ingress", "HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute") {
		ns := g.NamespaceOf(r)
		for _, b := range Backends(&g.Objects[r]) {
			if s := g.Find("Service", ns, b.Service); s >= 0 {
				g.add(r, s, RoutesTo, b.Path)
			}
		}
	}
}

// --- network policies -------------------------------------------------------------

func (g *Graph) linkNetworkPolicies() {
	for _, np := range g.OfKind("NetworkPolicy") {
		ns := g.NamespaceOf(np)
		ps := MapAt(g.Objects[np].Raw, "spec", "podSelector")
		for _, w := range g.Workloads() {
			if g.NamespaceOf(w) != ns {
				continue
			}
			t, _ := PodTemplate(&g.Objects[w])
			if SelectorMatches(ps, t.Labels) {
				g.add(np, w, Isolates, "")
			}
		}
	}
}

// SelectorMatches evaluates a metav1.LabelSelector. An empty selector
// (present but with no terms) matches everything; a nil selector too, as in
// NetworkPolicy.spec.podSelector.
func SelectorMatches(sel map[string]any, labels map[string]string) bool {
	for k, v := range StringMap(MapAt(sel, "matchLabels")) {
		if labels[k] != v {
			return false
		}
	}
	exprs, _ := sel["matchExpressions"].([]any)
	for _, e := range exprs {
		em := asMap(e)
		key, op := str(em["key"]), str(em["operator"])
		var vals []string
		if vs, ok := em["values"].([]any); ok {
			for _, v := range vs {
				vals = append(vals, str(v))
			}
		}
		val, has := labels[key]
		in := false
		for _, v := range vals {
			if v == val {
				in = true
			}
		}
		switch op {
		case "In":
			if !has || !in {
				return false
			}
		case "NotIn":
			if has && in {
				return false
			}
		case "Exists":
			if !has {
				return false
			}
		case "DoesNotExist":
			if has {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// --- aggregation and webhooks ----------------------------------------------------

func (g *Graph) linkAggregation() {
	for _, cr := range g.OfKind("ClusterRole") {
		agg := MapAt(g.Objects[cr].Raw, "aggregationRule")
		if agg == nil {
			continue
		}
		sels, _ := agg["clusterRoleSelectors"].([]any)
		for _, other := range g.OfKind("ClusterRole") {
			if other == cr {
				continue
			}
			labels := StringMap(MapAt(g.Objects[other].Raw, "metadata", "labels"))
			for _, s := range sels {
				if SelectorMatches(asMap(s), labels) {
					g.add(cr, other, Aggregates, "")
					break
				}
			}
		}
	}
}

func (g *Graph) linkWebhooks() {
	for _, wc := range g.OfKind("MutatingWebhookConfiguration", "ValidatingWebhookConfiguration") {
		hooks, _ := g.Objects[wc].Raw["webhooks"].([]any)
		for _, h := range hooks {
			hm := asMap(h)
			if s := MapAt(hm, "clientConfig", "service"); s != nil {
				if t := g.Find("Service", str(s["namespace"]), str(s["name"])); t >= 0 {
					g.add(wc, t, CallsService, str(hm["name"]))
				}
			}
		}
	}
	for _, a := range g.OfKind("APIService") {
		if s := MapAt(g.Objects[a].Raw, "spec", "service"); s != nil {
			if t := g.Find("Service", str(s["namespace"]), str(s["name"])); t >= 0 {
				g.add(a, t, CallsService, "")
			}
		}
	}
}

// --- helpers ---------------------------------------------------------------------

// MapAt walks nested maps.
func MapAt(m map[string]any, keys ...string) map[string]any {
	cur := m
	for _, k := range keys {
		if cur == nil {
			return nil
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

// StringMap converts a map of strings, dropping non-string values.
func StringMap(m map[string]any) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

// SortedKeys returns the keys of a string map in order.
func SortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

var clusterScoped = map[string]bool{
	"Namespace": true, "Node": true, "PersistentVolume": true,
	"ClusterRole": true, "ClusterRoleBinding": true,
	"CustomResourceDefinition": true, "APIService": true,
	"StorageClass": true, "PriorityClass": true, "RuntimeClass": true,
	"IngressClass": true, "CSIDriver": true, "CSINode": true, "VolumeAttachment": true,
	"MutatingWebhookConfiguration": true, "ValidatingWebhookConfiguration": true,
	"ValidatingAdmissionPolicy": true, "ValidatingAdmissionPolicyBinding": true,
	"MutatingAdmissionPolicy": true, "MutatingAdmissionPolicyBinding": true,
	"PodSecurityPolicy": true, "CertificateSigningRequest": true,
	"FlowSchema": true, "PriorityLevelConfiguration": true, "GatewayClass": true,
	"ClusterIssuer": true,
}

// IsClusterScoped reports whether a kind is known to be cluster-scoped.
func IsClusterScoped(kind string) bool { return clusterScoped[kind] }
