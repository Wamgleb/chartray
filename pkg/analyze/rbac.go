package analyze

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
)

// PolicyRule is an RBAC rule.
type PolicyRule struct {
	APIGroups       []string `json:"apiGroups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	Verbs           []string `json:"verbs"`
	ResourceNames   []string `json:"resourceNames,omitempty"`
	NonResourceURLs []string `json:"nonResourceURLs,omitempty"`
}

// Allows reports whether the rule grants verb on group/resource.
func (r PolicyRule) Allows(group, resource, verb string) bool {
	return hasOrStar(r.APIGroups, group) && hasResource(r.Resources, resource) && hasOrStar(r.Verbs, verb)
}

func hasOrStar(list []string, v string) bool {
	for _, x := range list {
		if x == "*" || x == v {
			return true
		}
	}
	return false
}

// hasResource understands "*", "pods/*" and "*/scale".
func hasResource(list []string, res string) bool {
	base, sub, _ := strings.Cut(res, "/")
	for _, x := range list {
		if x == "*" || x == res {
			return true
		}
		xb, xs, hasSub := strings.Cut(x, "/")
		if hasSub && sub != "" && ((xb == base && xs == "*") || (xb == "*" && xs == sub)) {
			return true
		}
	}
	return false
}

func (r PolicyRule) String() string {
	if len(r.NonResourceURLs) > 0 {
		return fmt.Sprintf("%s on %s", strings.Join(r.Verbs, ","), strings.Join(r.NonResourceURLs, ","))
	}
	groups := make([]string, len(r.APIGroups))
	for i, g := range r.APIGroups {
		if g == "" {
			g = "core"
		}
		groups[i] = g
	}
	s := fmt.Sprintf("%s on %s (%s)", strings.Join(r.Verbs, ","), strings.Join(r.Resources, ","), strings.Join(groups, ","))
	if len(r.ResourceNames) > 0 {
		s += " names " + strings.Join(r.ResourceNames, ",")
	}
	return s
}

// RulesOf decodes the rules of a Role or ClusterRole object.
func RulesOf(raw map[string]any) []PolicyRule {
	list, _ := raw["rules"].([]any)
	var out []PolicyRule
	for _, r := range list {
		rm, _ := r.(map[string]any)
		out = append(out, PolicyRule{
			APIGroups:       strList(rm["apiGroups"]),
			Resources:       strList(rm["resources"]),
			Verbs:           strList(rm["verbs"]),
			ResourceNames:   strList(rm["resourceNames"]),
			NonResourceURLs: strList(rm["nonResourceURLs"]),
		})
	}
	return out
}

func strList(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// builtinRoles approximates the default user-facing ClusterRoles, so that a
// chart binding to them can be evaluated without a cluster.
var (
	writeVerbs = []string{"create", "delete", "deletecollection", "patch", "update"}
	readVerbs  = []string{"get", "list", "watch"}

	editRules = []PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods", "pods/attach", "pods/exec", "pods/portforward", "pods/proxy"}, Verbs: append(append([]string{}, writeVerbs...), readVerbs...)},
		{APIGroups: []string{""}, Resources: []string{"configmaps", "events", "persistentvolumeclaims", "replicationcontrollers", "secrets", "serviceaccounts", "services", "endpoints"}, Verbs: append(append([]string{}, writeVerbs...), readVerbs...)},
		{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, Verbs: []string{"impersonate"}},
		{APIGroups: []string{"apps", "batch", "autoscaling", "networking.k8s.io", "policy"}, Resources: []string{"deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs", "horizontalpodautoscalers", "ingresses", "networkpolicies", "poddisruptionbudgets"}, Verbs: append(append([]string{}, writeVerbs...), readVerbs...)},
	}
)

// builtinRoles approximates the default user-facing ClusterRoles, so that a
// chart binding to them can be evaluated without a cluster.
var builtinRoles = map[string][]PolicyRule{
	"cluster-admin": {{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}},
	"admin": append(append([]PolicyRule{}, editRules...),
		PolicyRule{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles", "rolebindings"}, Verbs: append(append([]string{}, writeVerbs...), readVerbs...)},
	),
	"edit": editRules,
	"view": {
		{APIGroups: []string{"", "apps", "batch"}, Resources: []string{"pods", "services", "configmaps", "endpoints", "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs"}, Verbs: readVerbs},
	},
}

// Grant is a set of rules that reached a subject through one binding.
type Grant struct {
	Binding int // object index of the binding
	Role    int // object index of the role, -1 for built-in or missing roles
	// RoleKind and RoleName come from roleRef.
	RoleKind, RoleName string
	// Namespace is where the rules apply; "" means cluster-wide.
	Namespace string
	Rules     []PolicyRule
	// Known is false when the role is neither in the chart nor built in.
	Known bool
}

// Via describes the chain for evidence text.
func (gr Grant) Via(g *graph.Graph) string {
	b := &g.Objects[gr.Binding]
	scope := "cluster-wide"
	if gr.Namespace != "" {
		scope = "in namespace " + gr.Namespace
	}
	return fmt.Sprintf("%s %s → %s %s, %s", b.Kind, b.Name, gr.RoleKind, gr.RoleName, scope)
}

// GrantsFor returns everything bound to the ServiceAccount ns/name.
func GrantsFor(g *graph.Graph, ns, name string) []Grant {
	var out []Grant
	for _, b := range g.BindingsFor(ns, name) {
		out = append(out, grantOf(g, b))
	}
	return out
}

func grantOf(g *graph.Graph, b int) Grant {
	kind, name := graph.RoleRef(&g.Objects[b])
	gr := Grant{Binding: b, Role: -1, RoleKind: kind, RoleName: name}
	if g.Objects[b].Kind == "RoleBinding" {
		gr.Namespace = g.NamespaceOf(b)
	}
	for _, e := range g.Out(b, graph.Grants) {
		gr.Role = e.To
	}
	switch {
	case gr.Role >= 0:
		gr.Rules = roleRules(g, gr.Role)
		gr.Known = true
	case kind == "ClusterRole" && builtinRoles[name] != nil:
		gr.Rules = builtinRoles[name]
		gr.Known = true
	}
	return gr
}

// roleRules returns a role's rules, including rules of chart ClusterRoles it
// aggregates.
func roleRules(g *graph.Graph, role int) []PolicyRule {
	rules := RulesOf(g.Objects[role].Raw)
	for _, e := range g.Out(role, graph.Aggregates) {
		rules = append(rules, RulesOf(g.Objects[e.To].Raw)...)
	}
	return rules
}

// capability is a class of dangerous permission.
type capability struct {
	id        string
	title     string // "can read Secrets"
	cluster   finding.Severity
	namespace finding.Severity
	// any lists (group, resource, verb) triples; one match is enough.
	any [][3]string
}

var workloadResources = []string{"pods", "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs", "replicationcontrollers"}

func triples(groups, resources, verbs []string) [][3]string {
	var out [][3]string
	for _, g := range groups {
		for _, r := range resources {
			for _, v := range verbs {
				out = append(out, [3]string{g, r, v})
			}
		}
	}
	return out
}

var capabilities = []capability{
	{id: "full-control", title: "has full control (any verb on any resource)", cluster: finding.SeverityCritical, namespace: finding.SeverityHigh,
		any: [][3]string{{"*", "*", "*"}}},
	{id: "impersonate", title: "can impersonate users, groups or service accounts", cluster: finding.SeverityCritical, namespace: finding.SeverityCritical,
		any: triples([]string{"", "authentication.k8s.io"}, []string{"users", "groups", "serviceaccounts", "uids", "userextras/*"}, []string{"impersonate"})},
	{id: "escalate", title: "can grant itself more permissions (bind or escalate roles)", cluster: finding.SeverityCritical, namespace: finding.SeverityHigh,
		any: triples([]string{"rbac.authorization.k8s.io"}, []string{"roles", "clusterroles"}, []string{"bind", "escalate"})},
	{id: "nodes-proxy", title: "can reach the kubelet API through nodes/proxy", cluster: finding.SeverityCritical, namespace: finding.SeverityCritical,
		any: triples([]string{""}, []string{"nodes/proxy"}, []string{"get", "create"})},
	{id: "read-secrets", title: "can read Secrets", cluster: finding.SeverityHigh, namespace: finding.SeverityMedium,
		any: triples([]string{""}, []string{"secrets"}, []string{"get", "list", "watch"})},
	{id: "create-workloads", title: "can create or change workloads, and so run pods as other ServiceAccounts", cluster: finding.SeverityHigh, namespace: finding.SeverityMedium,
		any: triples([]string{"", "apps", "batch"}, workloadResources, []string{"create", "update", "patch"})},
	{id: "exec", title: "can exec into or attach to pods", cluster: finding.SeverityHigh, namespace: finding.SeverityMedium,
		any: triples([]string{""}, []string{"pods/exec", "pods/attach"}, []string{"create", "get"})},
	{id: "modify-bindings", title: "can create or change role bindings", cluster: finding.SeverityHigh, namespace: finding.SeverityMedium,
		any: triples([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings", "clusterrolebindings"}, []string{"create", "update", "patch"})},
	{id: "sa-token", title: "can mint ServiceAccount tokens", cluster: finding.SeverityHigh, namespace: finding.SeverityMedium,
		any: triples([]string{""}, []string{"serviceaccounts/token"}, []string{"create"})},
	{id: "webhooks", title: "can create or change admission webhooks", cluster: finding.SeverityHigh, namespace: finding.SeverityHigh,
		any: triples([]string{"admissionregistration.k8s.io"}, []string{"mutatingwebhookconfigurations", "validatingwebhookconfigurations"}, []string{"create", "update", "patch"})},
	{id: "csr-approve", title: "can approve certificate signing requests", cluster: finding.SeverityHigh, namespace: finding.SeverityHigh,
		any: triples([]string{"certificates.k8s.io"}, []string{"certificatesigningrequests/approval"}, []string{"update", "patch"})},
}

// Hit is a capability a subject has through a grant.
type Hit struct {
	Cap   string
	Title string
	Sev   finding.Severity
	Grant Grant
	Rule  PolicyRule
	// Matched is the (group, resource, verb) that the rule allows.
	Matched [3]string
}

// Allows describes the matched permission, e.g. "list secrets".
func (h Hit) Allows() string {
	if h.Cap == "full-control" {
		return "* on *"
	}
	s := h.Matched[2] + " " + h.Matched[1]
	if len(h.Rule.ResourceNames) > 0 {
		s += " (only " + strings.Join(h.Rule.ResourceNames, ", ") + ")"
	}
	return s
}

// Capabilities lists the dangerous capabilities in a set of grants. Full
// control hides the other capabilities of the same grant.
func Capabilities(grants []Grant) []Hit {
	var out []Hit
	for _, gr := range grants {
		var hits []Hit
		for _, c := range capabilities {
			for _, r := range gr.Rules {
				if len(r.NonResourceURLs) > 0 {
					continue
				}
				var match [3]string
				matched := false
				for _, t := range c.any {
					if r.Allows(t[0], t[1], t[2]) {
						match, matched = t, true
						break
					}
				}
				if !matched {
					continue
				}
				sev := c.cluster
				if gr.Namespace != "" {
					sev = c.namespace
				}
				if len(r.ResourceNames) > 0 && sev > finding.SeverityLow {
					sev-- // limited to named objects
				}
				hits = append(hits, Hit{Cap: c.id, Title: c.title, Sev: sev, Grant: gr, Rule: r, Matched: match})
				break
			}
		}
		if len(hits) > 0 && hits[0].Cap == "full-control" {
			hits = hits[:1]
		}
		out = append(out, hits...)
	}
	return out
}

// --- rules -------------------------------------------------------------------------

// rbacWorkloadRule: effective permissions of every workload.
type rbacWorkloadRule struct{}

func (rbacWorkloadRule) Meta() Meta {
	return Meta{
		ID:          "CR-RBAC-001",
		Title:       "Workload has dangerous Kubernetes API permissions",
		Description: "Follows Pod → ServiceAccount → RoleBinding/ClusterRoleBinding → Role/ClusterRole and reports what the workload's token can do.",
		Severity:    finding.SeverityCritical,
		Category:    "rbac",
	}
}

func (r rbacWorkloadRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, w := range g.Workloads() {
		t, _ := graph.PodTemplate(&g.Objects[w])
		sa := graph.ServiceAccountName(t)
		ns := g.NamespaceOf(w)
		automount := g.AutomountToken(w)
		// One finding per capability: the strongest grant, and a count of
		// the other bindings that give the same capability.
		best := map[string]Hit{}
		others := map[string]int{}
		var order []string
		for _, h := range Capabilities(GrantsFor(g, ns, sa)) {
			cur, seen := best[h.Cap]
			switch {
			case !seen:
				best[h.Cap] = h
				order = append(order, h.Cap)
			case h.Sev > cur.Sev:
				best[h.Cap] = h
				others[h.Cap]++
			default:
				others[h.Cap]++
			}
		}
		for _, c := range order {
			h := best[c]
			sev := h.Sev
			tokenNote := ""
			if !automount {
				tokenNote = "; the token is not automounted"
				if sev > finding.SeverityLow {
					sev--
				}
			}
			also := ""
			if n := others[c]; n > 0 {
				also = fmt.Sprintf(" (and through %d more binding(s))", n)
			}
			f := newFinding(m, g, w, sev, t.SpecPath+".serviceAccountName",
				fmt.Sprintf("%s: ServiceAccount %s/%s, %s, allows %s%s%s%s",
					h.Title, ns, sa, h.Grant.Via(g), h.Allows(), also, tokenNote, hookNote(g, w)),
				"Grant the ServiceAccount only the verbs and resources it needs, in its own namespace, with resourceNames where possible.")
			f.Path = fmt.Sprintf("%s.serviceAccountName#%s", t.SpecPath, h.Cap)
			out = append(out, f)
		}
	}
	return out
}

// rbacBindingRule: bindings that grant to groups, users, or ServiceAccounts
// that no workload in the chart runs as.
type rbacBindingRule struct{}

func (rbacBindingRule) Meta() Meta {
	return Meta{
		ID:          "CR-RBAC-002",
		Title:       "Binding grants dangerous permissions outside the chart's workloads",
		Description: "A RoleBinding or ClusterRoleBinding gives dangerous permissions to a group, a user, or a ServiceAccount no workload of the chart uses.",
		Severity:    finding.SeverityCritical,
		Category:    "rbac",
	}
}

var broadGroups = map[string]bool{
	"system:authenticated":   true,
	"system:unauthenticated": true,
	"system:anonymous":       true,
	"system:serviceaccounts": true,
}

func (r rbacBindingRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	used := map[string]bool{}
	for _, w := range g.Workloads() {
		t, _ := graph.PodTemplate(&g.Objects[w])
		used[g.NamespaceOf(w)+"/"+graph.ServiceAccountName(t)] = true
	}
	var out []finding.Finding
	for _, b := range g.OfKind("RoleBinding", "ClusterRoleBinding") {
		gr := grantOf(g, b)
		hits := Capabilities([]Grant{gr})
		for si, s := range g.Subjects(b) {
			broad := (s.Kind == "Group" && broadGroups[s.Name]) || (s.Kind == "User" && s.Name == "system:anonymous")
			if s.Kind == "ServiceAccount" && used[s.Namespace+"/"+s.Name] {
				continue
			}
			if broad && (len(gr.Rules) > 0 || !gr.Known) {
				ev := fmt.Sprintf("%s %s to %s", gr.RoleKind, gr.RoleName, s)
				var caps []string
				for _, h := range hits {
					caps = append(caps, h.Title)
				}
				if len(caps) > 0 {
					ev += "; everyone in it " + strings.Join(caps, "; ")
				}
				out = append(out, newFinding(m, g, b, finding.SeverityCritical, fmt.Sprintf("subjects[%d]", si), ev,
					"Never bind roles to system:authenticated, system:unauthenticated or system:anonymous."))
				continue
			}
			for _, h := range hits {
				out = append(out, newFinding(m, g, b, h.Sev, fmt.Sprintf("subjects[%d]#%s", si, h.Cap),
					fmt.Sprintf("%s %s: %s, allows %s", s, h.Title, gr.Via(g), h.Allows()),
					"Check who this subject is and whether it needs these permissions."))
			}
		}
	}
	return out
}

// rbacWildcardRule: wildcards in roles, a review smell even when the
// specific capability is not dangerous.
type rbacWildcardRule struct{}

func (rbacWildcardRule) Meta() Meta {
	return Meta{
		ID:       "CR-RBAC-003",
		Title:    "Role uses wildcards",
		Severity: finding.SeverityMedium,
		Category: "rbac",
	}
}

func (r rbacWildcardRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, role := range g.OfKind("Role", "ClusterRole") {
		for i, pr := range RulesOf(g.Objects[role].Raw) {
			var parts []string
			for _, f := range []struct {
				name string
				list []string
			}{{"verbs", pr.Verbs}, {"resources", pr.Resources}, {"apiGroups", pr.APIGroups}} {
				for _, v := range f.list {
					if v == "*" {
						parts = append(parts, f.name)
						break
					}
				}
			}
			if len(parts) == 0 {
				continue
			}
			sev := finding.SeverityMedium
			if len(parts) == 1 && parts[0] == "apiGroups" {
				sev = finding.SeverityLow
			}
			out = append(out, newFinding(m, g, role, sev, fmt.Sprintf("rules[%d]", i),
				fmt.Sprintf("wildcard in %s: %s", strings.Join(parts, ", "), pr),
				"List the exact verbs, resources and API groups; wildcards also grant resources added later."))
		}
	}
	return out
}

// rbacAggregateRule: ClusterRoles that add permissions to built-in roles.
type rbacAggregateRule struct{}

func (rbacAggregateRule) Meta() Meta {
	return Meta{
		ID:          "CR-RBAC-004",
		Title:       "ClusterRole extends built-in roles",
		Description: "Labels rbac.authorization.k8s.io/aggregate-to-admin|edit|view add the role's rules to every user and ServiceAccount bound to those built-in roles.",
		Severity:    finding.SeverityHigh,
		Category:    "rbac",
	}
}

func (r rbacAggregateRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, role := range g.OfKind("ClusterRole") {
		labels := graph.StringMap(graph.MapAt(g.Objects[role].Raw, "metadata", "labels"))
		var targets []string
		for _, k := range graph.SortedKeys(labels) {
			if t, ok := strings.CutPrefix(k, "rbac.authorization.k8s.io/aggregate-to-"); ok && labels[k] == "true" {
				targets = append(targets, t)
			}
		}
		if len(targets) == 0 {
			continue
		}
		rules := RulesOf(g.Objects[role].Raw)
		sev := finding.SeverityLow
		var caps []string
		for _, h := range Capabilities([]Grant{{Rules: rules}}) {
			caps = append(caps, h.Title)
			if h.Sev > sev {
				sev = h.Sev
			}
		}
		if len(caps) > 0 && sev < finding.SeverityHigh {
			sev = finding.SeverityHigh
		}
		ev := fmt.Sprintf("adds %d rule(s) to built-in role(s) %s", len(rules), strings.Join(targets, ", "))
		if len(caps) > 0 {
			sort.Strings(caps)
			ev += "; everyone with those roles then " + strings.Join(caps, "; ")
		}
		out = append(out, newFinding(m, g, role, sev, "metadata.labels", ev,
			"Make sure everyone with the built-in role should get these permissions, or remove the aggregation label."))
	}
	return out
}
