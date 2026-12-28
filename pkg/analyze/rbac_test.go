package analyze

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
	"github.com/Wamgleb/chartray/pkg/render"
)

func TestPolicyRuleAllows(t *testing.T) {
	r := PolicyRule{APIGroups: []string{""}, Resources: []string{"pods/*"}, Verbs: []string{"create"}}
	if !r.Allows("", "pods/exec", "create") || r.Allows("", "pods", "create") || r.Allows("apps", "pods/exec", "create") {
		t.Error("pods/* handling is wrong")
	}
	r = PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*/scale"}, Verbs: []string{"*"}}
	if !r.Allows("apps", "deployments/scale", "patch") || r.Allows("apps", "deployments", "patch") {
		t.Error("*/scale handling is wrong")
	}
}

func TestCapabilities(t *testing.T) {
	admin := Capabilities([]Grant{{Rules: builtinRoles["cluster-admin"]}})
	if len(admin) != 1 || admin[0].Cap != "full-control" || admin[0].Sev != finding.SeverityCritical {
		t.Errorf("cluster-admin = %+v", admin)
	}
	view := Capabilities([]Grant{{Rules: builtinRoles["view"], Namespace: "x"}})
	if len(view) != 0 {
		t.Errorf("view should be harmless, got %+v", view)
	}
	named := Capabilities([]Grant{{Rules: []PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{"one"}}}}})
	if len(named) != 1 || named[0].Sev != finding.SeverityMedium || named[0].Allows() != "get secrets (only one)" {
		t.Errorf("resourceNames should lower severity: %+v", named)
	}
	ns := Capabilities([]Grant{{Rules: []PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"}}}, Namespace: "prod"}})
	if len(ns) != 1 || ns[0].Sev != finding.SeverityMedium {
		t.Errorf("namespaced secrets read = %+v", ns)
	}
	nonRes := Capabilities([]Grant{{Rules: []PolicyRule{{NonResourceURLs: []string{"*"}, Verbs: []string{"*"}}}}})
	if len(nonRes) != 0 {
		t.Errorf("non-resource URLs = %+v", nonRes)
	}
}

func TestClassifyHostPath(t *testing.T) {
	for path, want := range map[string]finding.Severity{
		"/":                     finding.SeverityCritical,
		"/var/run/docker.sock":  finding.SeverityCritical,
		"/var/run/":             finding.SeverityHigh,
		"/var/lib/kubelet/pods": finding.SeverityHigh,
		"/etc/":                 finding.SeverityHigh,
		"/var/log/pods":         finding.SeverityMedium,
		"/srv/data":             finding.SeverityLow,
		"/etcetera":             finding.SeverityLow,
	} {
		if got := classifyHostPath(path); got != want {
			t.Errorf("%s: got %v, want %v", path, got, want)
		}
	}
}

func TestWorkloadRBACDeduplicates(t *testing.T) {
	docs := []string{
		`{kind: Deployment, metadata: {name: op}, spec: {template: {spec: {serviceAccountName: op, containers: [{name: c}]}}}}`,
		`{kind: ServiceAccount, metadata: {name: op}}`,
		`{kind: ClusterRole, metadata: {name: a}, rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]}`,
		`{kind: Role, metadata: {name: b}, rules: [{apiGroups: [""], resources: [secrets], verbs: [list]}]}`,
		`{kind: ClusterRoleBinding, metadata: {name: a}, roleRef: {kind: ClusterRole, name: a}, subjects: [{kind: ServiceAccount, name: op, namespace: ns}]}`,
		`{kind: RoleBinding, metadata: {name: b}, roleRef: {kind: Role, name: b}, subjects: [{kind: ServiceAccount, name: op}]}`,
	}
	var objs []render.Object
	for _, d := range docs {
		var raw map[string]any
		if err := yaml.Unmarshal([]byte(d), &raw); err != nil {
			t.Fatal(err)
		}
		md := raw["metadata"].(map[string]any)
		objs = append(objs, render.Object{Kind: raw["kind"].(string), Name: md["name"].(string), Raw: raw})
	}
	g := graph.Build(objs, "ns")
	fs := rbacWorkloadRule{}.Check(g)
	if len(fs) != 1 {
		t.Fatalf("findings = %+v", fs)
	}
	if fs[0].Severity != finding.SeverityHigh || !strings.Contains(fs[0].Evidence, "ClusterRoleBinding a") || !strings.Contains(fs[0].Evidence, "1 more binding") {
		t.Errorf("finding = %+v", fs[0])
	}
}
