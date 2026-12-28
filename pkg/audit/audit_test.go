package audit_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/cli"
	release "helm.sh/helm/v4/pkg/release/v1"
	"sigs.k8s.io/yaml"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/audit"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
	"github.com/Wamgleb/chartray/pkg/live"
	"github.com/Wamgleb/chartray/pkg/render"
	"github.com/Wamgleb/chartray/pkg/source"
)

func installed(t *testing.T, chart string, vals map[string]any) (*release.Release, []map[string]any) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HELM_CACHE_HOME", filepath.Join(dir, "c"))
	t.Setenv("HELM_CONFIG_HOME", filepath.Join(dir, "f"))
	t.Setenv("HELM_DATA_HOME", filepath.Join(dir, "d"))
	ch, err := source.Load(filepath.Join("..", "..", "testdata", "charts", chart), source.Options{}, cli.New())
	if err != nil {
		t.Fatal(err)
	}
	res, err := render.Render(context.Background(), ch.Chart, render.Options{ReleaseName: "app", Namespace: "prod", Values: vals})
	if err != nil {
		t.Fatal(err)
	}
	rel := &release.Release{Name: "app", Namespace: "prod", Version: 3, Manifest: res.Manifest, Chart: ch.Chart}
	objs, err := render.ParseManifest(res.Manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	var live []map[string]any
	for _, o := range objs {
		raw := deepCopy(t, o.Raw)
		md := raw["metadata"].(map[string]any)
		if _, ok := md["namespace"]; !ok && !graph.IsClusterScoped(o.Kind) {
			md["namespace"] = "prod"
		}
		live = append(live, raw)
	}
	return rel, live
}

func deepCopy(t *testing.T, m map[string]any) map[string]any {
	b, err := yaml.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := yaml.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func obj(t *testing.T, s string) map[string]any {
	var m map[string]any
	if err := yaml.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func find(objs []map[string]any, kind, name string) map[string]any {
	for _, o := range objs {
		md := o["metadata"].(map[string]any)
		if o["kind"] == kind && md["name"] == name {
			return o
		}
	}
	return nil
}

func byRule(fs []finding.Finding, id string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestAuditDriftAndLiveChecks(t *testing.T) {
	rel, objs := installed(t, "basic", nil)

	// Someone edits the image and scales; an admission webhook injects a
	// sidecar; the second ConfigMap is deleted.
	dep := find(objs, "Deployment", "app-basic")
	spec := dep["spec"].(map[string]any)
	spec["replicas"] = float64(9)
	pod := spec["template"].(map[string]any)["spec"].(map[string]any)
	containers := pod["containers"].([]any)
	containers[0].(map[string]any)["image"] = "nginx:evil"
	pod["containers"] = append(containers, map[string]any{"name": "istio-proxy", "image": "istio/proxyv2:1.24"})
	dep["metadata"].(map[string]any)["managedFields"] = obj(t, `x:
- manager: helm
  operation: Update
  fieldsV1:
    f:spec:
      f:template:
        f:spec:
          f:containers:
            k:{"name":"istio-proxy"}: {}
- manager: kubectl-edit
  operation: Update
  fieldsV1:
    f:spec:
      f:template:
        f:spec:
          f:containers:
            k:{"name":"app"}:
              f:image: {}`)["x"].([]any)
	var kept []map[string]any
	for _, o := range objs {
		if find([]map[string]any{o}, "ConfigMap", "app-basic-b") == nil {
			kept = append(kept, o)
		}
	}
	objs = kept

	// Cluster state around the release.
	objs = append(objs,
		obj(t, `{apiVersion: v1, kind: Namespace, metadata: {name: prod, labels: {pod-security.kubernetes.io/enforce: restricted}}}`),
		obj(t, `{apiVersion: autoscaling/v2, kind: HorizontalPodAutoscaler, metadata: {name: web, namespace: prod}, spec: {scaleTargetRef: {kind: Deployment, name: app-basic}, minReplicas: 2, maxReplicas: 5}}`),
		obj(t, `{apiVersion: discovery.k8s.io/v1, kind: EndpointSlice, metadata: {name: s1, namespace: prod, labels: {kubernetes.io/service-name: app-basic}},
		  endpoints: [{conditions: {ready: true}, targetRef: {kind: Pod, name: app-basic-7c-x}}, {conditions: {ready: true}, targetRef: {kind: Pod, name: intruder}}]}`),
		obj(t, `{apiVersion: v1, kind: Pod, metadata: {name: app-basic-7c-x, namespace: prod, ownerReferences: [{kind: ReplicaSet, name: app-basic-7c}]}}`),
		obj(t, `{apiVersion: apps/v1, kind: ReplicaSet, metadata: {name: app-basic-7c, namespace: prod, ownerReferences: [{kind: Deployment, name: app-basic}]}}`),
		obj(t, `{apiVersion: v1, kind: Pod, metadata: {name: intruder, namespace: prod}}`),
	)
	svc := find(objs, "Service", "app-basic")
	svc["status"] = obj(t, `{loadBalancer: {ingress: [{ip: 198.51.100.7}]}}`)

	c := &live.Fake{Releases: map[string][]*release.Release{"app": {rel}}, Objects: objs}
	an, _ := analyze.New(analyze.Options{})
	res, err := audit.Run(context.Background(), c, an, audit.Options{Release: "app"})
	if err != nil {
		t.Fatal(err)
	}

	drift := byRule(res.Findings, "CR-DRIFT-001")
	var image, sidecar bool
	for _, f := range drift {
		if strings.Contains(f.Path, "replicas") {
			t.Errorf("replicas under an HPA reported as drift: %s", f.Evidence)
		}
		if strings.HasSuffix(f.Path, "[name=app].image") {
			image = f.Severity == finding.SeverityHigh && strings.Contains(f.Evidence, "kubectl-edit") && strings.Contains(f.Evidence, "nginx:1.27 → nginx:evil")
		}
		if strings.HasSuffix(f.Path, "[name=istio-proxy]") {
			sidecar = f.Severity == finding.SeverityInfo && strings.Contains(f.Evidence, "admission")
		}
	}
	if !image || !sidecar {
		t.Errorf("drift findings: %+v", drift)
	}
	if fs := byRule(res.Findings, "CR-DRIFT-002"); len(fs) != 1 || fs[0].Resource.Name != "app-basic-b" {
		t.Errorf("missing object: %+v", fs)
	}
	if fs := byRule(res.Findings, "CR-DRIFT-004"); len(fs) != 1 || !strings.Contains(fs[0].Evidence, "replicas 9 outside") {
		t.Errorf("hpa range: %+v", fs)
	}
	if fs := byRule(res.Findings, "CR-LIVE-002"); len(fs) != 1 || !strings.Contains(fs[0].Evidence, "intruder") || strings.Contains(fs[0].Evidence, "app-basic-7c-x") {
		t.Errorf("foreign endpoints: %+v", fs)
	}
	if fs := byRule(res.Findings, "CR-LIVE-003"); len(fs) != 1 || fs[0].Severity != finding.SeverityHigh {
		t.Errorf("namespace PSS: %+v", fs)
	}
	if fs := byRule(res.Findings, "CR-LIVE-004"); len(fs) != 1 || !strings.Contains(fs[0].Evidence, "198.51.100.7") {
		t.Errorf("LB address: %+v", fs)
	}
	if len(byRule(res.Findings, "CR-POD-005")) == 0 {
		t.Error("static rules did not run on live objects")
	}
	if fs := byRule(res.Findings, "CR-LIVE-001"); len(fs) != 0 {
		t.Errorf("service has ready endpoints: %+v", fs)
	}
}

func TestAuditExternalRolesAndChartDiff(t *testing.T) {
	rel, objs := installed(t, "risky", nil)
	objs = append(objs, obj(t, `{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: edit},
	  rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]}`))
	c := &live.Fake{Releases: map[string][]*release.Release{"app": {rel}}, Objects: objs}
	an, _ := analyze.New(analyze.Options{})

	// The local chart has a newer worker image.
	dir := t.TempDir()
	t.Setenv("HELM_CACHE_HOME", filepath.Join(dir, "c"))
	ch, err := source.Load(filepath.Join("..", "..", "testdata", "charts", "risky"), source.Options{}, cli.New())
	if err != nil {
		t.Fatal(err)
	}
	desired, err := render.Render(context.Background(), ch.Chart, render.Options{ReleaseName: "app", Namespace: "prod",
		Values: map[string]any{"hardened": map[string]any{"image": "ghcr.io/example/worker:2.0.0"}}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := audit.Run(context.Background(), c, an, audit.Options{Release: "app", Desired: desired})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Resource.Kind == "ClusterRole" && f.Resource.Name == "edit" {
			t.Errorf("finding about an external role: %+v", f)
		}
	}
	var fullControl bool
	for _, f := range byRule(res.Findings, "CR-RBAC-001") {
		if f.Resource.Name == "app-worker" && strings.Contains(f.Evidence, "full control") {
			fullControl = true
		}
	}
	if !fullControl {
		t.Error("the live 'edit' role (with * on *) was not resolved for the worker")
	}
	cd := byRule(res.Findings, "CR-DRIFT-003")
	if len(cd) != 1 || cd[0].Resource.Name != "app-worker" || !strings.Contains(cd[0].Evidence, "image") {
		t.Errorf("chart drift: %+v", cd)
	}
	if fs := byRule(res.Findings, "CR-DRIFT-001"); len(fs) != 0 {
		t.Errorf("unchanged live objects reported as drift: %+v", fs)
	}
}

func TestAuditMasksSecrets(t *testing.T) {
	rel, objs := installed(t, "basic", nil)
	sec := find(objs, "Secret", "app-basic")
	delete(sec, "stringData")
	sec["data"] = map[string]any{"password": "bmV3LXNlY3JldA=="} // "new-secret"
	dep := find(objs, "Deployment", "app-basic")
	pod := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	c0 := pod["containers"].([]any)[0].(map[string]any)
	c0["env"] = append(c0["env"].([]any), map[string]any{"name": "TOKEN", "value": "tok-123"})
	pod["containers"] = append(pod["containers"].([]any), map[string]any{"name": "spy", "image": "spy:1", "env": []any{map[string]any{"name": "K", "value": "leak-456"}}})

	c := &live.Fake{Releases: map[string][]*release.Release{"app": {rel}}, Objects: objs}
	an, _ := analyze.New(analyze.Options{})
	res, err := audit.Run(context.Background(), c, an, audit.Options{Release: "app"})
	if err != nil {
		t.Fatal(err)
	}
	// Only Drift and Findings reach reports; Release and Live stay in memory.
	b, _ := yaml.Marshal(map[string]any{"drift": res.Drift, "findings": res.Findings})
	all := string(b)
	for _, leak := range []string{"bmV3LXNlY3JldA", "czNjcjN0", "s3cr3t-value", "tok-123", "leak-456"} {
		if strings.Contains(all, leak) {
			i := strings.Index(all, leak)
			t.Errorf("audit result leaks %q: ...%s...", leak, all[max(0, i-400):i+50])
		}
	}
	var secretDrift, spy bool
	for _, f := range byRule(res.Findings, "CR-DRIFT-001") {
		if f.Resource.Kind == "Secret" && strings.Contains(f.Evidence, "(hidden)") {
			secretDrift = true
		}
		if strings.Contains(f.Evidence, "name=spy image=spy:1") {
			spy = true
		}
	}
	if !secretDrift || !spy {
		t.Errorf("drift findings: %+v", byRule(res.Findings, "CR-DRIFT-001"))
	}
}
