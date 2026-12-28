package graph_test

import (
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/Wamgleb/chartray/pkg/graph"
	"github.com/Wamgleb/chartray/pkg/render"
)

func objs(t *testing.T, docs ...string) []render.Object {
	t.Helper()
	var out []render.Object
	for _, d := range docs {
		var raw map[string]any
		if err := yaml.Unmarshal([]byte(d), &raw); err != nil {
			t.Fatal(err)
		}
		md, _ := raw["metadata"].(map[string]any)
		name, _ := md["name"].(string)
		ns, _ := md["namespace"].(string)
		kind, _ := raw["kind"].(string)
		out = append(out, render.Object{Kind: kind, Name: name, Namespace: ns, Raw: raw})
	}
	return out
}

const deploy = `
kind: Deployment
metadata: {name: web}
spec:
  template:
    metadata: {labels: {app: web, tier: front}}
    spec:
      serviceAccountName: web
      containers:
        - name: app
          envFrom: [{secretRef: {name: creds}}]
          env:
            - name: X
              valueFrom: {configMapKeyRef: {name: cfg, key: x}}
      volumes:
        - name: tls
          secret: {secretName: tls}
        - name: data
          persistentVolumeClaim: {claimName: data}`

func TestEdges(t *testing.T) {
	g := graph.Build(objs(t,
		deploy,
		`{kind: ServiceAccount, metadata: {name: web}}`,
		`{kind: Secret, metadata: {name: creds}}`,
		`{kind: Secret, metadata: {name: tls}}`,
		`{kind: ConfigMap, metadata: {name: cfg}}`,
		`{kind: PersistentVolumeClaim, metadata: {name: data}}`,
		`{kind: Service, metadata: {name: web}, spec: {selector: {app: web}}}`,
		`{kind: Service, metadata: {name: other-ns, namespace: elsewhere}, spec: {selector: {app: web}}}`,
		`{kind: Ingress, metadata: {name: web}, spec: {rules: [{http: {paths: [{backend: {service: {name: web, port: {number: 80}}}}]}}]}}`,
		`{kind: NetworkPolicy, metadata: {name: np}, spec: {podSelector: {matchExpressions: [{key: tier, operator: In, values: [front]}]}}}`,
		`{kind: NetworkPolicy, metadata: {name: none}, spec: {podSelector: {matchLabels: {app: db}}}}`,
		`{kind: Role, metadata: {name: r}}`,
		`{kind: RoleBinding, metadata: {name: rb}, roleRef: {kind: Role, name: r}, subjects: [{kind: ServiceAccount, name: web}]}`,
	), "prod")

	w := g.Find("Deployment", "prod", "web")
	if w < 0 {
		t.Fatal("deployment not indexed in the release namespace")
	}
	if es := g.Out(w, graph.UsesServiceAccount); len(es) != 1 {
		t.Errorf("uses-sa edges = %v", es)
	}
	if es := g.Out(w, graph.Mounts); len(es) != 4 {
		t.Errorf("mount edges = %d, want 4 (envFrom secret, configMapKeyRef, secret volume, pvc)", len(es))
	}
	if es := g.In(w, graph.Selects); len(es) != 1 || g.Objects[es[0].From].Name != "web" {
		t.Errorf("selects edges = %v (the Service in another namespace must not match)", es)
	}
	if es := g.In(w, graph.Isolates); len(es) != 1 || g.Objects[es[0].From].Name != "np" {
		t.Errorf("isolates edges = %v", es)
	}
	svc := g.Find("Service", "prod", "web")
	if es := g.In(svc, graph.RoutesTo); len(es) != 1 {
		t.Errorf("routes-to edges = %v", es)
	}
	rb := g.Find("RoleBinding", "prod", "rb")
	if len(g.Out(rb, graph.Grants)) != 1 || len(g.Out(rb, graph.BindsSubject)) != 1 {
		t.Errorf("binding edges: grants=%v binds=%v", g.Out(rb, graph.Grants), g.Out(rb, graph.BindsSubject))
	}
	if subs := g.Subjects(rb); len(subs) != 1 || subs[0].Namespace != "prod" {
		t.Errorf("subject namespace not defaulted: %+v", subs)
	}
	if got := g.BindingsFor("prod", "web"); len(got) != 1 {
		t.Errorf("BindingsFor = %v", got)
	}
}

func TestClusterScopedAndAutomount(t *testing.T) {
	g := graph.Build(objs(t,
		`{kind: ClusterRole, metadata: {name: cr, namespace: ignored}}`,
		`{kind: ServiceAccount, metadata: {name: quiet}, automountServiceAccountToken: false}`,
		`{kind: Pod, metadata: {name: a}, spec: {serviceAccountName: quiet, containers: [{name: c}]}}`,
		`{kind: Pod, metadata: {name: b}, spec: {serviceAccountName: quiet, automountServiceAccountToken: true, containers: [{name: c}]}}`,
		`{kind: Pod, metadata: {name: c}, spec: {containers: [{name: c}]}}`,
	), "prod")
	if g.Find("ClusterRole", "", "cr") < 0 || g.NamespaceOf(0) != "" {
		t.Error("cluster-scoped kind keeps a namespace")
	}
	for name, want := range map[string]bool{"a": false, "b": true, "c": true} {
		if got := g.AutomountToken(g.Find("Pod", "prod", name)); got != want {
			t.Errorf("pod %s automount = %v, want %v", name, got, want)
		}
	}
}

func TestSelectorMatches(t *testing.T) {
	labels := map[string]string{"app": "web", "env": "prod"}
	cases := []struct {
		sel  string
		want bool
	}{
		{`{}`, true},
		{`{matchLabels: {app: web}}`, true},
		{`{matchLabels: {app: db}}`, false},
		{`{matchExpressions: [{key: env, operator: NotIn, values: [dev]}]}`, true},
		{`{matchExpressions: [{key: env, operator: In, values: [dev]}]}`, false},
		{`{matchExpressions: [{key: team, operator: DoesNotExist}]}`, true},
		{`{matchExpressions: [{key: team, operator: Exists}]}`, false},
		{`{matchExpressions: [{key: team, operator: Bogus}]}`, false},
	}
	for _, c := range cases {
		var sel map[string]any
		if err := yaml.Unmarshal([]byte(c.sel), &sel); err != nil {
			t.Fatal(err)
		}
		if got := graph.SelectorMatches(sel, labels); got != c.want {
			t.Errorf("%s: got %v", c.sel, got)
		}
	}
	if graph.Matches(nil, labels) {
		t.Error("an empty Service selector must not match")
	}
}

func TestHTTPRouteBackends(t *testing.T) {
	o := objs(t, `
kind: HTTPRoute
metadata: {name: r}
spec:
  rules:
    - backendRefs:
        - {name: web, port: 80}
        - {name: bucket, kind: Backend, group: example.com}`)
	bs := graph.Backends(&o[0])
	if len(bs) != 1 || bs[0].Service != "web" {
		t.Errorf("backends = %+v", bs)
	}
}
