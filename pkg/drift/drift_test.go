package drift

import (
	"testing"

	"sigs.k8s.io/yaml"
)

func m(t *testing.T, s string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := yaml.Unmarshal([]byte(s), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

const expected = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  labels: {app: web}
  annotations: {team: a}
spec:
  replicas: 2
  template:
    spec:
      securityContext: {}
      containers:
        - name: app
          image: web:1
          ports: [{containerPort: 8080}]
          resources: {limits: {cpu: 500m, memory: 1Gi}}
          args: [--a, --b]
      volumes:
        - name: data
          emptyDir: {}
status: {replicas: 2}`

const actual = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  uid: abc
  resourceVersion: "42"
  labels: {app: web, extra: x}
  annotations:
    deployment.kubernetes.io/revision: "3"
    kubectl.kubernetes.io/last-applied-configuration: "{}"
  managedFields:
    - manager: helm
      operation: Update
      fieldsV1:
        f:spec:
          f:replicas: {}
          f:template:
            f:spec:
              f:containers:
                k:{"name":"app"}:
                  f:ports: {}
    - manager: kubectl-edit
      operation: Update
      fieldsV1:
        f:spec:
          f:template:
            f:spec:
              f:containers:
                k:{"name":"app"}:
                  f:image: {}
spec:
  replicas: 2
  progressDeadlineSeconds: 600
  template:
    spec:
      containers:
        - name: app
          image: web:2
          imagePullPolicy: IfNotPresent
          ports: [{containerPort: "8080", protocol: TCP}]
          resources: {limits: {cpu: "0.5", memory: 1024Mi}}
          args: [--b, --a]
        - name: istio-proxy
          image: proxy:1
      volumes:
        - name: data
          emptyDir: {}
status: {replicas: 1}`

func TestCompare(t *testing.T) {
	changes := Compare(m(t, expected), m(t, actual))
	got := map[string]Kind{}
	for _, c := range changes {
		got[c.Field] = c.Kind
	}
	want := map[string]Kind{
		"metadata.annotations.team":                       Removed,
		"spec.template.spec.containers[name=app].image":   Changed,
		"spec.template.spec.containers[name=app].args":    Changed,
		"spec.template.spec.containers[name=istio-proxy]": Added,
	}
	for f, k := range want {
		if got[f] != k {
			t.Errorf("%s: got %q, want %q", f, got[f], k)
		}
	}
	if len(changes) != len(want) {
		t.Errorf("changes = %+v", changes)
	}
	act := m(t, actual)
	for _, c := range changes {
		if c.Field == "spec.template.spec.containers[name=app].image" {
			owners := Owners(act, c.Path)
			if len(owners) != 1 || owners[0] != "kubectl-edit" {
				t.Errorf("image owners = %v", owners)
			}
		}
	}
}

func TestCompareMissingAndSame(t *testing.T) {
	e := m(t, expected)
	if cs := Compare(e, e); len(cs) != 0 {
		t.Errorf("self compare = %+v", cs)
	}
	cs := Compare(m(t, `{kind: ConfigMap, data: {a: "1", b: "2"}}`), m(t, `{kind: ConfigMap, data: {a: 1}}`))
	if len(cs) != 1 || cs[0].Field != "data.b" || cs[0].Kind != Removed {
		t.Errorf("changes = %+v", cs)
	}
}

func TestOwnersPositional(t *testing.T) {
	obj := m(t, `
metadata:
  managedFields:
    - manager: a
      operation: Update
      fieldsV1: {f:spec: {f:rules: {}}}`)
	p := Path{{Key: "spec", Index: -1}, {Key: "rules", Index: -1}, {Index: 0}, {Key: "verbs", Index: -1}}
	if o := Owners(obj, p); len(o) != 1 || o[0] != "a" {
		t.Errorf("owners = %v", o)
	}
	if p.String() != "spec.rules[0].verbs" || !p.Has("rules") || !p.HasPrefix("spec", "rules") {
		t.Errorf("path helpers: %s", p)
	}
}
