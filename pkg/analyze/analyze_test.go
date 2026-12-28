package analyze

import (
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/render"
)

func obj(t *testing.T, doc string) render.Object {
	t.Helper()
	var raw map[string]any
	if err := yaml.Unmarshal([]byte(doc), &raw); err != nil {
		t.Fatal(err)
	}
	md, _ := raw["metadata"].(map[string]any)
	name, _ := md["name"].(string)
	kind, _ := raw["kind"].(string)
	return render.Object{Kind: kind, Name: name, Raw: raw, Template: "c/templates/x.yaml"}
}

func TestPrivilegedAcrossWorkloadKinds(t *testing.T) {
	cases := map[string]string{
		"Pod": `
kind: Pod
metadata: {name: p}
spec:
  containers:
    - name: a
      securityContext: {privileged: true}`,
		"DaemonSet": `
kind: DaemonSet
metadata: {name: d}
spec:
  template:
    spec:
      initContainers:
        - name: init
          securityContext: {privileged: true}
      containers:
        - name: a`,
		"CronJob": `
kind: CronJob
metadata: {name: c}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: a
              securityContext: {privileged: true}`,
	}
	for kind, doc := range cases {
		t.Run(kind, func(t *testing.T) {
			fs := Run([]render.Object{obj(t, doc)}, DefaultRules(), &Context{Namespace: "ns"})
			if len(fs) != 1 || fs[0].RuleID != "CR-POD-001" {
				t.Fatalf("findings = %+v", fs)
			}
			if fs[0].Resource.Namespace != "ns" || fs[0].Template != "c/templates/x.yaml" {
				t.Errorf("resource/template not filled: %+v", fs[0])
			}
			if len(fs[0].Sources) != 1 || fs[0].Sources[0] != finding.SourceChartray {
				t.Errorf("sources = %v", fs[0].Sources)
			}
		})
	}
}

func TestNotPrivileged(t *testing.T) {
	o := obj(t, `
kind: Deployment
metadata: {name: d}
spec:
  template:
    spec:
      containers:
        - name: a
          securityContext: {privileged: false, runAsNonRoot: true}`)
	if fs := Run([]render.Object{o}, DefaultRules(), nil); len(fs) != 0 {
		t.Fatalf("unexpected findings: %+v", fs)
	}
}

func TestHostPathClassification(t *testing.T) {
	for path, want := range map[string]finding.Severity{
		"/":                     finding.SeverityCritical,
		"/var/run/docker.sock":  finding.SeverityCritical,
		"/var/lib/kubelet/pods": finding.SeverityHigh,
		"/etc/":                 finding.SeverityHigh,
		"/var/log/pods":         finding.SeverityMedium,
	} {
		got, ok := classifyHostPath(path)
		if !ok || got != want {
			t.Errorf("%s: got %v ok=%v, want %v", path, got, ok, want)
		}
	}
	for _, path := range []string{"/srv/data", "/etcetera", "/var/logs-other", "/tmp"} {
		if _, ok := classifyHostPath(path); ok {
			t.Errorf("%s should not be sensitive", path)
		}
	}
}

func TestHostPathRule(t *testing.T) {
	o := obj(t, `
kind: StatefulSet
metadata: {name: s}
spec:
  template:
    spec:
      containers: [{name: a}]
      volumes:
        - name: data
          emptyDir: {}
        - name: root
          hostPath: {path: /}
        - name: ok
          hostPath: {path: /srv/data}`)
	fs := Run([]render.Object{o}, DefaultRules(), nil)
	if len(fs) != 1 {
		t.Fatalf("findings = %+v", fs)
	}
	if fs[0].Path != "spec.template.spec.volumes[1].hostPath.path" {
		t.Errorf("path = %s", fs[0].Path)
	}
}

func TestNonWorkloadIgnored(t *testing.T) {
	o := obj(t, `
kind: ConfigMap
metadata: {name: c}
data: {privileged: "true"}`)
	if fs := Run([]render.Object{o}, DefaultRules(), nil); len(fs) != 0 {
		t.Fatalf("unexpected findings: %+v", fs)
	}
}
