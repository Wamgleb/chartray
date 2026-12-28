package render_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/cli"

	"github.com/Wamgleb/chartray/pkg/render"
	"github.com/Wamgleb/chartray/pkg/source"
)

func renderChart(t *testing.T, name string, opts render.Options) *render.Result {
	t.Helper()
	isolateHelm(t)
	ch, err := source.Load(filepath.Join("..", "..", "testdata", "charts", name), source.Options{}, cli.New())
	if err != nil {
		t.Fatal(err)
	}
	res, err := render.Render(context.Background(), ch.Chart, opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func find(objs []render.Object, kind, name string) *render.Object {
	for i := range objs {
		if objs[i].Kind == kind && objs[i].Name == name {
			return &objs[i]
		}
	}
	return nil
}

func TestObjectsCarryTemplateAndChart(t *testing.T) {
	res := renderChart(t, "basic", render.Options{Namespace: "apps", IncludeCRDs: true})

	if res.ReleaseName != render.DefaultReleaseName || res.Namespace != "apps" {
		t.Fatalf("release = %s/%s", res.Namespace, res.ReleaseName)
	}

	dep := find(res.Objects, "Deployment", "release-name-basic")
	if dep == nil {
		t.Fatal("deployment not found")
	}
	if dep.Template != "basic/templates/deployment.yaml" {
		t.Errorf("template = %q", dep.Template)
	}
	if !slices.Equal(dep.Chart, []string{"basic"}) {
		t.Errorf("chart = %v", dep.Chart)
	}
	if dep.Hook || dep.CRD {
		t.Errorf("deployment marked hook=%v crd=%v", dep.Hook, dep.CRD)
	}

	// Two documents in one template, the comment-only one dropped.
	a := find(res.Objects, "ConfigMap", "release-name-basic-a")
	b := find(res.Objects, "ConfigMap", "release-name-basic-b")
	if a == nil || b == nil {
		t.Fatal("multi-document template not split")
	}
	if b.Template != "basic/templates/multi.yaml" || b.Namespace != "other" {
		t.Errorf("second document: template=%q namespace=%q", b.Template, b.Namespace)
	}

	crd := find(res.Objects, "CustomResourceDefinition", "widgets.example.com")
	if crd == nil || !crd.CRD {
		t.Fatalf("crd not found or not marked: %+v", crd)
	}

	job := find(res.Objects, "Job", "release-name-basic-migrate")
	if job == nil || !job.Hook || !slices.Contains(job.HookEvents, "pre-install") {
		t.Fatalf("hook job not marked: %+v", job)
	}
	test := find(res.Objects, "Pod", "release-name-basic-test")
	if test == nil || !slices.Contains(test.HookEvents, "test") {
		t.Fatalf("test hook not marked: %+v", test)
	}

	for _, o := range res.Objects {
		if o.Raw == nil || o.Kind == "" || o.Name == "" {
			t.Errorf("object without content: %+v", o)
		}
		if strings.HasPrefix(o.Doc, "# Source:") {
			t.Errorf("doc keeps the source header: %s", o.Template)
		}
	}
}

func TestSubchartChain(t *testing.T) {
	res := renderChart(t, "parent", render.Options{})
	sts := find(res.Objects, "StatefulSet", "release-name-redis")
	if sts == nil {
		t.Fatal("subchart statefulset not found")
	}
	if !slices.Equal(sts.Chart, []string{"parent", "redis"}) {
		t.Errorf("chart chain = %v", sts.Chart)
	}
	if res.Namespace != render.DefaultNamespace {
		t.Errorf("namespace = %q", res.Namespace)
	}
}

func TestSkipTestsAndNoHooks(t *testing.T) {
	res := renderChart(t, "basic", render.Options{SkipTests: true})
	if find(res.Objects, "Pod", "release-name-basic-test") != nil {
		t.Error("test hook present with SkipTests")
	}
	if find(res.Objects, "Job", "release-name-basic-migrate") == nil {
		t.Error("non-test hook dropped with SkipTests")
	}
	res = renderChart(t, "basic", render.Options{DisableHooks: true})
	for _, o := range res.Objects {
		if o.Hook {
			t.Errorf("hook %s/%s present with DisableHooks", o.Kind, o.Name)
		}
	}
}

func TestKubeVersion(t *testing.T) {
	res := renderChart(t, "basic", render.Options{KubeVersion: "1.30.2"})
	if res.KubeVersion != "v1.30.2" {
		t.Errorf("kube version = %q", res.KubeVersion)
	}
	b := find(res.Objects, "ConfigMap", "release-name-basic-b")
	if got := b.Raw["data"].(map[string]any)["kube"]; got != "v1.30.2" {
		t.Errorf("Capabilities.KubeVersion in template = %v", got)
	}

	isolateHelm(t)
	ch, err := source.Load(filepath.Join("..", "..", "testdata", "charts", "basic"), source.Options{}, cli.New())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := render.Render(context.Background(), ch.Chart, render.Options{KubeVersion: "1.10"}); err == nil {
		t.Error("expected kubeVersion constraint error for 1.10")
	}
	if _, err := render.Render(context.Background(), ch.Chart, render.Options{KubeVersion: "not-a-version"}); err == nil {
		t.Error("expected parse error")
	}
}

func TestSchemaValidation(t *testing.T) {
	isolateHelm(t)
	ch, err := source.Load(filepath.Join("..", "..", "testdata", "charts", "basic"), source.Options{}, cli.New())
	if err != nil {
		t.Fatal(err)
	}
	bad := map[string]any{"replicaCount": "many"}
	if _, err := render.Render(context.Background(), ch.Chart, render.Options{Values: bad}); err == nil {
		t.Error("expected schema validation error")
	}
	if _, err := render.Render(context.Background(), ch.Chart, render.Options{Values: bad, SkipSchemaValidation: true}); err != nil {
		t.Errorf("SkipSchemaValidation: %v", err)
	}
}
