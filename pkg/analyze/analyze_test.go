package analyze_test

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/cli"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
	"github.com/Wamgleb/chartray/pkg/render"
	"github.com/Wamgleb/chartray/pkg/source"
)

var update = flag.Bool("update", false, "rewrite golden files")

func isolate(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HELM_CACHE_HOME", filepath.Join(dir, "cache"))
	t.Setenv("HELM_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("HELM_DATA_HOME", filepath.Join(dir, "data"))
}

func scanChart(t *testing.T, name string, opts render.Options) (*graph.Graph, []finding.Finding) {
	t.Helper()
	isolate(t)
	ch, err := source.Load(filepath.Join("..", "..", "testdata", "charts", name), source.Options{}, cli.New())
	if err != nil {
		t.Fatal(err)
	}
	res, err := render.Render(context.Background(), ch.Chart, opts)
	if err != nil {
		t.Fatal(err)
	}
	an, err := analyze.New(analyze.Options{})
	if err != nil {
		t.Fatal(err)
	}
	g := graph.Build(res.Objects, res.Namespace)
	return g, an.Run(g)
}

func golden(t *testing.T, name string, fs []finding.Finding) {
	t.Helper()
	var b strings.Builder
	for _, f := range fs {
		line := fmt.Sprintf("%-8s %-11s %-50s %s", f.Severity, f.RuleID, f.Resource, f.Path)
		b.WriteString(strings.TrimRight(line, " ") + "\n")
		fmt.Fprintf(&b, "         %s\n", f.Evidence)
	}
	file := filepath.Join("..", "..", "testdata", "golden", name)
	if *update {
		if err := os.WriteFile(file, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%v (run go test ./pkg/analyze -update)", err)
	}
	if b.String() != string(want) {
		t.Errorf("findings differ from %s (run go test ./pkg/analyze -update and review the diff):\n%s", file, b.String())
	}
}

func TestRiskyChartGolden(t *testing.T) {
	_, fs := scanChart(t, "risky", render.Options{Namespace: "prod"})
	golden(t, "risky.txt", fs)

	// Every built-in rule must fire at least once on the risky chart.
	an, _ := analyze.New(analyze.Options{})
	fired := map[string]bool{}
	for _, f := range fs {
		fired[f.RuleID] = true
		if f.Fingerprint == "" || len(f.Sources) == 0 || f.Category == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
	}
	for _, m := range an.Rules() {
		if !fired[m.ID] {
			t.Errorf("rule %s (%s) never fires on testdata/charts/risky", m.ID, m.Title)
		}
	}
}

func TestBasicChartGolden(t *testing.T) {
	_, fs := scanChart(t, "basic", render.Options{Namespace: "apps"})
	golden(t, "basic.txt", fs)
}

func TestHardenedWorkloadIsClean(t *testing.T) {
	g, fs := scanChart(t, "risky", render.Options{Namespace: "prod"})
	for _, f := range fs {
		if f.Resource.Name == "release-name-worker" && f.Resource.Kind == "Deployment" && f.Category == "pod" {
			t.Errorf("hardened worker has pod finding %s: %s", f.RuleID, f.Evidence)
		}
	}
	w := g.Find("Deployment", "prod", "release-name-worker")
	tpl, _ := graph.PodTemplate(&g.Objects[w])
	if got := analyze.EvaluatePSS(tpl); got.Level != analyze.PSSRestricted {
		t.Errorf("worker PSS = %+v", got)
	}
}

func TestFingerprintsAreStable(t *testing.T) {
	_, a := scanChart(t, "risky", render.Options{Namespace: "prod"})
	_, b := scanChart(t, "risky", render.Options{Namespace: "prod"})
	if len(a) != len(b) {
		t.Fatal("different finding counts")
	}
	seen := map[string]bool{}
	for i := range a {
		if a[i].Fingerprint != b[i].Fingerprint {
			t.Errorf("fingerprint changed for %s", a[i].RuleID)
		}
		if seen[a[i].Fingerprint] {
			t.Errorf("duplicate fingerprint %s for %s %s", a[i].Fingerprint, a[i].RuleID, a[i].Path)
		}
		seen[a[i].Fingerprint] = true
	}
}

func TestUserRuleFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "rules.yaml")
	rule := `rules:
  - id: ORG-001
    title: Image must come from our registry
    severity: high
    category: image
    scope: container
    when: '!string(container.?image.orValue("")).startsWith("ghcr.io/example/")'
    path: image
    evidence: '"image %s".format([string(container.?image.orValue(""))])'
`
	if err := os.WriteFile(file, []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	an, err := analyze.New(analyze.Options{RuleFiles: []string{file}})
	if err != nil {
		t.Fatal(err)
	}
	g, _ := scanChart(t, "risky", render.Options{Namespace: "prod"})
	n := 0
	for _, f := range an.Run(g) {
		if f.RuleID == "ORG-001" {
			n++
			if !strings.HasPrefix(f.Evidence, "image example/") {
				t.Errorf("evidence = %q", f.Evidence)
			}
		}
	}
	if n != 2 {
		t.Errorf("ORG-001 fired %d times, want 2 (operator and agent)", n)
	}
}

func TestBadUserRules(t *testing.T) {
	cases := map[string]string{
		"syntax":    "rules:\n  - {id: X-1, title: t, severity: low, scope: pod, when: 'pod.hostNetwork =='}\n",
		"not bool":  "rules:\n  - {id: X-1, title: t, severity: low, scope: pod, when: '\"yes\"'}\n",
		"scope":     "rules:\n  - {id: X-1, title: t, severity: low, scope: node, when: 'true'}\n",
		"no kinds":  "rules:\n  - {id: X-1, title: t, severity: low, scope: object, when: 'true'}\n",
		"severity":  "rules:\n  - {id: X-1, title: t, severity: urgent, scope: pod, when: 'true'}\n",
		"duplicate": "rules:\n  - {id: CR-POD-001, title: t, severity: low, scope: pod, when: 'true'}\n",
		"unknown":   "rules:\n  - {id: X-1, title: t, severity: low, scope: pod, when: 'true', whne: 'x'}\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "r.yaml")
			if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := analyze.New(analyze.Options{RuleFiles: []string{file}}); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestObjectScopeRule(t *testing.T) {
	file := filepath.Join(t.TempDir(), "r.yaml")
	body := `rules:
  - id: ORG-002
    title: ConfigMap in another namespace
    severity: low
    scope: object
    kinds: [ConfigMap]
    when: object.metadata.?namespace.orValue("") != ""
`
	if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	an, err := analyze.New(analyze.Options{RuleFiles: []string{file}})
	if err != nil {
		t.Fatal(err)
	}
	g, _ := scanChart(t, "basic", render.Options{})
	n := 0
	for _, f := range an.Run(g) {
		if f.RuleID == "ORG-002" {
			n++
			if f.Resource.Name != "release-name-basic-b" {
				t.Errorf("fired on %s", f.Resource)
			}
		}
	}
	if n != 1 {
		t.Errorf("ORG-002 fired %d times, want 1", n)
	}
}
