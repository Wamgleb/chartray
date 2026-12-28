package render_test

import (
	"bytes"
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/cli/values"
	helmcmd "helm.sh/helm/v4/pkg/cmd"
	"helm.sh/helm/v4/pkg/getter"

	"github.com/Wamgleb/chartray/pkg/render"
	"github.com/Wamgleb/chartray/pkg/source"
)

// isolateHelm points every Helm path at a temp dir so tests never read the
// developer's repositories, registry credentials or kubeconfig.
func isolateHelm(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for k, v := range map[string]string{
		"HELM_CACHE_HOME":  filepath.Join(dir, "cache"),
		"HELM_CONFIG_HOME": filepath.Join(dir, "config"),
		"HELM_DATA_HOME":   filepath.Join(dir, "data"),
		"KUBECONFIG":       filepath.Join(dir, "kubeconfig-does-not-exist"),
		"HELM_NAMESPACE":   "",
	} {
		t.Setenv(k, v)
	}
}

type parityCase struct {
	name  string
	chart string
	args  []string // flags shared by helm template and chartray
}

func parityCases() []parityCase {
	basic := filepath.Join("..", "..", "testdata", "charts", "basic")
	parent := filepath.Join("..", "..", "testdata", "charts", "parent")
	vals := filepath.Join("..", "..", "testdata", "values", "basic-risky.yaml")
	return []parityCase{
		{"basic defaults", basic, []string{"--namespace", "apps"}},
		{"basic values file and set", basic, []string{"--namespace", "apps", "-f", vals, "--set", "replicaCount=5", "--set-string", "image.tag=1.28"}},
		{"basic kube version and api versions", basic, []string{"--namespace", "apps", "--kube-version", "1.29.3", "--api-versions", "monitoring.coreos.com/v1"}},
		{"basic include crds and upgrade", basic, []string{"--namespace", "apps", "--include-crds", "--is-upgrade"}},
		{"basic skip tests", basic, []string{"--namespace", "apps", "--skip-tests"}},
		{"basic no hooks", basic, []string{"--namespace", "apps", "--no-hooks"}},
		{"parent with subchart", parent, []string{"--namespace", "data", "--set", "redis.nodeAgent=true"}},
		{"parent subchart disabled", parent, []string{"--namespace", "data", "--set", "redis.enabled=false"}},
	}
}

func TestRenderMatchesHelmTemplate(t *testing.T) {
	for _, tc := range parityCases() {
		t.Run(tc.name, func(t *testing.T) {
			isolateHelm(t)
			want := helmTemplate(t, tc.chart, tc.args)
			got := chartrayRender(t, tc.chart, tc.args)
			if got != want {
				t.Fatalf("render differs from helm template\n%s", diff(want, got))
			}
			if strings.TrimSpace(got) == "" {
				t.Fatal("empty render")
			}
		})
	}
}

func helmTemplate(t *testing.T, chart string, args []string) string {
	t.Helper()
	var out bytes.Buffer
	full := append([]string{"template", render.DefaultReleaseName, chart}, args...)
	cmd, err := helmcmd.NewRootCmd(&out, full, func(bool) {})
	if err != nil {
		t.Fatalf("helm root cmd: %v", err)
	}
	cmd.SetArgs(full)
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("helm template: %v", err)
	}
	return out.String()
}

// chartrayRender parses the subset of flags used in parityCases and renders
// through chartray's own packages.
func chartrayRender(t *testing.T, chart string, args []string) string {
	t.Helper()
	var vo values.Options
	ro := render.Options{ReleaseName: render.DefaultReleaseName}
	for i := 0; i < len(args); i++ {
		next := func() string { i++; return args[i] }
		switch args[i] {
		case "--namespace":
			ro.Namespace = next()
		case "-f":
			vo.ValueFiles = append(vo.ValueFiles, next())
		case "--set":
			vo.Values = append(vo.Values, next())
		case "--set-string":
			vo.StringValues = append(vo.StringValues, next())
		case "--kube-version":
			ro.KubeVersion = next()
		case "--api-versions":
			ro.APIVersions = append(ro.APIVersions, next())
		case "--include-crds":
			ro.IncludeCRDs = true
		case "--is-upgrade":
			ro.IsUpgrade = true
		case "--skip-tests":
			ro.SkipTests = true
		case "--no-hooks":
			ro.DisableHooks = true
		default:
			t.Fatalf("test helper does not know flag %q", args[i])
		}
	}
	settings := cli.New()
	ch, err := source.Load(chart, source.Options{}, settings)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	vals, err := vo.MergeValues(getter.All(settings))
	if err != nil {
		t.Fatalf("values: %v", err)
	}
	ro.Values = vals
	res, err := render.Render(context.Background(), ch.Chart, ro)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	return res.TemplateOutput()
}

func diff(want, got string) string {
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	n := max(len(wl), len(gl))
	for i := 0; i < n; i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return "first difference at line " + strconv.Itoa(i+1) + ":\n  helm:     " + w + "\n  chartray: " + g
		}
	}
	return "outputs differ only in length"
}
