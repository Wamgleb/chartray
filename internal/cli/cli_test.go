package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	helmcli "helm.sh/helm/v4/pkg/cli"
	release "helm.sh/helm/v4/pkg/release/v1"

	"github.com/Wamgleb/chartray/pkg/live"
	"github.com/Wamgleb/chartray/pkg/render"
	"github.com/Wamgleb/chartray/pkg/report"
	"github.com/Wamgleb/chartray/pkg/source"
)

var (
	basicChart = filepath.Join("..", "..", "testdata", "charts", "basic")
	riskyVals  = filepath.Join("..", "..", "testdata", "values", "basic-risky.yaml")
)

func run(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HELM_CACHE_HOME", filepath.Join(dir, "cache"))
	t.Setenv("HELM_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("HELM_DATA_HOME", filepath.Join(dir, "data"))
	t.Setenv("KUBECONFIG", filepath.Join(dir, "none"))
	t.Setenv("HELM_NAMESPACE", "")
	var out, errOut bytes.Buffer
	root := NewRootCmd(&out, &errOut)
	root.SetArgs(args)
	err := root.Execute()
	if err != nil {
		errOut.WriteString(err.Error())
	}
	return out.String(), errOut.String(), ExitCode(err)
}

func TestScanTable(t *testing.T) {
	out, _, code := run(t, "scan", basicChart, "-n", "apps")
	if code != ExitOK {
		t.Fatalf("exit = %d, out:\n%s", code, out)
	}
	for _, want := range []string{"Chart:   basic 0.1.0", "WORKLOADS", "Deployment/release-name-basic", "PSS", "CR-POD-005"} {
		if !strings.Contains(out, want) {
			t.Errorf("table misses %q:\n%s", want, out)
		}
	}
	// --min-severity hides lower findings from the output.
	out, _, _ = run(t, "scan", basicChart, "--min-severity", "medium")
	if strings.Contains(out, "CR-POD-009") || !strings.Contains(out, "CR-POD-005") {
		t.Errorf("--min-severity medium:\n%s", out)
	}
}

func TestScanFailOn(t *testing.T) {
	out, errOut, code := run(t, "scan", basicChart, "-f", riskyVals, "--fail-on", "high")
	if code != ExitPolicy {
		t.Fatalf("exit = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{"CR-POD-001", "CR-POD-002", "CRITICAL", "EXPOSED OUTSIDE THE CLUSTER", "LoadBalancer"} {
		if !strings.Contains(out, want) {
			t.Errorf("table misses %q:\n%s", want, out)
		}
	}
	// Without --fail-on findings do not change the exit code.
	if _, _, code := run(t, "scan", basicChart, "-f", riskyVals); code != ExitOK {
		t.Errorf("exit without --fail-on = %d", code)
	}
	// The default chart has no high findings.
	if _, _, code := run(t, "scan", basicChart, "--fail-on", "high"); code != ExitOK {
		t.Errorf("default values with --fail-on high: exit %d", code)
	}
}

func TestScanJSON(t *testing.T) {
	out, errOut, code := run(t, "scan", basicChart, "-f", riskyVals, "-n", "apps", "-o", "json")
	if code != ExitOK {
		t.Fatalf("exit = %d: %s", code, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if rep.SchemaVersion != report.SchemaVersion || rep.Chart.Name != "basic" || rep.Render.Namespace != "apps" {
		t.Errorf("header = %+v / %+v / %+v", rep.SchemaVersion, rep.Chart, rep.Render)
	}
	if rep.Summary.Findings["critical"] != 2 || len(rep.Findings) < 2 {
		t.Errorf("findings = %+v", rep.Summary.Findings)
	}
	if len(rep.Workloads) != 3 || len(rep.Exposure) != 1 || rep.Exposure[0].Type != "LoadBalancer" {
		t.Errorf("workloads = %+v exposure = %+v", rep.Workloads, rep.Exposure)
	}
	if rep.Summary.Objects != len(rep.Objects) || rep.Summary.ByKind["Deployment"] != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
}

func TestScanNeverPrintsSecretValues(t *testing.T) {
	for _, format := range []string{"table", "json", "sarif"} {
		out, _, _ := run(t, "scan", basicChart, "-f", riskyVals, "-o", format)
		if strings.Contains(out, "s3cr3t-value") {
			t.Errorf("%s output leaks a Secret value", format)
		}
	}
}

func TestRenderCommand(t *testing.T) {
	out, errOut, code := run(t, "render", basicChart, "--set", "replicaCount=3", "--skip-tests")
	if code != ExitOK {
		t.Fatalf("exit = %d: %s", code, errOut)
	}
	if !strings.Contains(out, "replicas: 3") || strings.Contains(out, "test-connection.yaml") {
		t.Errorf("unexpected render:\n%s", out)
	}
}

func TestBadInput(t *testing.T) {
	cases := [][]string{
		{"scan", "./no-such-chart"},
		{"scan", basicChart, "-o", "xml"},
		{"scan", basicChart, "--min-severity", "urgent"},
		{"scan", basicChart, "--baseline", "./no-such-baseline.json"},
		{"scan", basicChart, "--ignore-file", "./no-such-ignore.yaml"},
		{"scan", basicChart, "--rules", "./no-such-rules.yaml"},
		{"rules", "-o", "xml"},
		{"scan", basicChart, "--fail-on", "urgent"},
		{"scan", basicChart, "--kube-version", "1.10.0"},
		{"scan"},
	}
	for _, args := range cases {
		if _, _, code := run(t, args...); code != ExitError {
			t.Errorf("%v: exit = %d, want %d", args, code, ExitError)
		}
	}
}

func TestVersion(t *testing.T) {
	out, _, code := run(t, "version")
	if code != ExitOK || !strings.HasPrefix(out, "chartray ") {
		t.Errorf("version output %q, exit %d", out, code)
	}
}

var riskyChart = filepath.Join("..", "..", "testdata", "charts", "risky")

func TestScanSARIF(t *testing.T) {
	out, errOut, code := run(t, "scan", riskyChart, "-o", "sarif")
	if code != ExitOK {
		t.Fatalf("exit = %d: %s", code, errOut)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) == 0 || len(log.Runs[0].Tool.Driver.Rules) < 30 {
		t.Fatalf("unexpected SARIF: version=%s runs=%d", log.Version, len(log.Runs))
	}
	r := log.Runs[0].Results[0]
	if r.Level != "error" || r.PartialFingerprints["chartray/v1"] == "" {
		t.Errorf("first result = %+v", r)
	}
	uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
	if !strings.HasPrefix(uri, "../../testdata/charts/risky/templates/") {
		t.Errorf("uri = %q, want a path relative to the working directory", uri)
	}
}

func TestBaselineAndIgnore(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "baseline.json")
	if _, errOut, code := run(t, "scan", riskyChart, "--write-baseline", base, "-o", "json"); code != ExitOK || !strings.Contains(errOut, "wrote") {
		t.Fatalf("write baseline: exit %d, %s", code, errOut)
	}
	out, errOut, code := run(t, "scan", riskyChart, "--baseline", base, "--fail-on", "low", "-o", "json")
	if code != ExitOK {
		t.Fatalf("with baseline: exit %d, %s", code, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 0 || rep.Summary.Suppressed == 0 || rep.Suppressed[0].By != "baseline" {
		t.Errorf("findings=%d suppressed=%d", len(rep.Findings), rep.Summary.Suppressed)
	}

	ign := filepath.Join(dir, "ignore.yaml")
	body := "ignores:\n  - rule: CR-POD-*\n    reason: node agent\n    expires: 2027-02-01\n  - rule: CR-NET-*\n    reason: old\n    expires: 2026-01-01\n"
	if err := os.WriteFile(ign, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	now = func() time.Time { return time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC) }
	defer func() { now = time.Now }()
	out, _, _ = run(t, "scan", riskyChart, "--ignore-file", ign)
	if strings.Contains(out, "CR-POD-001") || !strings.Contains(out, "CR-RBAC-001") || !strings.Contains(out, "Warning: ignore for CR-NET-* expired on 2026-01-01") {
		t.Errorf("ignore file not applied:\n%s", out)
	}
}

func TestRulesCommand(t *testing.T) {
	out, _, code := run(t, "rules")
	if code != ExitOK || !strings.Contains(out, "CR-RBAC-001") || !strings.Contains(out, "CR-POD-001") {
		t.Errorf("rules output:\n%s", out)
	}
	out, _, code = run(t, "rules", "-o", "json")
	var rules []map[string]any
	if code != ExitOK || json.Unmarshal([]byte(out), &rules) != nil || len(rules) < 30 {
		t.Errorf("rules json: %d rules", len(rules))
	}
}

func TestScanMarkdown(t *testing.T) {
	out, _, code := run(t, "scan", riskyChart, "-n", "prod", "-o", "markdown", "--max-findings", "5")
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"# Chart passport: risky 0.1.0", "## Kubernetes API access", "ServiceAccount `prod/release-name-operator`", "can read Secrets, cluster-wide", "## Network exposure", "## Images", "more findings are in the JSON report"} {
		if !strings.Contains(out, want) {
			t.Errorf("passport misses %q", want)
		}
	}
}

func TestDiffCommand(t *testing.T) {
	out, errOut, code := run(t, "diff", basicChart, basicChart, "--new-values", riskyVals, "--fail-on", "high")
	if code != ExitPolicy {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(out, "3 new, 0 fixed") || !strings.Contains(out, "baseline → privileged") {
		t.Errorf("diff output:\n%s", out)
	}
	out, _, code = run(t, "diff", basicChart, basicChart, "-o", "json")
	if code != ExitOK || !strings.Contains(out, `"schemaVersion": "chartray.dev/diff/v1alpha1"`) {
		t.Errorf("json diff: exit %d\n%s", code, out)
	}
	if _, _, code := run(t, "diff", basicChart); code != ExitError {
		t.Errorf("one chart without versions: exit %d", code)
	}
}

func TestScanWithFakeTrivy(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "trivy", "nginx.json"))
	if err != nil {
		t.Fatal(err)
	}
	var images []string
	trivyRunner = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		images = append(images, args[len(args)-1])
		return fixture, nil
	}
	defer func() { trivyRunner = nil }()
	out, errOut, code := run(t, "scan", basicChart, "--trivy", "-o", "json")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if len(images) != 2 {
		t.Errorf("trivy scanned %v, want nginx and busybox once each", images)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range rep.Findings {
		if f.RuleID == "TRIVY-VULN" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("TRIVY-VULN findings = %d, want 2", n)
	}
	if _, _, code := run(t, "scan", basicChart, "--trivy", "--trivy-scanners", "license"); code != ExitError {
		t.Errorf("unknown scanner: exit %d", code)
	}
}

func TestAuditCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HELM_CACHE_HOME", filepath.Join(dir, "cache"))
	ch, err := source.Load(basicChart, source.Options{}, helmcli.New())
	if err != nil {
		t.Fatal(err)
	}
	res, err := render.Render(context.Background(), ch.Chart, render.Options{ReleaseName: "app", Namespace: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	objs, _ := render.ParseManifest(res.Manifest, nil)
	var raws []map[string]any
	for _, o := range objs {
		md := o.Raw["metadata"].(map[string]any)
		md["namespace"] = "prod"
		raws = append(raws, o.Raw)
	}
	rel := &release.Release{Name: "app", Namespace: "prod", Version: 1, Manifest: res.Manifest, Chart: ch.Chart}
	connectCluster = func(*helmcli.EnvSettings) (live.Cluster, error) {
		return &live.Fake{Releases: map[string][]*release.Release{"app": {rel}}, Objects: raws[1:]}, nil
	}
	defer func() { connectCluster = func(s *helmcli.EnvSettings) (live.Cluster, error) { return live.Connect(s) } }()

	out, errOut, code := run(t, "audit", "app", "-n", "prod", "-o", "json", "--fail-on", "critical")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Chart.SourceKind != "release" || !strings.Contains(rep.Chart.Ref, "release prod/app, revision 1") || rep.Drift == nil {
		t.Errorf("report header = %+v drift=%v", rep.Chart, rep.Drift)
	}
	missing := false
	for _, f := range rep.Findings {
		if f.RuleID == "CR-DRIFT-002" {
			missing = true
		}
	}
	if !missing {
		t.Error("the object left out of the fake cluster is not reported missing")
	}
	out, _, code = run(t, "audit", "app", "-n", "prod", "--chart", basicChart, "--set", "replicaCount=4")
	if code != ExitOK || !strings.Contains(out, "CR-DRIFT-003") {
		t.Errorf("audit --chart: exit %d\n%s", code, out)
	}
	if _, _, code := run(t, "audit", "nope", "-n", "prod"); code != ExitError {
		t.Errorf("unknown release: exit %d", code)
	}
}
