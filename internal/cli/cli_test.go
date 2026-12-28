package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wamgleb/chartray/pkg/report"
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

func TestScanCleanChart(t *testing.T) {
	out, _, code := run(t, "scan", basicChart, "--fail-on", "low")
	if code != ExitOK {
		t.Fatalf("exit = %d, out:\n%s", code, out)
	}
	if !strings.Contains(out, "No findings.") || !strings.Contains(out, "Chart:   basic 0.1.0") {
		t.Errorf("unexpected table:\n%s", out)
	}
}

func TestScanFailOn(t *testing.T) {
	out, errOut, code := run(t, "scan", basicChart, "-f", riskyVals, "--fail-on", "high")
	if code != ExitPolicy {
		t.Fatalf("exit = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{"CR-POD-001", "CR-POD-002", "CRITICAL"} {
		if !strings.Contains(out, want) {
			t.Errorf("table misses %q:\n%s", want, out)
		}
	}
	// Without --fail-on findings do not change the exit code.
	if _, _, code := run(t, "scan", basicChart, "-f", riskyVals); code != ExitOK {
		t.Errorf("exit without --fail-on = %d", code)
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
	if len(rep.Findings) != 2 || rep.Summary.Findings["critical"] != 2 {
		t.Errorf("findings = %+v", rep.Findings)
	}
	if rep.Summary.Objects != len(rep.Objects) || rep.Summary.ByKind["Deployment"] != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
}

func TestScanNeverPrintsSecretValues(t *testing.T) {
	for _, format := range []string{"table", "json"} {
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
