package trivy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/report"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "trivy", "nginx.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestScanTurnsResultsIntoFindings(t *testing.T) {
	var gotArgs [][]string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		gotArgs = append(gotArgs, append([]string{name}, args...))
		if args[len(args)-1] == "broken:1" {
			return nil, errors.New("pull failed")
		}
		return fixture(t), nil
	}
	s := New(Options{Scanners: []string{"vuln", "secret"}, Offline: true}, run)
	images := []report.Image{
		{Ref: "nginx:1.27", Workloads: []string{"Deployment/web", "Job/migrate"}},
		{Ref: "broken:1", Workloads: []string{"Deployment/x"}},
		{Ref: "--help", Workloads: []string{"Deployment/evil"}},
	}
	fs, warns := s.Scan(context.Background(), images, map[string]string{"nginx:1.27": "c/templates/web.yaml"})

	if len(gotArgs) != 2 {
		t.Fatalf("trivy ran %d times, want 2 (a flag-like image must not reach trivy)", len(gotArgs))
	}
	want := []string{"trivy", "image", "--format", "json", "--quiet", "--scanners", "vuln,secret", "--skip-db-update", "--offline-scan", "--", "nginx:1.27"}
	if !slices.Equal(gotArgs[0], want) {
		t.Errorf("args = %v", gotArgs[0])
	}
	if len(warns) != 2 {
		t.Errorf("warnings = %v", warns)
	}
	if len(fs) != 2 {
		t.Fatalf("findings = %+v", fs)
	}
	v := fs[0]
	if v.RuleID != "TRIVY-VULN" || v.Severity != finding.SeverityCritical || v.Template != "c/templates/web.yaml" || v.Sources[0] != finding.SourceTrivy {
		t.Errorf("vuln finding = %+v", v)
	}
	for _, want := range []string{"3 vulnerabilities", "1 critical, 1 high, 1 medium", "2 with a fix", "CVE-2024-0002 in zlib", "used by Deployment/web, Job/migrate"} {
		if !strings.Contains(v.Evidence, want) {
			t.Errorf("evidence misses %q: %s", want, v.Evidence)
		}
	}
	sec := fs[1]
	if sec.RuleID != "TRIVY-SECRET" || sec.Severity != finding.SeverityCritical || !strings.Contains(sec.Evidence, "AWS Access Key ID in /app/.env") {
		t.Errorf("secret finding = %+v", sec)
	}
	if strings.Contains(sec.Evidence, "AKIA") {
		t.Error("the secret value leaked into the evidence")
	}
	if v.Fingerprint == "" || v.Fingerprint == sec.Fingerprint {
		t.Error("fingerprints missing or equal")
	}
}

func TestBadOutput(t *testing.T) {
	run := func(context.Context, string, ...string) ([]byte, error) { return []byte("not json"), nil }
	_, warns := New(Options{}, run).Scan(context.Background(), []report.Image{{Ref: "a:1"}}, nil)
	if len(warns) != 1 || !strings.Contains(warns[0], "parsing trivy output") {
		t.Errorf("warnings = %v", warns)
	}
}
