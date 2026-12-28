package suppress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wamgleb/chartray/pkg/finding"
)

func f(rule, kind, name, path string) finding.Finding {
	x := finding.Finding{RuleID: rule, Resource: finding.Resource{Kind: kind, Namespace: "ns", Name: name}, Path: path, Template: "c/templates/" + strings.ToLower(kind) + ".yaml"}
	x.Fingerprint = x.ComputeFingerprint()
	return x
}

func TestBaselineRoundTrip(t *testing.T) {
	fs := []finding.Finding{f("CR-POD-001", "Deployment", "a", "p1"), f("CR-POD-005", "Deployment", "a", "p2")}
	file := filepath.Join(t.TempDir(), "baseline.json")
	if err := WriteBaseline(file, NewBaseline(fs[:1])); err != nil {
		t.Fatal(err)
	}
	b, err := LoadBaseline(file)
	if err != nil {
		t.Fatal(err)
	}
	active, hidden, warns := Apply(fs, b, nil, time.Now())
	if len(active) != 1 || active[0].RuleID != "CR-POD-005" || len(hidden) != 1 || hidden[0].By != "baseline" || len(warns) != 0 {
		t.Errorf("active=%v hidden=%v warns=%v", active, hidden, warns)
	}
}

func TestBaselineFromReport(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.json")
	body := `{"schemaVersion":"chartray.dev/report/v1alpha1","findings":[{"ruleId":"X","fingerprint":"abc","severity":"high"}]}`
	if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := LoadBaseline(file)
	if err != nil || len(b.Findings) != 1 || b.Findings[0].Fingerprint != "abc" {
		t.Errorf("baseline = %+v, %v", b, err)
	}
	if err := os.WriteFile(file, []byte(`{"findings":[{"ruleId":"X"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(file); err == nil {
		t.Error("expected an error for an entry without fingerprint")
	}
}

func TestIgnoreFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ignore.yaml")
	body := `ignores:
  - rule: CR-POD-00*
    resource: Deployment/*/a
    reason: image runs as UID 1000
    expires: 2027-01-31
  - rule: CR-NET-007
    reason: namespace has default-deny
    expires: 2026-12-01
  - rule: CR-RBAC-001
    template: "c/templates/job.yaml"
    reason: hook needs it
    expires: 2027-06-30
`
	if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ig, err := LoadIgnoreFile(file)
	if err != nil {
		t.Fatal(err)
	}
	fs := []finding.Finding{
		f("CR-POD-005", "Deployment", "a", "p"),
		f("CR-POD-005", "Deployment", "b", "p"),
		f("CR-NET-007", "Deployment", "a", ""),
		f("CR-RBAC-001", "Job", "j", "p"),
		f("CR-RBAC-001", "Deployment", "a", "p"),
	}
	now := time.Date(2027, 1, 31, 12, 0, 0, 0, time.UTC) // the last valid day of the first ignore
	active, hidden, warns := Apply(fs, nil, ig, now)
	if len(hidden) != 2 || len(active) != 3 {
		t.Fatalf("hidden=%d active=%d", len(hidden), len(active))
	}
	if hidden[0].Reason != "image runs as UID 1000" || hidden[0].Expires != "2027-01-31" {
		t.Errorf("hidden[0] = %+v", hidden[0])
	}
	if len(warns) != 1 || !strings.Contains(string(warns[0]), "CR-NET-007 expired on 2026-12-01") {
		t.Errorf("warnings = %v", warns)
	}
	_, hidden, _ = Apply(fs, nil, ig, now.AddDate(0, 0, 1))
	if len(hidden) != 1 {
		t.Errorf("after expiry hidden = %d, want 1", len(hidden))
	}
}

func TestIgnoreFileValidation(t *testing.T) {
	cases := map[string]string{
		"no reason": "ignores:\n  - {rule: X, expires: 2027-01-01}\n",
		"no expiry": "ignores:\n  - {rule: X, reason: r}\n",
		"bad date":  "ignores:\n  - {rule: X, reason: r, expires: soon}\n",
		"no rule":   "ignores:\n  - {reason: r, expires: 2027-01-01}\n",
		"bad glob":  "ignores:\n  - {rule: X, reason: r, expires: 2027-01-01, resource: '[a'}\n",
		"unknown":   "ignores:\n  - {rule: X, reason: r, expires: 2027-01-01, rsource: a}\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "i.yaml")
			if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadIgnoreFile(file); err == nil {
				t.Error("expected an error")
			}
		})
	}
}
