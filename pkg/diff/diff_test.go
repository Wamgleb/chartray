package diff

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/report"
)

func rep(fs []finding.Finding, images []string, pss string, caps []report.Capability) *report.Report {
	r := &report.Report{
		Chart:    report.Chart{Name: "app", Version: "1"},
		Findings: fs,
		Objects:  []report.ObjectRef{{Kind: "Deployment", Namespace: "ns", Name: "web"}},
		Workloads: []report.Workload{{Kind: "Deployment", Namespace: "ns", Name: "web",
			PSS: analyze.PSSResult{Level: pss}}},
		Access: []report.Access{{ServiceAccount: "ns/web", Capabilities: caps}},
	}
	for _, i := range images {
		r.Images = append(r.Images, report.Image{Ref: i})
	}
	return r
}

func f(id, fp string, sev finding.Severity) finding.Finding {
	return finding.Finding{RuleID: id, Fingerprint: fp, Severity: sev, Resource: finding.Resource{Kind: "Deployment", Namespace: "ns", Name: "web"}}
}

func TestCompare(t *testing.T) {
	old := rep([]finding.Finding{f("A", "1", finding.SeverityLow), f("B", "2", finding.SeverityHigh)}, []string{"web:1"}, "baseline", nil)
	cur := rep([]finding.Finding{f("A", "1", finding.SeverityLow), f("C", "3", finding.SeverityCritical)}, []string{"web:2"}, "privileged",
		[]report.Capability{{ID: "read-secrets", Title: "can read Secrets", Scope: "cluster"}})
	cur.Chart.Version = "2"
	cur.Objects = append(cur.Objects, report.ObjectRef{Kind: "ClusterRole", Name: "web"})
	d := Compare(old, cur)

	if len(d.Findings.Added) != 1 || d.Findings.Added[0].RuleID != "C" || len(d.Findings.Removed) != 1 || d.Findings.Removed[0].RuleID != "B" {
		t.Errorf("findings = %+v", d.Findings)
	}
	if len(d.Images.Added) != 1 || d.Images.Added[0] != "web:2" || d.Images.Removed[0] != "web:1" {
		t.Errorf("images = %+v", d.Images)
	}
	if len(d.Access.Added) != 1 || !strings.Contains(d.Access.Added[0], "can read Secrets, cluster-wide") {
		t.Errorf("access = %+v", d.Access)
	}
	if len(d.PSS) != 1 || d.PSS[0].New != "privileged" {
		t.Errorf("pss = %+v", d.PSS)
	}
	if len(d.Objects.Added) != 1 || d.Objects.Added[0] != "ClusterRole/web" {
		t.Errorf("objects = %+v", d.Objects)
	}
	if d.Empty() {
		t.Error("diff reported empty")
	}

	var b bytes.Buffer
	if err := WriteTable(&b, d); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"app 1 → app 2", "1 new, 1 fixed", "+ ServiceAccount ns/web can read Secrets", "baseline → privileged", "+ CRITICAL", "- HIGH"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("table misses %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	if err := WriteMarkdown(&b, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "**1 new findings** (1 high or critical), 1 fixed") {
		t.Errorf("markdown:\n%s", b.String())
	}
}

func TestCompareSame(t *testing.T) {
	r := rep([]finding.Finding{f("A", "1", finding.SeverityLow)}, []string{"web:1"}, "baseline", nil)
	d := Compare(r, r)
	if !d.Empty() {
		t.Errorf("diff of identical reports = %+v", d)
	}
	var b bytes.Buffer
	if err := WriteTable(&b, d); err != nil || !strings.Contains(b.String(), "No security-relevant changes") {
		t.Errorf("table = %s, %v", b.String(), err)
	}
}
