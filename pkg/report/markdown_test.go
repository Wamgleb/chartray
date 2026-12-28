package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Wamgleb/chartray/pkg/finding"
)

func TestMarkdownEscapesChartContent(t *testing.T) {
	r := &Report{
		Chart:   Chart{Name: "evil|<img src=x>", Version: "1.0.0", Ref: "./c`hart"},
		Summary: Summary{ByKind: map[string]int{}, Findings: map[string]int{}},
		Findings: []finding.Finding{{
			RuleID: "CR-X", Severity: finding.SeverityHigh, Resource: finding.Resource{Kind: "Pod", Name: "p"},
			Evidence: "image a|b <script>alert(1)</script> [link](http://x) **bold**",
		}},
	}
	var b bytes.Buffer
	if err := WriteMarkdown(&b, r, MarkdownOptions{}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, bad := range []string{"<script>", "<img", "[link](", "**bold**", "c`hart"} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped %q in:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, `a\|b`) {
		t.Errorf("pipe not escaped:\n%s", out)
	}
}
