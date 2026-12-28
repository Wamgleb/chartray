package finding

import (
	"encoding/json"
	"testing"
)

func TestParseSeverity(t *testing.T) {
	for _, s := range Severities() {
		got, err := ParseSeverity(s.String())
		if err != nil || got != s {
			t.Errorf("round trip %s: got %v, %v", s, got, err)
		}
	}
	if got, err := ParseSeverity(" HIGH "); err != nil || got != SeverityHigh {
		t.Errorf("case-insensitive parse: %v, %v", got, err)
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Error("expected error for unknown severity")
	}
}

func TestSeverityJSON(t *testing.T) {
	b, err := json.Marshal(Finding{RuleID: "X", Severity: SeverityMedium})
	if err != nil {
		t.Fatal(err)
	}
	var f Finding
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if f.Severity != SeverityMedium {
		t.Errorf("severity = %v", f.Severity)
	}
}

func TestSortAndThreshold(t *testing.T) {
	fs := []Finding{
		{RuleID: "B", Severity: SeverityLow, Resource: Resource{Kind: "Pod", Name: "a"}},
		{RuleID: "A", Severity: SeverityCritical, Resource: Resource{Kind: "Pod", Name: "b"}},
		{RuleID: "A", Severity: SeverityLow, Resource: Resource{Kind: "Pod", Name: "a"}},
	}
	Sort(fs)
	if fs[0].Severity != SeverityCritical || fs[1].RuleID != "A" || fs[2].RuleID != "B" {
		t.Errorf("unexpected order: %+v", fs)
	}
	if !AnyAtOrAbove(fs, SeverityHigh) || AnyAtOrAbove(fs[1:], SeverityMedium) {
		t.Error("threshold check is wrong")
	}
	c := CountBySeverity(fs)
	if c[SeverityLow] != 2 || c[SeverityCritical] != 1 || c[SeverityInfo] != 0 {
		t.Errorf("counts = %v", c)
	}
}

func TestResourceString(t *testing.T) {
	if s := (Resource{Kind: "ClusterRole", Name: "x"}).String(); s != "ClusterRole/x" {
		t.Error(s)
	}
	if s := (Resource{Kind: "Pod", Namespace: "ns", Name: "x"}).String(); s != "Pod/ns/x" {
		t.Error(s)
	}
}
