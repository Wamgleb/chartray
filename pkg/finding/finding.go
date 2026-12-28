// Package finding defines the finding model shared by all analyzers and
// report formats.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Severity orders findings from informational to critical.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

// Severities lists all severities from lowest to highest.
func Severities() []Severity {
	return []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// ParseSeverity parses a severity name, case-insensitively.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(strings.TrimSpace(s), n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want one of %s)", s, strings.Join(severityNames, ", "))
}

// MarshalText implements encoding.TextMarshaler.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Resource identifies the Kubernetes object a finding is about.
type Resource struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
}

func (r Resource) String() string {
	if r.Namespace != "" {
		return fmt.Sprintf("%s/%s/%s", r.Kind, r.Namespace, r.Name)
	}
	return fmt.Sprintf("%s/%s", r.Kind, r.Name)
}

// Source names the engine that produced a finding.
type Source string

const (
	SourceChartray Source = "chartray"
	SourceTrivy    Source = "trivy"
)

// Finding is one problem found in a chart, a release or an image.
type Finding struct {
	RuleID   string   `json:"ruleId"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	// Category groups rules: pod, rbac, network, webhook, ...
	Category string   `json:"category,omitempty"`
	Resource Resource `json:"resource"`
	// Template is the chart template that produced the resource.
	Template string `json:"template,omitempty"`
	// Path is the JSON-path-like location inside the object, e.g.
	// "spec.template.spec.containers[0].securityContext.privileged".
	Path string `json:"path,omitempty"`
	// ValuesPath is the values key that turns the behavior on, when known.
	ValuesPath string `json:"valuesPath,omitempty"`
	// Evidence is a short, masked excerpt that shows the problem.
	Evidence string `json:"evidence,omitempty"`
	// Remediation is a hint for fixing the problem.
	Remediation string `json:"remediation,omitempty"`
	// Sources lists every engine that reported this finding.
	Sources []Source `json:"sources"`
	// Fingerprint identifies the finding across runs, for baselines and
	// SARIF. It hashes the rule, the resource and the path, not the text.
	Fingerprint string `json:"fingerprint"`
}

// ComputeFingerprint returns the stable identity of the finding.
func (f Finding) ComputeFingerprint() string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		f.RuleID, f.Resource.Kind, f.Resource.Namespace, f.Resource.Name, f.Path,
	}, "\x00")))
	return hex.EncodeToString(h[:8])
}

// Sort orders findings by severity (highest first), then rule, then resource.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Resource.String() != b.Resource.String() {
			return a.Resource.String() < b.Resource.String()
		}
		return a.Path < b.Path
	})
}

// CountBySeverity returns how many findings there are of each severity.
func CountBySeverity(fs []Finding) map[Severity]int {
	m := make(map[Severity]int, len(severityNames))
	for _, s := range Severities() {
		m[s] = 0
	}
	for _, f := range fs {
		m[f.Severity]++
	}
	return m
}

// AnyAtOrAbove reports whether any finding has severity >= threshold.
func AnyAtOrAbove(fs []Finding, threshold Severity) bool {
	for _, f := range fs {
		if f.Severity >= threshold {
			return true
		}
	}
	return false
}
