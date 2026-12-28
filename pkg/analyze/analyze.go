// Package analyze runs security rules over the object graph of a rendered
// chart.
//
// Two kinds of rules exist. Single-object checks (Pod and container
// settings) are declarative CEL rules in rules/*.yaml; users can add their
// own with --rules. Cross-resource checks (effective RBAC per workload,
// Service and NetworkPolicy wiring, webhooks) are written in Go on top of
// pkg/graph.
package analyze

import (
	"fmt"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
)

// Meta describes a rule. It feeds the SARIF rule table and docs.
type Meta struct {
	ID          string           `json:"id"`
	Title       string           `json:"title"`
	Description string           `json:"description,omitempty"`
	Severity    finding.Severity `json:"severity"` // default or highest severity
	Category    string           `json:"category"`
}

// Rule checks the graph and returns findings.
type Rule interface {
	Meta() Meta
	Check(g *graph.Graph) []finding.Finding
}

// Analyzer holds a rule set.
type Analyzer struct {
	rules []Rule
}

// Options configure the analyzer.
type Options struct {
	// RuleFiles are extra CEL rule files (YAML) to load.
	RuleFiles []string
}

// New builds an analyzer with the built-in rules and any extra rule files.
func New(opts Options) (*Analyzer, error) {
	celRules, err := BuiltinCELRules()
	if err != nil {
		return nil, fmt.Errorf("built-in rules: %w", err)
	}
	rules := append([]Rule{}, celRules...)
	rules = append(rules, goRules()...)
	for _, f := range opts.RuleFiles {
		extra, err := LoadCELRuleFile(f)
		if err != nil {
			return nil, err
		}
		rules = append(rules, extra...)
	}
	seen := map[string]bool{}
	for _, r := range rules {
		id := r.Meta().ID
		if seen[id] {
			return nil, fmt.Errorf("duplicate rule id %s", id)
		}
		seen[id] = true
	}
	return &Analyzer{rules: rules}, nil
}

// Rules returns the metadata of every loaded rule.
func (a *Analyzer) Rules() []Meta {
	out := make([]Meta, 0, len(a.rules))
	for _, r := range a.rules {
		out = append(out, r.Meta())
	}
	return out
}

// Run applies every rule and returns sorted findings with fingerprints.
func (a *Analyzer) Run(g *graph.Graph) []finding.Finding {
	var out []finding.Finding
	for _, r := range a.rules {
		out = append(out, r.Check(g)...)
	}
	for i := range out {
		out[i].Fingerprint = out[i].ComputeFingerprint()
	}
	finding.Sort(out)
	return out
}

func goRules() []Rule {
	return []Rule{
		hostPathRule{},
		rbacWorkloadRule{},
		rbacBindingRule{},
		rbacWildcardRule{},
		rbacAggregateRule{},
		serviceSelectorRule{},
		serviceTargetPortRule{},
		serviceExposureRule{},
		routeBackendRule{},
		netpolSelectorRule{},
		netpolOpenRule{},
		netpolCoverageRule{},
		webhookRule{},
		apiServiceRule{},
	}
}

// newFinding fills the fields every finding about object i shares.
func newFinding(m Meta, g *graph.Graph, i int, sev finding.Severity, path, evidence, remediation string) finding.Finding {
	o := &g.Objects[i]
	return finding.Finding{
		RuleID:      m.ID,
		Title:       m.Title,
		Severity:    sev,
		Category:    m.Category,
		Resource:    finding.Resource{APIVersion: o.APIVersion, Kind: o.Kind, Namespace: g.NamespaceOf(i), Name: o.Name},
		Template:    o.Template,
		Path:        path,
		Evidence:    evidence,
		Remediation: remediation,
		Sources:     []finding.Source{finding.SourceChartray},
	}
}

// hookNote describes a hook for evidence text, or returns "".
func hookNote(g *graph.Graph, i int) string {
	o := &g.Objects[i]
	if !o.Hook {
		return ""
	}
	return fmt.Sprintf(" (Helm hook: %v)", o.HookEvents)
}
