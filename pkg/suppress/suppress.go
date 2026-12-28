// Package suppress hides known findings: a baseline file of accepted
// findings, and an ignore file whose entries need a reason and an expiry
// date, so that nothing is muted forever by accident.
package suppress

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/Wamgleb/chartray/pkg/finding"
)

// BaselineSchema is the schema version of baseline files.
const BaselineSchema = "chartray.dev/baseline/v1alpha1"

// Baseline is a set of accepted findings, keyed by fingerprint.
type Baseline struct {
	SchemaVersion string          `json:"schemaVersion"`
	Findings      []BaselineEntry `json:"findings"`
}

// BaselineEntry records one accepted finding. Only Fingerprint is used for
// matching; the rest makes the file reviewable.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"ruleId"`
	Resource    string `json:"resource"`
	Path        string `json:"path,omitempty"`
}

// NewBaseline builds a baseline from findings.
func NewBaseline(fs []finding.Finding) *Baseline {
	b := &Baseline{SchemaVersion: BaselineSchema, Findings: []BaselineEntry{}}
	for _, f := range fs {
		b.Findings = append(b.Findings, BaselineEntry{Fingerprint: f.Fingerprint, RuleID: f.RuleID, Resource: f.Resource.String(), Path: f.Path})
	}
	sort.Slice(b.Findings, func(i, j int) bool { return b.Findings[i].Fingerprint < b.Findings[j].Fingerprint })
	return b
}

// WriteBaseline writes a baseline file.
func WriteBaseline(file string, b *Baseline) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(data, '\n'), 0o644)
}

// LoadBaseline reads a baseline file. A chartray JSON report is accepted
// too: its findings become the baseline.
func LoadBaseline(file string) (*Baseline, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading baseline: %w", err)
	}
	var probe struct {
		SchemaVersion string            `json:"schemaVersion"`
		Findings      []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("baseline %s: %w", file, err)
	}
	b := &Baseline{SchemaVersion: BaselineSchema}
	for _, raw := range probe.Findings {
		var e BaselineEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("baseline %s: %w", file, err)
		}
		if e.Fingerprint == "" {
			return nil, fmt.Errorf("baseline %s: entry without fingerprint", file)
		}
		b.Findings = append(b.Findings, e)
	}
	return b, nil
}

// IgnoreFile lists findings to ignore for a while.
type IgnoreFile struct {
	Ignores []Ignore `json:"ignores"`
}

// Ignore matches findings by rule and, optionally, resource and path globs.
type Ignore struct {
	Rule     string `json:"rule"`
	Resource string `json:"resource,omitempty"` // glob on Kind/namespace/name or Kind/name
	Template string `json:"template,omitempty"` // glob on the template path
	Reason   string `json:"reason"`
	Expires  string `json:"expires"` // YYYY-MM-DD, required

	expires time.Time
}

// LoadIgnoreFile reads and validates an ignore file.
func LoadIgnoreFile(file string) (*IgnoreFile, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading ignore file: %w", err)
	}
	var f IgnoreFile
	if err := yaml.UnmarshalStrict(data, &f); err != nil {
		return nil, fmt.Errorf("ignore file %s: %w", file, err)
	}
	var errs []error
	for i := range f.Ignores {
		ig := &f.Ignores[i]
		if ig.Rule == "" {
			errs = append(errs, fmt.Errorf("ignores[%d]: rule is required", i))
		}
		if ig.Reason == "" {
			errs = append(errs, fmt.Errorf("ignores[%d] (%s): reason is required", i, ig.Rule))
		}
		t, err := time.Parse("2006-01-02", ig.Expires)
		if err != nil {
			errs = append(errs, fmt.Errorf("ignores[%d] (%s): expires must be a date like 2027-03-31", i, ig.Rule))
		}
		ig.expires = t
		for _, g := range []string{ig.Resource, ig.Template} {
			if _, err := path.Match(g, ""); err != nil {
				errs = append(errs, fmt.Errorf("ignores[%d] (%s): bad glob %q", i, ig.Rule, g))
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("ignore file %s: %w", file, err)
	}
	return &f, nil
}

func (ig *Ignore) matches(f finding.Finding) bool {
	if ok, _ := path.Match(ig.Rule, f.RuleID); !ok {
		return false
	}
	if ig.Resource != "" {
		if ok, _ := path.Match(ig.Resource, f.Resource.String()); !ok {
			return false
		}
	}
	if ig.Template != "" {
		if ok, _ := path.Match(ig.Template, f.Template); !ok {
			return false
		}
	}
	return true
}

// Suppressed is a hidden finding and why it was hidden.
type Suppressed struct {
	Finding finding.Finding `json:"finding"`
	By      string          `json:"by"` // "baseline" or "ignore"
	Reason  string          `json:"reason,omitempty"`
	Expires string          `json:"expires,omitempty"`
}

// Warning is a note about the suppression inputs, such as an expired ignore.
type Warning string

// Apply splits findings into active and suppressed ones.
func Apply(fs []finding.Finding, b *Baseline, ig *IgnoreFile, now time.Time) (active []finding.Finding, hidden []Suppressed, warnings []Warning) {
	known := map[string]bool{}
	if b != nil {
		for _, e := range b.Findings {
			known[e.Fingerprint] = true
		}
	}
	usedExpired := map[int]bool{}
	for _, f := range fs {
		if known[f.Fingerprint] {
			hidden = append(hidden, Suppressed{Finding: f, By: "baseline"})
			continue
		}
		matched := false
		if ig != nil {
			for i := range ig.Ignores {
				e := &ig.Ignores[i]
				if !e.matches(f) {
					continue
				}
				if now.After(e.expires.AddDate(0, 0, 1)) {
					usedExpired[i] = true
					continue
				}
				hidden = append(hidden, Suppressed{Finding: f, By: "ignore", Reason: e.Reason, Expires: e.Expires})
				matched = true
				break
			}
		}
		if !matched {
			active = append(active, f)
		}
	}
	for i := range usedExpired {
		e := ig.Ignores[i]
		warnings = append(warnings, Warning(fmt.Sprintf("ignore for %s expired on %s and no longer applies (reason was: %s)", e.Rule, e.Expires, e.Reason)))
	}
	sort.Slice(warnings, func(i, j int) bool { return warnings[i] < warnings[j] })
	if active == nil {
		active = []finding.Finding{}
	}
	return active, hidden, warnings
}
