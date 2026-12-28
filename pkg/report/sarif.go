package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/Wamgleb/chartray/pkg/finding"
)

// SARIF 2.1.0, the subset GitHub code scanning reads.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	ShortDescription     sarifText       `json:"shortDescription"`
	FullDescription      *sarifText      `json:"fullDescription,omitempty"`
	DefaultConfiguration sarifConfig     `json:"defaultConfiguration"`
	Properties           sarifProperties `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifProperties struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical  `json:"physicalLocation"`
	LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

func sarifLevel(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical, finding.SeverityHigh:
		return "error"
	case finding.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity maps to GitHub's CVSS-like buckets.
func securitySeverity(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical:
		return "9.5"
	case finding.SeverityHigh:
		return "8.0"
	case finding.SeverityMedium:
		return "5.5"
	case finding.SeverityLow:
		return "3.0"
	default:
		return "0.0"
	}
}

// templateURI maps "chart/templates/x.yaml" to a path relative to the
// working directory when the chart was loaded from a directory.
func templateURI(base, template string) string {
	if template == "" {
		return "Chart.yaml"
	}
	if base == "" {
		return template
	}
	_, rest, ok := strings.Cut(template, "/")
	if !ok {
		return template
	}
	return path.Clean(path.Join(base, rest))
}

// WriteSARIF writes the findings as SARIF 2.1.0.
func WriteSARIF(w io.Writer, r *Report) error {
	rules := make([]sarifRule, 0, len(r.rules))
	sevByRule := map[string]finding.Severity{}
	for _, f := range r.Findings {
		if f.Severity > sevByRule[f.RuleID] {
			sevByRule[f.RuleID] = f.Severity
		}
	}
	for _, m := range r.rules {
		sev := m.Severity
		if s, ok := sevByRule[m.ID]; ok {
			sev = s
		}
		sr := sarifRule{
			ID:                   m.ID,
			Name:                 ruleName(m.Title),
			ShortDescription:     sarifText{Text: m.Title},
			DefaultConfiguration: sarifConfig{Level: sarifLevel(sev)},
			Properties:           sarifProperties{Tags: []string{"security", "kubernetes", "helm", m.Category}, SecuritySeverity: securitySeverity(sev)},
		}
		if m.Description != "" {
			sr.FullDescription = &sarifText{Text: m.Description}
		}
		rules = append(rules, sr)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		msg := f.Title + ": " + f.Evidence
		if f.Remediation != "" {
			msg += ". " + f.Remediation
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifText{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: templateURI(r.base, f.Template)},
					Region:           sarifRegion{StartLine: 1},
				},
				LogicalLocations: []sarifLogical{{FullyQualifiedName: f.Resource.String() + pathSuffix(f.Path), Kind: "resource"}},
			}},
			PartialFingerprints: map[string]string{"chartray/v1": f.Fingerprint},
			Properties:          map[string]any{"severity": f.Severity.String(), "resource": f.Resource.String()},
		})
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name: "chartray", Version: r.Tool.Version,
				InformationURI: "https://github.com/Wamgleb/chartray",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(log); err != nil {
		return fmt.Errorf("writing SARIF: %w", err)
	}
	return nil
}

func pathSuffix(p string) string {
	if p == "" {
		return ""
	}
	return ":" + p
}

func ruleName(title string) string {
	var b strings.Builder
	up := true
	for _, r := range title {
		switch {
		case r >= 'a' && r <= 'z':
			if up {
				r -= 'a' - 'A'
			}
			b.WriteRune(r)
			up = false
		case (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			up = false
		default:
			up = true
		}
	}
	return b.String()
}
