// Package trivy scans the chart's images with the Trivy CLI and turns the
// results into chartray findings: one finding per image and scanner, with
// the counts and the worst vulnerabilities, so that an image used by five
// workloads is reported once.
//
// Trivy runs as a subprocess with JSON output. It is not linked as a
// library: that would be a heavy dependency tied to Trivy's internal API.
package trivy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/Wamgleb/chartray/pkg/analyze"
	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/report"
)

// Options configure the scan.
type Options struct {
	// Binary is the trivy executable; default "trivy" from PATH.
	Binary string
	// Scanners are Trivy scanners: "vuln", "secret". Default: vuln.
	Scanners []string
	// Offline skips the database update and remote lookups (for CI with a
	// cached database).
	Offline bool
	// Timeout per image. Default 5 minutes.
	Timeout time.Duration
	// IgnoreUnfixed hides vulnerabilities without a fixed version.
	IgnoreUnfixed bool
}

// Runner runs a command and returns its stdout. Replaced in tests.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		return nil, fmt.Errorf("%w: %s", err, msg)
	}
	return stdout.Bytes(), nil
}

// Scanner runs Trivy.
type Scanner struct {
	opts Options
	run  Runner
}

// New returns a scanner. run may be nil.
func New(opts Options, run Runner) *Scanner {
	if opts.Binary == "" {
		opts.Binary = "trivy"
	}
	if len(opts.Scanners) == 0 {
		opts.Scanners = []string{"vuln"}
	}
	if opts.Timeout == 0 {
		opts.Timeout = 5 * time.Minute
	}
	if run == nil {
		run = execRunner
	}
	return &Scanner{opts: opts, run: run}
}

// Available reports whether the trivy binary can be found.
func (s *Scanner) Available() error {
	if _, err := exec.LookPath(s.opts.Binary); err != nil {
		return fmt.Errorf("trivy not found (%s): install it or pass --trivy-binary", s.opts.Binary)
	}
	return nil
}

// Scan scans every image. Images that fail to scan produce a warning and no
// findings, so one unreachable registry does not hide the rest.
func (s *Scanner) Scan(ctx context.Context, images []report.Image, templates map[string]string) ([]finding.Finding, []string) {
	var out []finding.Finding
	var warnings []string
	for _, im := range images {
		fs, err := s.scanImage(ctx, im, templates)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("trivy could not scan %s: %v", im.Ref, err))
			continue
		}
		out = append(out, fs...)
	}
	return out, warnings
}

func (s *Scanner) args(image string) []string {
	args := []string{"image", "--format", "json", "--quiet", "--scanners", strings.Join(s.opts.Scanners, ",")}
	if s.opts.Offline {
		args = append(args, "--skip-db-update", "--offline-scan")
	}
	if s.opts.IgnoreUnfixed {
		args = append(args, "--ignore-unfixed")
	}
	// The image reference comes from a third-party chart: end option
	// parsing so it can never be read as a flag.
	return append(args, "--", image)
}

func (s *Scanner) scanImage(ctx context.Context, im report.Image, templates map[string]string) ([]finding.Finding, error) {
	if strings.HasPrefix(im.Ref, "-") || strings.ContainsAny(im.Ref, " \t\n") {
		return nil, errors.New("refusing a malformed image reference")
	}
	ctx, cancel := context.WithTimeout(ctx, s.opts.Timeout)
	defer cancel()
	data, err := s.run(ctx, s.opts.Binary, s.args(im.Ref)...)
	if err != nil {
		return nil, err
	}
	var rep trivyReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parsing trivy output: %w", err)
	}
	return toFindings(im, rep, templates[im.Ref]), nil
}

type trivyReport struct {
	Results []struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
		} `json:"Vulnerabilities"`
		Secrets []struct {
			RuleID   string `json:"RuleID"`
			Category string `json:"Category"`
			Severity string `json:"Severity"`
			Title    string `json:"Title"`
		} `json:"Secrets"`
	} `json:"Results"`
}

func severity(s string) finding.Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return finding.SeverityCritical
	case "HIGH":
		return finding.SeverityHigh
	case "MEDIUM":
		return finding.SeverityMedium
	case "LOW":
		return finding.SeverityLow
	default:
		return finding.SeverityInfo
	}
}

type vuln struct {
	id, pkg, installed, fixed string
	sev                       finding.Severity
}

func toFindings(im report.Image, rep trivyReport, template string) []finding.Finding {
	var vulns []vuln
	seen := map[string]bool{}
	type secret struct {
		title, target string
		sev           finding.Severity
	}
	var secrets []secret
	for _, r := range rep.Results {
		for _, v := range r.Vulnerabilities {
			key := v.VulnerabilityID + "|" + v.PkgName + "|" + v.InstalledVersion
			if seen[key] {
				continue
			}
			seen[key] = true
			vulns = append(vulns, vuln{id: v.VulnerabilityID, pkg: v.PkgName, installed: v.InstalledVersion, fixed: v.FixedVersion, sev: severity(v.Severity)})
		}
		for _, sc := range r.Secrets {
			// Only the rule and the file: never the matched text.
			secrets = append(secrets, secret{title: sc.Title, target: r.Target, sev: severity(sc.Severity)})
		}
	}
	res := finding.Resource{Kind: "Image", Name: im.Ref}
	used := strings.Join(im.Workloads, ", ")
	var out []finding.Finding

	if len(vulns) > 0 {
		sort.SliceStable(vulns, func(i, j int) bool {
			if vulns[i].sev != vulns[j].sev {
				return vulns[i].sev > vulns[j].sev
			}
			if (vulns[i].fixed != "") != (vulns[j].fixed != "") {
				return vulns[i].fixed != ""
			}
			return vulns[i].id < vulns[j].id
		})
		counts := map[finding.Severity]int{}
		fixable := 0
		for _, v := range vulns {
			counts[v.sev]++
			if v.fixed != "" {
				fixable++
			}
		}
		var parts []string
		for _, s := range []finding.Severity{finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow} {
			if counts[s] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
			}
		}
		var worst []string
		for i, v := range vulns {
			if i == 3 {
				break
			}
			w := fmt.Sprintf("%s in %s %s", v.id, v.pkg, v.installed)
			if v.fixed != "" {
				w += " (fixed in " + v.fixed + ")"
			}
			worst = append(worst, w)
		}
		f := finding.Finding{
			RuleID:   "TRIVY-VULN",
			Title:    "Image has known vulnerabilities",
			Severity: vulns[0].sev,
			Category: "image",
			Resource: res,
			Template: template,
			Evidence: fmt.Sprintf("%d vulnerabilities (%s), %d with a fix; worst: %s; used by %s",
				len(vulns), strings.Join(parts, ", "), fixable, strings.Join(worst, "; "), used),
			Remediation: "Update the image to a version with the fixes, or rebuild it on a patched base image.",
			Sources:     []finding.Source{finding.SourceTrivy},
		}
		f.Fingerprint = f.ComputeFingerprint()
		out = append(out, f)
	}
	if len(secrets) > 0 {
		sev := finding.SeverityInfo
		var titles []string
		for i, s := range secrets {
			if s.sev > sev {
				sev = s.sev
			}
			if i < 3 {
				titles = append(titles, fmt.Sprintf("%s in %s", s.title, s.target))
			}
		}
		f := finding.Finding{
			RuleID:      "TRIVY-SECRET",
			Title:       "Image contains embedded secrets",
			Severity:    sev,
			Category:    "image",
			Resource:    res,
			Template:    template,
			Evidence:    fmt.Sprintf("%d secret(s): %s; used by %s", len(secrets), strings.Join(titles, "; "), used),
			Remediation: "Remove the secret from the image and rotate it.",
			Sources:     []finding.Source{finding.SourceTrivy},
		}
		f.Fingerprint = f.ComputeFingerprint()
		out = append(out, f)
	}
	return out
}

// Rules describes the findings this package produces, for SARIF.
func Rules() []analyze.Meta {
	return []analyze.Meta{
		{ID: "TRIVY-VULN", Title: "Image has known vulnerabilities", Severity: finding.SeverityCritical, Category: "image",
			Description: "Trivy found vulnerable packages in an image the chart runs."},
		{ID: "TRIVY-SECRET", Title: "Image contains embedded secrets", Severity: finding.SeverityHigh, Category: "image",
			Description: "Trivy found credentials or keys inside an image the chart runs."},
	}
}
