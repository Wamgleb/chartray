// Package diff compares the security picture of two chart versions: new and
// fixed findings, objects, images, API access, exposure and Pod Security
// levels. It answers "is it safe to upgrade?".
package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/report"
)

// SchemaVersion is the version of the JSON diff schema.
const SchemaVersion = "chartray.dev/diff/v1alpha1"

// Diff is the difference between two scans.
type Diff struct {
	SchemaVersion string        `json:"schemaVersion"`
	Old           report.Chart  `json:"old"`
	New           report.Chart  `json:"new"`
	Findings      FindingDiff   `json:"findings"`
	Objects       Change        `json:"objects"`
	Images        Change        `json:"images"`
	Access        Change        `json:"access"`
	Exposure      Change        `json:"exposure"`
	PSS           []LevelChange `json:"pss"`
}

// FindingDiff lists findings that appear only in one side.
type FindingDiff struct {
	Added   []finding.Finding `json:"added"`
	Removed []finding.Finding `json:"removed"`
}

// Change lists items that appear only in one side.
type Change struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
}

// LevelChange is a workload whose Pod Security level changed.
type LevelChange struct {
	Workload string `json:"workload"`
	Old      string `json:"old"`
	New      string `json:"new"`
}

// Empty reports whether nothing security-relevant changed.
func (d *Diff) Empty() bool {
	return len(d.Findings.Added)+len(d.Findings.Removed) == 0 &&
		d.Objects.empty() && d.Images.empty() && d.Access.empty() && d.Exposure.empty() && len(d.PSS) == 0
}

func (c Change) empty() bool { return len(c.Added)+len(c.Removed) == 0 }

// Compare builds the diff of two reports.
func Compare(old, cur *report.Report) *Diff {
	d := &Diff{SchemaVersion: SchemaVersion, Old: old.Chart, New: cur.Chart}

	of, nf := map[string]finding.Finding{}, map[string]finding.Finding{}
	for _, f := range old.Findings {
		of[f.Fingerprint] = f
	}
	for _, f := range cur.Findings {
		nf[f.Fingerprint] = f
	}
	d.Findings.Added = []finding.Finding{}
	d.Findings.Removed = []finding.Finding{}
	for fp, f := range nf {
		if _, ok := of[fp]; !ok {
			d.Findings.Added = append(d.Findings.Added, f)
		}
	}
	for fp, f := range of {
		if _, ok := nf[fp]; !ok {
			d.Findings.Removed = append(d.Findings.Removed, f)
		}
	}
	finding.Sort(d.Findings.Added)
	finding.Sort(d.Findings.Removed)

	d.Objects = change(objects(old), objects(cur))
	d.Images = change(images(old), images(cur))
	d.Access = change(access(old), access(cur))
	d.Exposure = change(exposure(old), exposure(cur))

	oldPSS := map[string]string{}
	for _, w := range old.Workloads {
		oldPSS[w.Kind+"/"+w.Namespace+"/"+w.Name] = w.PSS.Level
	}
	d.PSS = []LevelChange{}
	for _, w := range cur.Workloads {
		k := w.Kind + "/" + w.Namespace + "/" + w.Name
		if lvl, ok := oldPSS[k]; ok && lvl != w.PSS.Level {
			d.PSS = append(d.PSS, LevelChange{Workload: k, Old: lvl, New: w.PSS.Level})
		}
	}
	return d
}

func objects(r *report.Report) []string {
	out := make([]string, 0, len(r.Objects))
	for _, o := range r.Objects {
		if o.Namespace != "" {
			out = append(out, fmt.Sprintf("%s/%s/%s", o.Kind, o.Namespace, o.Name))
		} else {
			out = append(out, fmt.Sprintf("%s/%s", o.Kind, o.Name))
		}
	}
	return out
}

func images(r *report.Report) []string {
	out := make([]string, 0, len(r.Images))
	for _, im := range r.Images {
		out = append(out, im.Ref)
	}
	return out
}

func access(r *report.Report) []string {
	var out []string
	for _, a := range r.Access {
		for _, c := range a.Capabilities {
			scope := "cluster-wide"
			if c.Scope != "cluster" {
				scope = "in namespace " + c.Scope
			}
			out = append(out, fmt.Sprintf("ServiceAccount %s %s, %s", a.ServiceAccount, c.Title, scope))
		}
	}
	return out
}

func exposure(r *report.Report) []string {
	out := make([]string, 0, len(r.Exposure))
	for _, e := range r.Exposure {
		typ := e.Type
		if e.Internal {
			typ += " (internal)"
		}
		out = append(out, fmt.Sprintf("Service %s/%s %s %s", e.Namespace, e.Name, typ, strings.Join(e.Ports, ",")))
	}
	return out
}

func change(old, cur []string) Change {
	os, ns := set(old), set(cur)
	c := Change{Added: []string{}, Removed: []string{}}
	for k := range ns {
		if !os[k] {
			c.Added = append(c.Added, k)
		}
	}
	for k := range os {
		if !ns[k] {
			c.Removed = append(c.Removed, k)
		}
	}
	sort.Strings(c.Added)
	sort.Strings(c.Removed)
	return c
}

func set(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// WriteJSON writes the diff as indented JSON.
func WriteJSON(w io.Writer, d *Diff) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

func title(c report.Chart) string {
	if c.Version != "" {
		return c.Name + " " + c.Version
	}
	return c.Name
}

// WriteTable writes a human-readable diff.
func WriteTable(w io.Writer, d *Diff) error {
	fmt.Fprintf(w, "Security diff: %s → %s\n", title(d.Old), title(d.New))
	if d.Empty() {
		fmt.Fprintln(w, "\nNo security-relevant changes.")
		return nil
	}
	fmt.Fprintf(w, "Findings: %d new, %d fixed\n", len(d.Findings.Added), len(d.Findings.Removed))
	section := func(name string, c Change) {
		if c.empty() {
			return
		}
		fmt.Fprintf(w, "\n%s\n", name)
		for _, a := range c.Added {
			fmt.Fprintf(w, "  + %s\n", a)
		}
		for _, r := range c.Removed {
			fmt.Fprintf(w, "  - %s\n", r)
		}
	}
	section("API ACCESS", d.Access)
	section("EXPOSURE", d.Exposure)
	section("IMAGES", d.Images)
	if len(d.PSS) > 0 {
		fmt.Fprintln(w, "\nPOD SECURITY LEVEL")
		for _, l := range d.PSS {
			fmt.Fprintf(w, "  ~ %s: %s → %s\n", l.Workload, l.Old, l.New)
		}
	}
	section("OBJECTS", d.Objects)
	write := func(name, sign string, fs []finding.Finding) error {
		if len(fs) == 0 {
			return nil
		}
		fmt.Fprintf(w, "\n%s\n", name)
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, f := range fs {
			fmt.Fprintf(tw, "  %s %s\t%s\t%s\t%s\n", sign, strings.ToUpper(f.Severity.String()), f.RuleID, f.Resource, f.Evidence)
		}
		return tw.Flush()
	}
	if err := write("NEW FINDINGS", "+", d.Findings.Added); err != nil {
		return err
	}
	return write("FIXED FINDINGS", "-", d.Findings.Removed)
}

var mdEscaper = strings.NewReplacer(
	"\\", "\\\\", "|", "\\|", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]",
	"<", "&lt;", ">", "&gt;", "\n", " ", "\r", " ",
)

func md(s string) string { return mdEscaper.Replace(s) }

// WriteMarkdown writes the diff for a pull request comment.
func WriteMarkdown(w io.Writer, d *Diff) error {
	var err error
	p := func(format string, a ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, a...)
		}
	}
	p("## chartray: %s → %s\n\n", md(title(d.Old)), md(title(d.New)))
	if d.Empty() {
		p("No security-relevant changes.\n")
		return err
	}
	newHigh := 0
	for _, f := range d.Findings.Added {
		if f.Severity >= finding.SeverityHigh {
			newHigh++
		}
	}
	p("**%d new findings** (%d high or critical), %d fixed.\n\n", len(d.Findings.Added), newHigh, len(d.Findings.Removed))
	section := func(name string, c Change) {
		if c.empty() {
			return
		}
		p("### %s\n\n", name)
		for _, a := range c.Added {
			p("- ➕ %s\n", md(a))
		}
		for _, r := range c.Removed {
			p("- ➖ %s\n", md(r))
		}
		p("\n")
	}
	section("API access", d.Access)
	section("Exposure", d.Exposure)
	section("Images", d.Images)
	if len(d.PSS) > 0 {
		p("### Pod Security level\n\n")
		for _, l := range d.PSS {
			p("- %s: %s → %s\n", md(l.Workload), l.Old, l.New)
		}
		p("\n")
	}
	findings := func(name string, fs []finding.Finding) {
		if len(fs) == 0 {
			return
		}
		p("### %s\n\n| Severity | Rule | Resource | Detail |\n|---|---|---|---|\n", name)
		for _, f := range fs {
			p("| %s | `%s` | %s | %s |\n", f.Severity, f.RuleID, md(f.Resource.String()), md(f.Evidence))
		}
		p("\n")
	}
	findings("New findings", d.Findings.Added)
	findings("Fixed findings", d.Findings.Removed)
	if !d.Objects.empty() {
		p("<details><summary>Objects: %d added, %d removed</summary>\n\n", len(d.Objects.Added), len(d.Objects.Removed))
		for _, a := range d.Objects.Added {
			p("- ➕ %s\n", md(a))
		}
		for _, r := range d.Objects.Removed {
			p("- ➖ %s\n", md(r))
		}
		p("\n</details>\n")
	}
	return err
}
