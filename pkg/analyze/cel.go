package analyze

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/ext"
	"sigs.k8s.io/yaml"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
)

// celCostLimit stops a runaway user rule on one object.
const celCostLimit = 1_000_000

//go:embed rules/*.yaml
var builtinRules embed.FS

// Scope says what a CEL rule is evaluated against.
type Scope string

const (
	// ScopeContainer: once per container, init container and ephemeral
	// container of every workload. Variables: container, pod, podMeta, object.
	ScopeContainer Scope = "container"
	// ScopePod: once per workload. Variables: pod, podMeta, object.
	ScopePod Scope = "pod"
	// ScopeObject: once per object whose kind is listed in kinds.
	// Variables: object.
	ScopeObject Scope = "object"
)

// CELRuleSpec is the YAML form of a declarative rule.
type CELRuleSpec struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Severity    string   `json:"severity"`
	Category    string   `json:"category,omitempty"`
	Scope       Scope    `json:"scope"`
	Kinds       []string `json:"kinds,omitempty"`
	// When is a CEL expression that is true when the object violates the rule.
	When string `json:"when"`
	// Evidence is a CEL expression that returns a short string.
	Evidence string `json:"evidence,omitempty"`
	// Path is appended to the container, pod spec or object path.
	Path        string `json:"path,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// CELRuleFile is a YAML file with rules.
type CELRuleFile struct {
	Rules []CELRuleSpec `json:"rules"`
}

type celRule struct {
	spec     CELRuleSpec
	meta     Meta
	when     cel.Program
	evidence cel.Program
	kinds    map[string]bool
}

var celEnv = func() *cel.Env {
	env, err := cel.NewEnv(
		cel.Variable("object", cel.DynType),
		cel.Variable("pod", cel.DynType),
		cel.Variable("podMeta", cel.DynType),
		cel.Variable("container", cel.DynType),
		cel.OptionalTypes(),
		ext.Strings(),
		ext.Lists(),
		ext.Sets(),
	)
	if err != nil {
		panic(err)
	}
	return env
}()

// BuiltinCELRules compiles the embedded rule files.
func BuiltinCELRules() ([]Rule, error) {
	entries, err := fs.ReadDir(builtinRules, "rules")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var out []Rule
	for _, n := range names {
		b, err := builtinRules.ReadFile(path.Join("rules", n))
		if err != nil {
			return nil, err
		}
		rs, err := ParseCELRules(b, n)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

// LoadCELRuleFile reads and compiles a user rule file.
func LoadCELRuleFile(file string) ([]Rule, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading rules: %w", err)
	}
	return ParseCELRules(b, file)
}

// ParseCELRules compiles the rules in a YAML document.
func ParseCELRules(b []byte, name string) ([]Rule, error) {
	var f CELRuleFile
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var out []Rule
	for _, spec := range f.Rules {
		r, err := compileCELRule(spec)
		if err != nil {
			return nil, fmt.Errorf("%s: rule %s: %w", name, spec.ID, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func compileCELRule(spec CELRuleSpec) (*celRule, error) {
	if spec.ID == "" || spec.Title == "" || spec.When == "" {
		return nil, fmt.Errorf("id, title and when are required")
	}
	sev, err := finding.ParseSeverity(spec.Severity)
	if err != nil {
		return nil, err
	}
	switch spec.Scope {
	case ScopeContainer, ScopePod:
	case ScopeObject:
		if len(spec.Kinds) == 0 {
			return nil, fmt.Errorf("scope object needs kinds")
		}
	default:
		return nil, fmt.Errorf("unknown scope %q", spec.Scope)
	}
	r := &celRule{spec: spec, kinds: map[string]bool{}}
	for _, k := range spec.Kinds {
		r.kinds[k] = true
	}
	cat := spec.Category
	if cat == "" {
		cat = "pod"
	}
	r.meta = Meta{ID: spec.ID, Title: spec.Title, Description: spec.Description, Severity: sev, Category: cat}

	r.when, err = compileExpr(spec.When, types.BoolType)
	if err != nil {
		return nil, fmt.Errorf("when: %w", err)
	}
	if spec.Evidence != "" {
		r.evidence, err = compileExpr(spec.Evidence, types.StringType)
		if err != nil {
			return nil, fmt.Errorf("evidence: %w", err)
		}
	}
	return r, nil
}

func compileExpr(expr string, want *types.Type) (cel.Program, error) {
	ast, iss := celEnv.Compile(expr)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if ot := ast.OutputType(); !ot.IsExactType(want) && !ot.IsExactType(types.DynType) {
		return nil, fmt.Errorf("expression returns %s, want %s", ot, want)
	}
	return celEnv.Program(ast, cel.EvalOptions(cel.OptOptimize), cel.CostLimit(celCostLimit))
}

func (r *celRule) Meta() Meta { return r.meta }

func (r *celRule) Check(g *graph.Graph) []finding.Finding {
	var out []finding.Finding
	switch r.spec.Scope {
	case ScopeObject:
		for i := range g.Objects {
			if !r.kinds[g.Objects[i].Kind] {
				continue
			}
			vars := map[string]any{"object": g.Objects[i].Raw, "pod": nil, "podMeta": nil, "container": nil}
			if f, ok := r.eval(g, i, vars, joinPath("", r.spec.Path)); ok {
				out = append(out, f)
			}
		}
	default:
		for _, w := range g.Workloads() {
			t, _ := graph.PodTemplate(&g.Objects[w])
			podMeta := map[string]any{"labels": toAny(t.Labels), "annotations": toAny(t.Annotations)}
			base := map[string]any{"object": g.Objects[w].Raw, "pod": t.Spec, "podMeta": podMeta, "container": nil}
			if r.spec.Scope == ScopePod {
				if f, ok := r.eval(g, w, base, joinPath(t.SpecPath, r.spec.Path)); ok {
					out = append(out, f)
				}
				continue
			}
			for _, c := range graph.Containers(t) {
				vars := map[string]any{"object": base["object"], "pod": base["pod"], "podMeta": podMeta, "container": c.Spec}
				if f, ok := r.eval(g, w, vars, joinPath(c.Path, r.spec.Path)); ok {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// eval runs the compiled CEL programs. CEL is a sandboxed, side-effect free
// expression language with no I/O, so user rule files cannot run code.
func (r *celRule) eval(g *graph.Graph, i int, vars map[string]any, p string) (finding.Finding, bool) {
	v, _, err := r.when.Eval(vars)
	if err != nil {
		// A rule that cannot be evaluated on an object is not a finding;
		// field-type surprises in rendered YAML are common.
		return finding.Finding{}, false
	}
	if b, ok := v.Value().(bool); !ok || !b {
		return finding.Finding{}, false
	}
	evidence := ""
	if r.evidence != nil {
		if ev, _, err := r.evidence.Eval(vars); err == nil {
			evidence, _ = ev.Value().(string)
		}
	}
	return newFinding(r.meta, g, i, r.meta.Severity, p, evidence+hookNote(g, i), r.spec.Remediation), true
}

func joinPath(base, suffix string) string {
	switch {
	case suffix == "":
		return base
	case base == "":
		return suffix
	case strings.HasPrefix(suffix, "["):
		return base + suffix
	default:
		return base + "." + suffix
	}
}

func toAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
