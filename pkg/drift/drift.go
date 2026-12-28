// Package drift compares Kubernetes objects field by field and tells who
// changed a field, using managedFields.
//
// The comparison only looks at fields the expected object sets: fields the
// API server or a controller adds (defaults, status, clusterIP) are not
// drift. Named lists (containers, volumes, env) are matched by name, so an
// injected sidecar shows up as an added item.
package drift

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"
)

// Kind of a change.
type Kind string

const (
	Changed Kind = "changed" // the field has another value
	Removed Kind = "removed" // the field or list item is gone
	Added   Kind = "added"   // a named list item that the expected object lacks
)

// Segment is one step of a field path.
type Segment struct {
	Key   string // map key, or "" for a list item
	Name  string // list item matched by name
	Index int    // list item matched by position (-1 when named)
}

// Path is a field path.
type Path []Segment

func (p Path) String() string {
	var b strings.Builder
	for _, s := range p {
		switch {
		case s.Key != "":
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.Key)
		case s.Name != "":
			fmt.Fprintf(&b, "[name=%s]", s.Name)
		default:
			fmt.Fprintf(&b, "[%d]", s.Index)
		}
	}
	return b.String()
}

// Has reports whether the path contains a map key.
func (p Path) Has(key string) bool {
	for _, s := range p {
		if s.Key == key {
			return true
		}
	}
	return false
}

// HasPrefix reports whether the path starts with the given keys.
func (p Path) HasPrefix(keys ...string) bool {
	if len(p) < len(keys) {
		return false
	}
	for i, k := range keys {
		if p[i].Key != k {
			return false
		}
	}
	return true
}

// Change is one difference.
type Change struct {
	Path     Path   `json:"-"`
	Field    string `json:"path"`
	Kind     Kind   `json:"kind"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
	// Managers lists the field managers that own the field in the actual
	// object, when managedFields tell.
	Managers []string `json:"managers,omitempty"`
}

// skippedMeta are metadata fields that always differ.
var skippedMeta = map[string]bool{
	"managedFields": true, "resourceVersion": true, "uid": true, "creationTimestamp": true,
	"generation": true, "selfLink": true, "ownerReferences": true, "finalizers": true,
	"deletionTimestamp": true, "deletionGracePeriodSeconds": true,
}

// ignoredAnnotations change on every rollout or apply.
var ignoredAnnotations = map[string]bool{
	"kubectl.kubernetes.io/last-applied-configuration": true,
	"deployment.kubernetes.io/revision":                true,
	"kubectl.kubernetes.io/restartedAt":                true,
	"meta.helm.sh/release-name":                        true,
	"meta.helm.sh/release-namespace":                   true,
}

// Compare returns the changes from expected to actual. actual may be nil
// when the object is missing; the caller reports that.
func Compare(expected, actual map[string]any) []Change {
	var out []Change
	for _, k := range sortedKeys(expected) {
		if k == "status" {
			continue
		}
		p := Path{{Key: k, Index: -1}}
		if k == "metadata" {
			em, _ := expected[k].(map[string]any)
			am, _ := actual[k].(map[string]any)
			for _, mk := range sortedKeys(em) {
				if skippedMeta[mk] {
					continue
				}
				mp := append(append(Path{}, p...), Segment{Key: mk, Index: -1})
				if mk == "annotations" {
					ea, _ := em[mk].(map[string]any)
					aa, _ := am[mk].(map[string]any)
					for _, ak := range sortedKeys(ea) {
						if ignoredAnnotations[ak] {
							continue
						}
						out = walk(out, append(append(Path{}, mp...), Segment{Key: ak, Index: -1}), ea[ak], aa[ak], hasKey(aa, ak))
					}
					continue
				}
				out = walk(out, mp, em[mk], am[mk], hasKey(am, mk))
			}
			continue
		}
		out = walk(out, p, expected[k], actual[k], hasKey(actual, k))
	}
	for i := range out {
		out[i].Field = out[i].Path.String()
	}
	return out
}

func hasKey(m map[string]any, k string) bool {
	if m == nil {
		return false
	}
	_, ok := m[k]
	return ok
}

func walk(out []Change, p Path, exp, act any, present bool) []Change {
	if exp == nil || isEmpty(exp) {
		// The API server drops empty maps, lists and nulls.
		return out
	}
	if !present {
		return append(out, Change{Path: clone(p), Kind: Removed, Expected: short(exp)})
	}
	switch e := exp.(type) {
	case map[string]any:
		a, ok := act.(map[string]any)
		if !ok {
			return append(out, Change{Path: clone(p), Kind: Changed, Expected: short(exp), Actual: short(act)})
		}
		for _, k := range sortedKeys(e) {
			out = walk(out, append(clone(p), Segment{Key: k, Index: -1}), e[k], a[k], hasKey(a, k))
		}
		return out
	case []any:
		a, ok := act.([]any)
		if !ok {
			return append(out, Change{Path: clone(p), Kind: Changed, Expected: short(exp), Actual: short(act)})
		}
		if named(e) && named(a) {
			byName := map[string]any{}
			for _, x := range a {
				byName[nameOf(x)] = x
			}
			want := map[string]bool{}
			for _, x := range e {
				n := nameOf(x)
				want[n] = true
				got, ok := byName[n]
				out = walk(out, append(clone(p), Segment{Name: n, Index: -1}), x, got, ok)
			}
			for _, x := range a {
				if n := nameOf(x); !want[n] {
					out = append(out, Change{Path: append(clone(p), Segment{Name: n, Index: -1}), Kind: Added, Actual: short(x)})
				}
			}
			return out
		}
		if isScalarList(e) {
			if !sameScalarSet(e, a) {
				out = append(out, Change{Path: clone(p), Kind: Changed, Expected: short(exp), Actual: short(act)})
			}
			return out
		}
		for i, x := range e {
			if i >= len(a) {
				out = append(out, Change{Path: append(clone(p), Segment{Index: i}), Kind: Removed, Expected: short(x)})
				continue
			}
			out = walk(out, append(clone(p), Segment{Index: i}), x, a[i], true)
		}
		return out
	default:
		if !scalarEqual(exp, act) {
			return append(out, Change{Path: clone(p), Kind: Changed, Expected: short(exp), Actual: short(act)})
		}
		return out
	}
}

func clone(p Path) Path { return append(Path{}, p...) }

func isEmpty(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		return len(x) == 0
	case []any:
		return len(x) == 0
	}
	return false
}

func named(list []any) bool {
	if len(list) == 0 {
		return false
	}
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			return false
		}
		if _, ok := m["name"].(string); !ok {
			return false
		}
	}
	return true
}

func nameOf(x any) string {
	m, _ := x.(map[string]any)
	s, _ := m["name"].(string)
	return s
}

func isScalarList(list []any) bool {
	for _, x := range list {
		switch x.(type) {
		case map[string]any, []any:
			return false
		}
	}
	return true
}

func sameScalarSet(a, b []any) bool {
	if len(a) != len(b) {
		return false
	}
	// Order matters for args and command; compare in order.
	for i := range a {
		if !scalarEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

// scalarEqual compares leniently: 8080 equals "8080", "500m" equals 0.5,
// and "1Gi" equals "1024Mi".
func scalarEqual(a, b any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	af, aok := toFloat(a)
	bf, bok := toFloat(b)
	if aok && bok {
		return math.Abs(af-bf) < 1e-9
	}
	as, bs := fmt.Sprint(a), fmt.Sprint(b)
	if as == bs {
		return true
	}
	qa, errA := resource.ParseQuantity(as)
	qb, errB := resource.ParseQuantity(bs)
	if errA == nil && errB == nil {
		return qa.Cmp(qb) == 0
	}
	return false
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(x, 64)
		return f, err == nil
	}
	return 0, false
}

func short(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return truncate(s)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return truncate(fmt.Sprint(v))
	}
	return truncate(string(b))
}

func truncate(s string) string {
	if len(s) > 120 {
		return s[:117] + "..."
	}
	return s
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// --- managedFields ---------------------------------------------------------------

// Owners returns, for a path, the managers in managedFields that own the
// deepest matching field. Positional list items cannot be mapped and stop
// the search at their parent.
func Owners(obj map[string]any, p Path) []string {
	md, _ := obj["metadata"].(map[string]any)
	entries, _ := md["managedFields"].([]any)
	type hit struct {
		manager string
		depth   int
	}
	var hits []hit
	best := 0
	for _, e := range entries {
		em, _ := e.(map[string]any)
		manager, _ := em["manager"].(string)
		if op, _ := em["operation"].(string); op != "" && op != "Apply" && op != "Update" {
			continue
		}
		fields, _ := em["fieldsV1"].(map[string]any)
		d := matchDepth(fields, p)
		if d == 0 {
			continue
		}
		hits = append(hits, hit{manager, d})
		if d > best {
			best = d
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, h := range hits {
		if h.depth == best && !seen[h.manager] {
			seen[h.manager] = true
			out = append(out, h.manager)
		}
	}
	sort.Strings(out)
	return out
}

func matchDepth(fields map[string]any, p Path) int {
	cur := fields
	depth := 0
	for _, s := range p {
		if cur == nil {
			break
		}
		var key string
		switch {
		case s.Key != "":
			key = "f:" + s.Key
		case s.Name != "":
			nb, _ := json.Marshal(map[string]string{"name": s.Name})
			key = "k:" + string(nb)
		default:
			return depth
		}
		next, ok := cur[key]
		if !ok {
			return depth
		}
		depth++
		cur, _ = next.(map[string]any)
	}
	return depth
}
