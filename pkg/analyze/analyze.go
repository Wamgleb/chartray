// Package analyze runs rules over rendered objects.
//
// Stage 0 ships the rule interface and a couple of seed rules so that the
// whole pipeline (load → render → analyze → report) is exercised end to end.
// The full rule set, the object graph and CEL rules arrive in stage 1.
package analyze

import (
	"fmt"
	"strings"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/render"
)

// Rule checks one object at a time.
type Rule interface {
	ID() string
	Title() string
	Check(obj *render.Object, ctx *Context) []finding.Finding
}

// Context carries data that rules may need beyond the object itself.
type Context struct {
	// Namespace is the release namespace, used for objects without one.
	Namespace string
}

// DefaultRules returns the built-in rules.
func DefaultRules() []Rule {
	return []Rule{
		privilegedContainer{},
		sensitiveHostPath{},
	}
}

// Run applies rules to every object and returns sorted findings.
func Run(objs []render.Object, rules []Rule, ctx *Context) []finding.Finding {
	if ctx == nil {
		ctx = &Context{}
	}
	var out []finding.Finding
	for i := range objs {
		for _, r := range rules {
			out = append(out, r.Check(&objs[i], ctx)...)
		}
	}
	finding.Sort(out)
	return out
}

func resourceOf(obj *render.Object, ctx *Context) finding.Resource {
	ns := obj.Namespace
	if ns == "" && ctx != nil {
		ns = ctx.Namespace
	}
	return finding.Resource{APIVersion: obj.APIVersion, Kind: obj.Kind, Namespace: ns, Name: obj.Name}
}

// PodSpec locates the pod spec inside a workload and returns it with its
// path. ok is false when the object does not carry a pod template.
func PodSpec(obj *render.Object) (spec map[string]any, path string, ok bool) {
	switch obj.Kind {
	case "Pod":
		return mapAt(obj.Raw, "spec"), "spec", mapAt(obj.Raw, "spec") != nil
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job":
		s := mapAt(obj.Raw, "spec", "template", "spec")
		return s, "spec.template.spec", s != nil
	case "CronJob":
		s := mapAt(obj.Raw, "spec", "jobTemplate", "spec", "template", "spec")
		return s, "spec.jobTemplate.spec.template.spec", s != nil
	}
	return nil, "", false
}

// Container is a container or init container with its path.
type Container struct {
	Spec map[string]any
	Path string
	Name string
}

// Containers returns all containers, init containers and ephemeral
// containers of a pod spec.
func Containers(spec map[string]any, specPath string) []Container {
	var out []Container
	for _, field := range []string{"initContainers", "containers", "ephemeralContainers"} {
		list, _ := spec[field].([]any)
		for i, c := range list {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			name, _ := cm["name"].(string)
			out = append(out, Container{Spec: cm, Path: fmt.Sprintf("%s.%s[%d]", specPath, field, i), Name: name})
		}
	}
	return out
}

func mapAt(m map[string]any, keys ...string) map[string]any {
	cur := m
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

// --- seed rules -------------------------------------------------------------

type privilegedContainer struct{}

func (privilegedContainer) ID() string    { return "CR-POD-001" }
func (privilegedContainer) Title() string { return "Container runs privileged" }

func (r privilegedContainer) Check(obj *render.Object, ctx *Context) []finding.Finding {
	spec, sp, ok := PodSpec(obj)
	if !ok {
		return nil
	}
	var out []finding.Finding
	for _, c := range Containers(spec, sp) {
		sc := mapAt(c.Spec, "securityContext")
		if sc == nil {
			continue
		}
		if p, _ := sc["privileged"].(bool); p {
			out = append(out, finding.Finding{
				RuleID:      r.ID(),
				Title:       r.Title(),
				Severity:    finding.SeverityCritical,
				Resource:    resourceOf(obj, ctx),
				Template:    obj.Template,
				Path:        c.Path + ".securityContext.privileged",
				Evidence:    fmt.Sprintf("container %q: privileged: true", c.Name),
				Remediation: "Remove privileged: true; grant only the specific capabilities the workload needs.",
				Sources:     []finding.Source{finding.SourceChartray},
			})
		}
	}
	return out
}

type sensitiveHostPath struct{}

func (sensitiveHostPath) ID() string    { return "CR-POD-002" }
func (sensitiveHostPath) Title() string { return "Sensitive host path mounted" }

// sensitivePaths maps a host path prefix to the severity of mounting it.
var sensitivePaths = []struct {
	prefix   string
	severity finding.Severity
}{
	{"/var/run/docker.sock", finding.SeverityCritical},
	{"/run/docker.sock", finding.SeverityCritical},
	{"/run/containerd/containerd.sock", finding.SeverityCritical},
	{"/var/run/containerd/containerd.sock", finding.SeverityCritical},
	{"/var/run/crio/crio.sock", finding.SeverityCritical},
	{"/var/lib/kubelet", finding.SeverityHigh},
	{"/etc/kubernetes", finding.SeverityHigh},
	{"/proc", finding.SeverityHigh},
	{"/etc", finding.SeverityHigh},
	{"/root", finding.SeverityHigh},
	{"/var/lib/docker", finding.SeverityHigh},
	{"/var/log", finding.SeverityMedium},
}

func classifyHostPath(p string) (finding.Severity, bool) {
	clean := strings.TrimRight(p, "/")
	if clean == "" {
		return finding.SeverityCritical, true // "/" itself
	}
	for _, s := range sensitivePaths {
		if clean == s.prefix || strings.HasPrefix(clean, s.prefix+"/") {
			return s.severity, true
		}
	}
	return 0, false
}

func (r sensitiveHostPath) Check(obj *render.Object, ctx *Context) []finding.Finding {
	spec, sp, ok := PodSpec(obj)
	if !ok {
		return nil
	}
	vols, _ := spec["volumes"].([]any)
	var out []finding.Finding
	for i, v := range vols {
		vm, _ := v.(map[string]any)
		hp := mapAt(vm, "hostPath")
		if hp == nil {
			continue
		}
		path, _ := hp["path"].(string)
		sev, hit := classifyHostPath(path)
		if !hit {
			continue
		}
		name, _ := vm["name"].(string)
		out = append(out, finding.Finding{
			RuleID:      r.ID(),
			Title:       r.Title(),
			Severity:    sev,
			Resource:    resourceOf(obj, ctx),
			Template:    obj.Template,
			Path:        fmt.Sprintf("%s.volumes[%d].hostPath.path", sp, i),
			Evidence:    fmt.Sprintf("volume %q mounts host path %s", name, path),
			Remediation: "Avoid hostPath; if the workload is a node agent, mount the narrowest path read-only.",
			Sources:     []finding.Source{finding.SourceChartray},
		})
	}
	return out
}
