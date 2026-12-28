package analyze

import (
	"fmt"
	"strings"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
)

type hostPathRule struct{}

func (hostPathRule) Meta() Meta {
	return Meta{
		ID:          "CR-POD-002",
		Title:       "Host path mounted",
		Description: "A hostPath volume gives the pod files of the node. Container runtime sockets, kubelet state and /etc lead to node takeover.",
		Severity:    finding.SeverityCritical,
		Category:    "pod",
	}
}

// sensitivePaths maps a host path prefix to the severity of mounting it.
// Anything else mounted from the host is low.
var sensitivePaths = []struct {
	prefix   string
	severity finding.Severity
}{
	{"/var/run/docker.sock", finding.SeverityCritical},
	{"/run/docker.sock", finding.SeverityCritical},
	{"/run/containerd/containerd.sock", finding.SeverityCritical},
	{"/var/run/containerd/containerd.sock", finding.SeverityCritical},
	{"/var/run/crio/crio.sock", finding.SeverityCritical},
	{"/run/crio/crio.sock", finding.SeverityCritical},
	{"/var/run", finding.SeverityHigh},
	{"/run", finding.SeverityHigh},
	{"/var/lib/kubelet", finding.SeverityHigh},
	{"/etc/kubernetes", finding.SeverityHigh},
	{"/proc", finding.SeverityHigh},
	{"/sys", finding.SeverityHigh},
	{"/dev", finding.SeverityHigh},
	{"/boot", finding.SeverityHigh},
	{"/etc", finding.SeverityHigh},
	{"/root", finding.SeverityHigh},
	{"/home", finding.SeverityHigh},
	{"/var/lib/docker", finding.SeverityHigh},
	{"/var/lib/containerd", finding.SeverityHigh},
	{"/var/log", finding.SeverityMedium},
}

func classifyHostPath(p string) finding.Severity {
	clean := strings.TrimRight(p, "/")
	if clean == "" {
		return finding.SeverityCritical // "/" itself
	}
	for _, s := range sensitivePaths {
		if clean == s.prefix || strings.HasPrefix(clean, s.prefix+"/") {
			return s.severity
		}
	}
	return finding.SeverityLow
}

func (r hostPathRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, w := range g.Workloads() {
		t, _ := graph.PodTemplate(&g.Objects[w])
		vols, _ := t.Spec["volumes"].([]any)
		readOnly := readOnlyMounts(t)
		for i, v := range vols {
			vm, _ := v.(map[string]any)
			hp := graph.MapAt(vm, "hostPath")
			if hp == nil {
				continue
			}
			path, _ := hp["path"].(string)
			name, _ := vm["name"].(string)
			sev := classifyHostPath(path)
			note := ""
			if readOnly[name] && sev > finding.SeverityLow && sev < finding.SeverityCritical {
				sev--
				note = ", read-only"
			}
			out = append(out, newFinding(m, g, w, sev,
				fmt.Sprintf("%s.volumes[%d].hostPath.path", t.SpecPath, i),
				fmt.Sprintf("volume %q mounts host path %s%s%s", name, path, note, hookNote(g, w)),
				"Avoid hostPath; if the workload is a node agent, mount the narrowest path read-only."))
		}
	}
	return out
}

// readOnlyMounts returns volumes that every container mounts read-only.
func readOnlyMounts(t graph.Template) map[string]bool {
	rw := map[string]bool{}
	ro := map[string]bool{}
	for _, c := range graph.Containers(t) {
		mounts, _ := c.Spec["volumeMounts"].([]any)
		for _, mnt := range mounts {
			mm, _ := mnt.(map[string]any)
			n, _ := mm["name"].(string)
			if b, _ := mm["readOnly"].(bool); b {
				ro[n] = true
			} else {
				rw[n] = true
			}
		}
	}
	out := map[string]bool{}
	for n := range ro {
		if !rw[n] {
			out[n] = true
		}
	}
	return out
}
