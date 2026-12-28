package analyze

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Wamgleb/chartray/pkg/graph"
)

// PSS levels, from least to most restrictive.
const (
	PSSPrivileged = "privileged"
	PSSBaseline   = "baseline"
	PSSRestricted = "restricted"
)

// PSSResult is the highest Pod Security Standards level a workload meets and
// what keeps it from the next one.
type PSSResult struct {
	Level string `json:"level"`
	// Baseline lists violations of the baseline profile.
	Baseline []string `json:"baselineViolations,omitempty"`
	// Restricted lists the extra violations of the restricted profile.
	Restricted []string `json:"restrictedViolations,omitempty"`
}

var baselineCaps = []string{"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
	"NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}

var safeSysctls = []string{"kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
	"net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports",
	"net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes"}

var restrictedVolumes = []string{"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret"}

var seLinuxTypes = []string{"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"}

// EvaluatePSS checks a pod template against the Pod Security Standards
// (Kubernetes v1.30 definitions, the "latest" policy version).
func EvaluatePSS(t graph.Template) PSSResult {
	var base, restr []string
	spec := t.Spec
	psc := graph.MapAt(spec, "securityContext")

	for _, f := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if b, _ := spec[f].(bool); b {
			base = append(base, f+": true")
		}
	}
	if b, _ := graph.MapAt(psc, "windowsOptions")["hostProcess"].(bool); b {
		base = append(base, "windowsOptions.hostProcess: true")
	}
	if v := str(graph.MapAt(psc, "seccompProfile")["type"]); v == "Unconfined" {
		base = append(base, "pod seccompProfile Unconfined")
	}
	if v := str(graph.MapAt(psc, "appArmorProfile")["type"]); v == "Unconfined" {
		base = append(base, "pod appArmorProfile Unconfined")
	}
	base = append(base, seLinuxViolations("pod", graph.MapAt(psc, "seLinuxOptions"))...)
	sysctls, _ := psc["sysctls"].([]any)
	for _, s := range sysctls {
		n := str(asMap(s)["name"])
		if !slices.Contains(safeSysctls, n) {
			base = append(base, "unsafe sysctl "+n)
		}
	}
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		if graph.MapAt(vm, "hostPath") != nil {
			base = append(base, fmt.Sprintf("hostPath volume %s", str(vm["name"])))
			continue
		}
		for k := range vm {
			if k == "name" {
				continue
			}
			if !slices.Contains(restrictedVolumes, k) {
				restr = append(restr, fmt.Sprintf("volume %s of type %s", str(vm["name"]), k))
			}
		}
	}
	for k, v := range t.Annotations {
		if strings.HasPrefix(k, "container.apparmor.security.beta.kubernetes.io/") && v != "runtime/default" && !strings.HasPrefix(v, "localhost/") {
			base = append(base, "AppArmor annotation "+v)
		}
	}

	podNonRoot, _ := psc["runAsNonRoot"].(bool)
	podSeccomp := str(graph.MapAt(psc, "seccompProfile")["type"])
	if u, ok := psc["runAsUser"].(float64); ok && u == 0 {
		restr = append(restr, "pod runAsUser: 0")
	}

	for _, c := range graph.Containers(t) {
		sc := graph.MapAt(c.Spec, "securityContext")
		who := "container " + c.Name
		if b, _ := sc["privileged"].(bool); b {
			base = append(base, who+": privileged")
		}
		if b, _ := graph.MapAt(sc, "windowsOptions")["hostProcess"].(bool); b {
			base = append(base, who+": hostProcess")
		}
		caps := graph.MapAt(sc, "capabilities")
		for _, a := range strList(caps["add"]) {
			ac := strings.TrimPrefix(strings.ToUpper(a), "CAP_")
			if !slices.Contains(baselineCaps, ac) {
				base = append(base, who+": adds capability "+a)
			} else if ac != "NET_BIND_SERVICE" {
				restr = append(restr, who+": adds capability "+a)
			}
		}
		ports, _ := c.Spec["ports"].([]any)
		for _, p := range ports {
			if num(asMap(p)["hostPort"]) > 0 {
				base = append(base, fmt.Sprintf("%s: hostPort %d", who, num(asMap(p)["hostPort"])))
			}
		}
		if v := str(graph.MapAt(sc, "seccompProfile")["type"]); v == "Unconfined" {
			base = append(base, who+": seccompProfile Unconfined")
		}
		if v := str(graph.MapAt(sc, "appArmorProfile")["type"]); v == "Unconfined" {
			base = append(base, who+": appArmorProfile Unconfined")
		}
		base = append(base, seLinuxViolations(who, graph.MapAt(sc, "seLinuxOptions"))...)
		if pm := str(sc["procMount"]); pm != "" && pm != "Default" {
			base = append(base, who+": procMount "+pm)
		}

		if v, ok := sc["allowPrivilegeEscalation"].(bool); !ok || v {
			restr = append(restr, who+": allowPrivilegeEscalation not false")
		}
		nonRoot, ok := sc["runAsNonRoot"].(bool)
		if !ok {
			nonRoot = podNonRoot
		}
		if !nonRoot {
			restr = append(restr, who+": runAsNonRoot not true")
		}
		if u, ok := sc["runAsUser"].(float64); ok && u == 0 {
			restr = append(restr, who+": runAsUser: 0")
		}
		sp := str(graph.MapAt(sc, "seccompProfile")["type"])
		if sp == "" {
			sp = podSeccomp
		}
		if sp != "RuntimeDefault" && sp != "Localhost" {
			restr = append(restr, who+": seccompProfile not RuntimeDefault or Localhost")
		}
		if !slices.ContainsFunc(strList(caps["drop"]), func(s string) bool { return strings.EqualFold(s, "ALL") }) {
			restr = append(restr, who+": does not drop ALL capabilities")
		}
	}

	res := PSSResult{Level: PSSRestricted, Baseline: base, Restricted: restr}
	switch {
	case len(base) > 0:
		res.Level = PSSPrivileged
	case len(restr) > 0:
		res.Level = PSSBaseline
	}
	return res
}

func seLinuxViolations(who string, se map[string]any) []string {
	if se == nil {
		return nil
	}
	var out []string
	if t := str(se["type"]); !slices.Contains(seLinuxTypes, t) {
		out = append(out, who+": SELinux type "+t)
	}
	if str(se["user"]) != "" || str(se["role"]) != "" {
		out = append(out, who+": SELinux user or role set")
	}
	return out
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
