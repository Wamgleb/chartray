package analyze

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
)

// --- Service selectors ----------------------------------------------------------

type serviceSelectorRule struct{}

func (serviceSelectorRule) Meta() Meta {
	return Meta{
		ID:          "CR-NET-001",
		Title:       "Service selector does not match the chart's pods as expected",
		Description: "A Service that selects no pod of the chart sends traffic nowhere or to pods of something else; one that selects several workloads mixes their traffic.",
		Severity:    finding.SeverityMedium,
		Category:    "network",
	}
}

func (r serviceSelectorRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, s := range g.OfKind("Service") {
		sel := graph.ServiceSelector(&g.Objects[s])
		if len(sel) == 0 || serviceType(g, s) == "ExternalName" {
			continue
		}
		targets := g.Out(s, graph.Selects)
		switch {
		case len(targets) == 0:
			out = append(out, newFinding(m, g, s, finding.SeverityMedium, "spec.selector",
				fmt.Sprintf("selector %s matches no pod template in the chart", fmtSelector(sel)),
				"Fix the selector labels, or check which pods outside the chart it would pick up."))
		case len(targets) > 1:
			names := make([]string, 0, len(targets))
			for _, e := range targets {
				names = append(names, g.Objects[e.To].Kind+"/"+g.Objects[e.To].Name)
			}
			out = append(out, newFinding(m, g, s, finding.SeverityLow, "spec.selector",
				fmt.Sprintf("selector %s matches %d workloads: %s", fmtSelector(sel), len(targets), strings.Join(names, ", ")),
				"Add a component label so the Service selects one workload."))
		}
	}
	return out
}

func fmtSelector(sel map[string]string) string {
	parts := make([]string, 0, len(sel))
	for _, k := range graph.SortedKeys(sel) {
		parts = append(parts, k+"="+sel[k])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func serviceType(g *graph.Graph, s int) string {
	t, _ := graph.MapAt(g.Objects[s].Raw, "spec")["type"].(string)
	if t == "" {
		return "ClusterIP"
	}
	return t
}

// --- target ports -------------------------------------------------------------------

type serviceTargetPortRule struct{}

func (serviceTargetPortRule) Meta() Meta {
	return Meta{
		ID:       "CR-NET-002",
		Title:    "Service targetPort is not declared by the selected pods",
		Severity: finding.SeverityMedium,
		Category: "network",
	}
}

type containerPort struct {
	name     string
	number   int
	protocol string
}

func podPorts(g *graph.Graph, w int) []containerPort {
	t, _ := graph.PodTemplate(&g.Objects[w])
	var out []containerPort
	for _, c := range graph.Containers(t) {
		if c.Kind != "containers" {
			continue
		}
		ports, _ := c.Spec["ports"].([]any)
		for _, p := range ports {
			pm, _ := p.(map[string]any)
			out = append(out, containerPort{name: str(pm["name"]), number: num(pm["containerPort"]), protocol: protocolOf(pm)})
		}
	}
	return out
}

func protocolOf(m map[string]any) string {
	if p := str(m["protocol"]); p != "" {
		return p
	}
	return "TCP"
}

func (r serviceTargetPortRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, s := range g.OfKind("Service") {
		targets := g.Out(s, graph.Selects)
		if len(targets) == 0 {
			continue
		}
		ports, _ := graph.MapAt(g.Objects[s].Raw, "spec")["ports"].([]any)
		for i, p := range ports {
			pm, _ := p.(map[string]any)
			proto := protocolOf(pm)
			tp := pm["targetPort"]
			if tp == nil {
				tp = pm["port"]
			}
			name, isName := tp.(string)
			if isName {
				if n, err := strconv.Atoi(name); err == nil {
					isName, tp = false, n
				}
			}
			for _, e := range targets {
				w := e.To
				pp := podPorts(g, w)
				var found, protoOK bool
				for _, cp := range pp {
					if (isName && cp.name == name) || (!isName && cp.number == num(tp)) {
						found = true
						protoOK = protoOK || cp.protocol == proto
					}
				}
				wname := g.Objects[w].Kind + "/" + g.Objects[w].Name
				path := fmt.Sprintf("spec.ports[%d].targetPort", i)
				switch {
				case isName && !found:
					out = append(out, newFinding(m, g, s, finding.SeverityMedium, path+"#"+wname,
						fmt.Sprintf("named targetPort %q does not exist in %s", name, wname),
						"Use a port name that a container of the selected pods declares."))
				case !isName && !found && len(pp) > 0:
					out = append(out, newFinding(m, g, s, finding.SeverityLow, path+"#"+wname,
						fmt.Sprintf("targetPort %v is not a declared containerPort of %s", tp, wname),
						"Declare the port on the container, or fix the targetPort."))
				case found && !protoOK:
					out = append(out, newFinding(m, g, s, finding.SeverityLow, path+"#"+wname,
						fmt.Sprintf("targetPort %v uses %s but %s declares a different protocol", tp, proto, wname),
						"Use the same protocol on the Service and the container port."))
				}
			}
		}
	}
	return out
}

// --- exposure -------------------------------------------------------------------------

type serviceExposureRule struct{}

func (serviceExposureRule) Meta() Meta {
	return Meta{
		ID:          "CR-NET-003",
		Title:       "Service is exposed outside the cluster",
		Description: "LoadBalancer, NodePort and externalIPs make a Service reachable from outside the cluster network.",
		Severity:    finding.SeverityHigh,
		Category:    "network",
	}
}

// internalLBAnnotations mark a cloud load balancer as internal.
var internalLBAnnotations = map[string][]string{
	"service.beta.kubernetes.io/aws-load-balancer-internal":       {"true", "0.0.0.0/0"},
	"service.beta.kubernetes.io/aws-load-balancer-scheme":         {"internal"},
	"networking.gke.io/load-balancer-type":                        {"Internal"},
	"cloud.google.com/load-balancer-type":                         {"Internal"},
	"service.beta.kubernetes.io/azure-load-balancer-internal":     {"true"},
	"service.beta.kubernetes.io/oci-load-balancer-internal":       {"true"},
	"service.beta.kubernetes.io/openstack-internal-load-balancer": {"true"},
	"service.beta.kubernetes.io/do-loadbalancer-type":             {"internal"},
}

// IsInternalLB reports whether a Service carries an internal LB annotation.
func IsInternalLB(annotations map[string]string) bool {
	for k, vals := range internalLBAnnotations {
		for _, v := range vals {
			if strings.EqualFold(annotations[k], v) {
				return true
			}
		}
	}
	return false
}

func (r serviceExposureRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, s := range g.OfKind("Service") {
		spec := graph.MapAt(g.Objects[s].Raw, "spec")
		ann := graph.StringMap(graph.MapAt(g.Objects[s].Raw, "metadata", "annotations"))
		ports := servicePorts(spec)
		switch serviceType(g, s) {
		case "LoadBalancer":
			ranges := strList(spec["loadBalancerSourceRanges"])
			switch {
			case IsInternalLB(ann):
				out = append(out, newFinding(m, g, s, finding.SeverityInfo, "spec.type",
					"internal LoadBalancer on ports "+ports, "Confirm the internal network is the intended audience."))
			case len(ranges) == 0 || contains(ranges, "0.0.0.0/0") || contains(ranges, "::/0"):
				out = append(out, newFinding(m, g, s, finding.SeverityHigh, "spec.type",
					"public LoadBalancer without loadBalancerSourceRanges on ports "+ports,
					"Set loadBalancerSourceRanges or use an internal load balancer."))
			default:
				out = append(out, newFinding(m, g, s, finding.SeverityLow, "spec.loadBalancerSourceRanges",
					fmt.Sprintf("LoadBalancer on ports %s limited to %s", ports, strings.Join(ranges, ", ")),
					"Confirm the source ranges."))
			}
		case "NodePort":
			out = append(out, newFinding(m, g, s, finding.SeverityMedium, "spec.type",
				"NodePort on every node, ports "+ports,
				"Use ClusterIP behind an Ingress, or restrict node ports with firewall rules."))
		}
		if ips := strList(spec["externalIPs"]); len(ips) > 0 {
			out = append(out, newFinding(m, g, s, finding.SeverityHigh, "spec.externalIPs",
				"externalIPs "+strings.Join(ips, ", ")+" (can also intercept traffic to those addresses, CVE-2020-8554)",
				"Remove externalIPs; block them cluster-wide with an admission policy."))
		}
	}
	return out
}

func servicePorts(spec map[string]any) string {
	ports, _ := spec["ports"].([]any)
	var out []string
	for _, p := range ports {
		pm, _ := p.(map[string]any)
		s := fmt.Sprintf("%d/%s", num(pm["port"]), protocolOf(pm))
		if np := num(pm["nodePort"]); np > 0 {
			s += fmt.Sprintf(" (node %d)", np)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

// --- routes ---------------------------------------------------------------------------

type routeBackendRule struct{}

func (routeBackendRule) Meta() Meta {
	return Meta{
		ID:       "CR-NET-004",
		Title:    "Route points to a missing Service or port",
		Severity: finding.SeverityMedium,
		Category: "network",
	}
}

func (r routeBackendRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, rt := range g.OfKind("Ingress", "HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute") {
		ns := g.NamespaceOf(rt)
		for _, b := range graph.Backends(&g.Objects[rt]) {
			s := g.Find("Service", ns, b.Service)
			if s < 0 {
				out = append(out, newFinding(m, g, rt, finding.SeverityLow, b.Path,
					fmt.Sprintf("backend Service %q is not part of the chart", b.Service),
					"Check that the Service exists in the namespace, or fix the name."))
				continue
			}
			if b.Port == nil {
				continue
			}
			ports, _ := graph.MapAt(g.Objects[s].Raw, "spec")["ports"].([]any)
			ok := false
			for _, p := range ports {
				pm, _ := p.(map[string]any)
				if pn, isName := b.Port.(string); isName && str(pm["name"]) == pn {
					ok = true
				} else if !isName && num(pm["port"]) == num(b.Port) {
					ok = true
				}
			}
			if !ok {
				out = append(out, newFinding(m, g, rt, finding.SeverityMedium, b.Path,
					fmt.Sprintf("Service %q has no port %v", b.Service, b.Port),
					"Use a port that the Service declares."))
			}
		}
	}
	return out
}

// --- network policies -----------------------------------------------------------------

type netpolSelectorRule struct{}

func (netpolSelectorRule) Meta() Meta {
	return Meta{
		ID:       "CR-NET-005",
		Title:    "NetworkPolicy selects no pod of the chart",
		Severity: finding.SeverityLow,
		Category: "network",
	}
}

func (r netpolSelectorRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, np := range g.OfKind("NetworkPolicy") {
		if len(g.Out(np, graph.Isolates)) == 0 && len(g.Workloads()) > 0 {
			out = append(out, newFinding(m, g, np, finding.SeverityLow, "spec.podSelector",
				"podSelector matches no pod template in the chart, so the policy protects nothing it ships",
				"Fix the podSelector labels."))
		}
	}
	return out
}

type netpolOpenRule struct{}

func (netpolOpenRule) Meta() Meta {
	return Meta{
		ID:          "CR-NET-006",
		Title:       "NetworkPolicy allows traffic from or to anywhere",
		Description: "An empty peer, an empty namespaceSelector without a podSelector, a rule without from/to, or 0.0.0.0/0 opens the policy to everything.",
		Severity:    finding.SeverityMedium,
		Category:    "network",
	}
}

func (r netpolOpenRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, np := range g.OfKind("NetworkPolicy") {
		spec := graph.MapAt(g.Objects[np].Raw, "spec")
		for _, dir := range []struct{ field, peers, what string }{{"ingress", "from", "sources"}, {"egress", "to", "destinations"}} {
			rules, _ := spec[dir.field].([]any)
			for i, rl := range rules {
				rm, _ := rl.(map[string]any)
				path := fmt.Sprintf("spec.%s[%d]", dir.field, i)
				sev := finding.SeverityMedium
				if dir.field == "egress" {
					sev = finding.SeverityLow
				}
				peers, has := rm[dir.peers].([]any)
				if !has || len(peers) == 0 {
					out = append(out, newFinding(m, g, np, sev, path,
						fmt.Sprintf("%s rule without %q allows all %s%s", dir.field, dir.peers, dir.what, portNote(rm)),
						"List the allowed peers."))
					continue
				}
				for j, p := range peers {
					pm, _ := p.(map[string]any)
					why := openPeer(pm)
					if why == "" {
						continue
					}
					out = append(out, newFinding(m, g, np, sev, fmt.Sprintf("%s.%s[%d]", path, dir.peers, j),
						fmt.Sprintf("%s peer %s%s", dir.field, why, portNote(rm)),
						"Narrow the peer with podSelector and namespaceSelector labels or a smaller CIDR."))
				}
			}
		}
	}
	return out
}

func openPeer(p map[string]any) string {
	if len(p) == 0 {
		return "{} matches every pod in every namespace"
	}
	if ns, ok := p["namespaceSelector"].(map[string]any); ok && len(ns) == 0 {
		if ps, ok := p["podSelector"].(map[string]any); !ok || len(ps) == 0 {
			return "namespaceSelector {} matches every pod in every namespace"
		}
	}
	if ip := graph.MapAt(p, "ipBlock"); ip != nil {
		if c := str(ip["cidr"]); c == "0.0.0.0/0" || c == "::/0" {
			return "ipBlock " + c + " matches every address"
		}
	}
	return ""
}

func portNote(rule map[string]any) string {
	ports, _ := rule["ports"].([]any)
	if len(ports) == 0 {
		return " on all ports"
	}
	var ps []string
	for _, p := range ports {
		pm, _ := p.(map[string]any)
		ps = append(ps, fmt.Sprintf("%v/%s", pm["port"], protocolOf(pm)))
	}
	return " on " + strings.Join(ps, ", ")
}

type netpolCoverageRule struct{}

func (netpolCoverageRule) Meta() Meta {
	return Meta{
		ID:       "CR-NET-007",
		Title:    "Exposed workload is not isolated by a NetworkPolicy from the chart",
		Severity: finding.SeverityInfo,
		Category: "network",
	}
}

func (r netpolCoverageRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, w := range g.Workloads() {
		if len(g.In(w, graph.Selects)) == 0 || len(g.In(w, graph.Isolates)) > 0 || g.Objects[w].Hook {
			continue
		}
		out = append(out, newFinding(m, g, w, finding.SeverityInfo, "",
			"selected by a Service but no NetworkPolicy in the chart applies to it; every pod in the cluster can reach it",
			"Enable the chart's NetworkPolicy if it has one, or add a namespace default-deny policy."))
	}
	return out
}

// --- helpers -----------------------------------------------------------------------------

func num(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
