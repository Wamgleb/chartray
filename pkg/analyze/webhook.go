package analyze

import (
	"fmt"
	"strings"

	"github.com/Wamgleb/chartray/pkg/finding"
	"github.com/Wamgleb/chartray/pkg/graph"
)

// webhookRule reviews admission webhooks: they often hold more power than
// the application itself.
type webhookRule struct{}

func (webhookRule) Meta() Meta {
	return Meta{
		ID:          "CR-WH-001",
		Title:       "Admission webhook with broad reach",
		Description: "Mutating webhooks on pods can inject containers into every pod; webhooks on Secrets receive their content; failurePolicy Fail on everything can block the cluster.",
		Severity:    finding.SeverityHigh,
		Category:    "webhook",
	}
}

type webhookScope struct {
	resources  []string
	operations []string
}

func scopeOf(hm map[string]any) webhookScope {
	var s webhookScope
	rules, _ := hm["rules"].([]any)
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		s.resources = append(s.resources, strList(rm["resources"])...)
		s.operations = append(s.operations, strList(rm["operations"])...)
	}
	return s
}

func (s webhookScope) covers(res string) bool { return hasResource(s.resources, res) }

func (r webhookRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, wc := range g.OfKind("MutatingWebhookConfiguration", "ValidatingWebhookConfiguration") {
		mutating := g.Objects[wc].Kind == "MutatingWebhookConfiguration"
		hooks, _ := g.Objects[wc].Raw["webhooks"].([]any)
		for i, h := range hooks {
			hm, _ := h.(map[string]any)
			name := str(hm["name"])
			s := scopeOf(hm)
			path := fmt.Sprintf("webhooks[%d]", i)
			nsSel, hasNS := hm["namespaceSelector"].(map[string]any)
			objSel, hasObj := hm["objectSelector"].(map[string]any)
			unscoped := (!hasNS || len(nsSel) == 0) && (!hasObj || len(objSel) == 0)
			scopeNote := ""
			if unscoped {
				scopeNote = " in every namespace, including kube-system"
			}

			if mutating && (s.covers("pods") || s.covers("*")) {
				sev := finding.SeverityMedium
				if unscoped {
					sev = finding.SeverityHigh
				}
				out = append(out, newFinding(m, g, wc, sev, path+".rules",
					fmt.Sprintf("mutating webhook %s can change every pod it sees (%s)%s", name, strings.Join(s.resources, ","), scopeNote),
					"Limit the webhook with namespaceSelector or objectSelector, and review what it injects."))
			}
			if s.covers("secrets") || s.covers("*") {
				out = append(out, newFinding(m, g, wc, finding.SeverityHigh, path+".rules#secrets",
					fmt.Sprintf("webhook %s receives Secret objects, including their data, on %s", name, strings.Join(s.operations, ",")),
					"Remove secrets from the webhook rules unless the webhook must see them."))
			}
			if fp := str(hm["failurePolicy"]); (fp == "" || fp == "Fail") && unscoped && (s.covers("*") || s.covers("pods")) {
				out = append(out, newFinding(m, g, wc, finding.SeverityLow, path+".failurePolicy",
					fmt.Sprintf("webhook %s fails closed on all namespaces; if its Service is down, matching requests cluster-wide are rejected", name),
					"Exclude kube-system with namespaceSelector, or use failurePolicy Ignore."))
			}
			if u := str(graph.MapAt(hm, "clientConfig")["url"]); u != "" {
				out = append(out, newFinding(m, g, wc, finding.SeverityMedium, path+".clientConfig.url",
					fmt.Sprintf("webhook %s sends admission requests to an external URL (%s)", name, hostOf(u)),
					"Prefer an in-cluster Service; confirm who runs the endpoint."))
			}
		}
	}
	return out
}

func hostOf(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	if at := strings.LastIndex(u, "@"); at >= 0 {
		u = u[at+1:]
	}
	return u
}

type apiServiceRule struct{}

func (apiServiceRule) Meta() Meta {
	return Meta{
		ID:          "CR-API-001",
		Title:       "Chart registers an aggregated API",
		Description: "An APIService routes a whole API group of the Kubernetes API to a Service of the chart.",
		Severity:    finding.SeverityHigh,
		Category:    "webhook",
	}
}

func (r apiServiceRule) Check(g *graph.Graph) []finding.Finding {
	m := r.Meta()
	var out []finding.Finding
	for _, a := range g.OfKind("APIService") {
		spec := graph.MapAt(g.Objects[a].Raw, "spec")
		svc := graph.MapAt(spec, "service")
		target := "the local API server"
		if svc != nil {
			target = fmt.Sprintf("Service %s/%s", str(svc["namespace"]), str(svc["name"]))
		}
		group := fmt.Sprintf("%s/%s", str(spec["group"]), str(spec["version"]))
		if b, _ := spec["insecureSkipTLSVerify"].(bool); b {
			out = append(out, newFinding(m, g, a, finding.SeverityHigh, "spec.insecureSkipTLSVerify",
				fmt.Sprintf("API %s is served by %s without TLS verification", group, target),
				"Set caBundle and remove insecureSkipTLSVerify."))
			continue
		}
		out = append(out, newFinding(m, g, a, finding.SeverityInfo, "spec.service",
			fmt.Sprintf("API %s is served by %s", group, target),
			"Review who can reach that Service; it answers as part of the Kubernetes API."))
	}
	return out
}
