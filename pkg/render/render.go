// Package render renders a chart with the Helm v4 SDK in client-only mode,
// exactly like `helm template`, and splits the result into objects that
// remember which template file produced them.
package render

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"

	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/chart/common"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	release "helm.sh/helm/v4/pkg/release/v1"
	releaseutil "helm.sh/helm/v4/pkg/release/v1/util"
)

// DefaultReleaseName matches the name `helm template` uses when none is given.
const DefaultReleaseName = "release-name"

// DefaultNamespace is used when no namespace is given.
const DefaultNamespace = "default"

// Options controls rendering. Fields mirror `helm template` flags.
type Options struct {
	ReleaseName          string
	Namespace            string
	Values               map[string]any
	KubeVersion          string   // --kube-version, e.g. "1.31.0"
	APIVersions          []string // --api-versions
	IncludeCRDs          bool     // --include-crds
	SkipTests            bool     // --skip-tests
	DisableHooks         bool     // --no-hooks
	IsUpgrade            bool     // --is-upgrade
	SkipSchemaValidation bool     // --skip-schema-validation
}

// Object is one rendered Kubernetes object.
type Object struct {
	// Template is the chart-relative template path from the "# Source:"
	// comment, e.g. "ingress-nginx/templates/controller-deployment.yaml".
	Template string `json:"template"`
	// Chart is the chain of charts that produced the object, root first,
	// e.g. ["kube-prometheus-stack", "grafana"].
	Chart []string `json:"chart"`
	// Hook is true when the object is a Helm hook.
	Hook bool `json:"hook,omitempty"`
	// HookEvents lists the hook events (pre-install, test, ...).
	HookEvents []string `json:"hookEvents,omitempty"`
	// CRD is true when the object comes from a chart's crds/ directory.
	CRD bool `json:"crd,omitempty"`
	// External marks objects read from a cluster that are not part of the
	// release, such as a ClusterRole that a binding of the chart references.
	External bool `json:"external,omitempty"`

	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	// Namespace is metadata.namespace as rendered; empty means the object
	// takes the release namespace (or is cluster-scoped).
	Namespace string `json:"namespace,omitempty"`

	// Raw is the decoded object. It may hold Secret data: never print it
	// without masking.
	Raw map[string]any `json:"-"`
	// Doc is the YAML document text without the "# Source:" header.
	Doc string `json:"-"`
}

// Result is a rendered chart.
type Result struct {
	ReleaseName string
	Namespace   string
	KubeVersion string
	// Manifest is the non-hook manifest stream as stored in a release.
	Manifest string
	// Hooks are the rendered hooks, in Helm's order.
	Hooks []*release.Hook
	// Objects holds every rendered object: manifests first, then hooks.
	Objects []Object

	skipTests    bool
	disableHooks bool
}

// Render renders ch. It never contacts a cluster.
func Render(ctx context.Context, ch *chartv2.Chart, opts Options) (*Result, error) {
	if ch == nil {
		return nil, errors.New("nil chart")
	}
	if opts.ReleaseName == "" {
		opts.ReleaseName = DefaultReleaseName
	}
	if opts.Namespace == "" {
		opts.Namespace = DefaultNamespace
	}
	if opts.Values == nil {
		opts.Values = map[string]any{}
	}

	cfg := action.NewConfiguration()
	inst := action.NewInstall(cfg)
	inst.DryRunStrategy = action.DryRunClient
	inst.Replace = true // skip the release name check, like helm template
	inst.ReleaseName = opts.ReleaseName
	inst.Namespace = opts.Namespace
	inst.IncludeCRDs = opts.IncludeCRDs
	inst.DisableHooks = opts.DisableHooks
	inst.IsUpgrade = opts.IsUpgrade
	inst.SkipSchemaValidation = opts.SkipSchemaValidation
	inst.APIVersions = common.VersionSet(opts.APIVersions)
	if opts.KubeVersion != "" {
		kv, err := common.ParseKubeVersion(opts.KubeVersion)
		if err != nil {
			return nil, fmt.Errorf("invalid kube version %q: %w", opts.KubeVersion, err)
		}
		inst.KubeVersion = kv
	}

	ri, err := inst.RunWithContext(ctx, ch, opts.Values)
	if err != nil {
		return nil, fmt.Errorf("rendering chart: %w", err)
	}
	rel, err := toV1(ri)
	if err != nil {
		return nil, err
	}

	res := &Result{
		ReleaseName:  opts.ReleaseName,
		Namespace:    opts.Namespace,
		KubeVersion:  effectiveKubeVersion(opts.KubeVersion),
		Manifest:     rel.Manifest,
		skipTests:    opts.SkipTests,
		disableHooks: opts.DisableHooks,
	}
	if !opts.DisableHooks {
		for _, h := range rel.Hooks {
			if opts.SkipTests && isTestHook(h) {
				continue
			}
			res.Hooks = append(res.Hooks, h)
		}
	}

	objs, err := parseStream(rel.Manifest, nil)
	if err != nil {
		return nil, err
	}
	res.Objects = objs
	for _, h := range res.Hooks {
		events := make([]string, 0, len(h.Events))
		for _, e := range h.Events {
			events = append(events, string(e))
		}
		hobjs, err := parseStream("# Source: "+h.Path+"\n"+h.Manifest, events)
		if err != nil {
			return nil, err
		}
		res.Objects = append(res.Objects, hobjs...)
	}
	return res, nil
}

// TemplateOutput returns the text `helm template` would print for the same
// chart and options, byte for byte.
func (r *Result) TemplateOutput() string {
	var b bytes.Buffer
	fmt.Fprintln(&b, strings.TrimSpace(r.Manifest))
	for _, h := range r.Hooks {
		fmt.Fprintf(&b, "---\n# Source: %s\n%s\n", h.Path, h.Manifest)
	}
	return b.String()
}

// effectiveKubeVersion returns the Kubernetes version the render used: the
// requested one, or Helm's client-only default.
func effectiveKubeVersion(requested string) string {
	if requested != "" {
		if kv, err := common.ParseKubeVersion(requested); err == nil {
			return kv.Version
		}
		return requested
	}
	return common.DefaultCapabilities.KubeVersion.Version
}

func isTestHook(h *release.Hook) bool {
	return slices.Contains(h.Events, release.HookTest)
}

func toV1(ri any) (*release.Release, error) {
	switch r := ri.(type) {
	case *release.Release:
		return r, nil
	case release.Release:
		return &r, nil
	case nil:
		return nil, errors.New("helm returned no release")
	default:
		return nil, fmt.Errorf("unsupported release type %T", ri)
	}
}

// ParseManifest splits a Helm manifest stream (as stored in a release)
// into objects. hookEvents marks every object as a hook with those events.
func ParseManifest(stream string, hookEvents []string) ([]Object, error) {
	return parseStream(stream, hookEvents)
}

const sourcePrefix = "# Source: "

// parseStream splits a multi-document manifest stream and decodes every
// non-empty document.
func parseStream(stream string, hookEvents []string) ([]Object, error) {
	docs := releaseutil.SplitManifests(stream)
	keys := make([]string, 0, len(docs))
	for k := range docs {
		keys = append(keys, k)
	}
	sort.Sort(releaseutil.BySplitManifestsOrder(keys))

	var out []Object
	lastSource := ""
	for _, k := range keys {
		doc := docs[k]
		source, body := splitSource(doc)
		if source == "" {
			source = lastSource
		}
		lastSource = source
		if strings.TrimSpace(stripComments(body)) == "" {
			continue
		}
		var raw map[string]any
		if err := yaml.Unmarshal([]byte(body), &raw); err != nil {
			return nil, fmt.Errorf("decoding object from %s: %w", source, err)
		}
		if raw == nil {
			continue
		}
		obj := Object{
			Template:   source,
			Chart:      chartChain(source),
			Hook:       hookEvents != nil,
			HookEvents: hookEvents,
			CRD:        isCRDPath(source),
			APIVersion: str(raw["apiVersion"]),
			Kind:       str(raw["kind"]),
			Raw:        raw,
			Doc:        body,
		}
		if md, ok := raw["metadata"].(map[string]any); ok {
			obj.Name = str(md["name"])
			obj.Namespace = str(md["namespace"])
		}
		out = append(out, obj)
	}
	return out, nil
}

func splitSource(doc string) (source, body string) {
	lines := strings.SplitN(doc, "\n", 2)
	first := strings.TrimSpace(lines[0])
	if strings.HasPrefix(first, sourcePrefix) {
		source = strings.TrimSpace(strings.TrimPrefix(first, sourcePrefix))
		if len(lines) == 2 {
			body = lines[1]
		}
		return source, body
	}
	return "", doc
}

func stripComments(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}

// chartChain turns "root/charts/sub/charts/subsub/templates/x.yaml" into
// ["root", "sub", "subsub"].
func chartChain(path string) []string {
	parts := strings.Split(path, "/")
	if len(parts) == 0 || parts[0] == "" {
		return nil
	}
	chain := []string{parts[0]}
	for i := 1; i+1 < len(parts); i++ {
		if parts[i] == "charts" {
			chain = append(chain, parts[i+1])
			i++
			continue
		}
		break
	}
	return chain
}

func isCRDPath(path string) bool {
	parts := strings.Split(path, "/")
	for i := len(parts) - 2; i >= 0; i-- {
		switch parts[i] {
		case "crds":
			return true
		case "templates":
			return false
		}
	}
	return false
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
