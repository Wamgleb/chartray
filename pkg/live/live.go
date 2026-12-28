// Package live reads a Helm release and its objects from a cluster. It only
// reads: get and list on the release's objects, EndpointSlices, the
// namespace, roles that bindings reference, and the Helm release secret.
package live

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"

	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/cli"
	release "helm.sh/helm/v4/pkg/release/v1"
)

// Cluster is the read-only view of a cluster that the audit needs.
type Cluster interface {
	// Release returns a revision of a release; revision 0 means the latest.
	Release(name string, revision int) (*release.Release, error)
	// Get returns an object, or nil when it does not exist.
	Get(ctx context.Context, apiVersion, kind, namespace, name string) (map[string]any, error)
	// List returns objects of a kind in a namespace that match a label
	// selector ("" for all).
	List(ctx context.Context, apiVersion, kind, namespace, selector string) ([]map[string]any, error)
	// ServerVersion returns the Kubernetes version, e.g. "v1.31.2".
	ServerVersion() (string, error)
}

// Kube talks to a real cluster through the kubeconfig in Helm's settings.
type Kube struct {
	dyn       dynamic.Interface
	mapper    meta.RESTMapper
	discovery discovery.DiscoveryInterface
	helm      *action.Configuration
}

// Connect builds a client for the namespace from Helm's settings
// (KUBECONFIG, --kube-context, HELM_DRIVER).
func Connect(settings *cli.EnvSettings) (*Kube, error) {
	getter := settings.RESTClientGetter()
	cfg, err := getter.ToRESTConfig()
	if err != nil {
		return nil, fmt.Errorf("kubeconfig: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	mapper, err := getter.ToRESTMapper()
	if err != nil {
		return nil, err
	}
	dc, err := getter.ToDiscoveryClient()
	if err != nil {
		return nil, err
	}
	hc := action.NewConfiguration()
	if err := hc.Init(getter, settings.Namespace(), os.Getenv("HELM_DRIVER")); err != nil {
		return nil, fmt.Errorf("helm storage: %w", err)
	}
	return &Kube{dyn: dyn, mapper: mapper, discovery: dc, helm: hc}, nil
}

// Release implements Cluster.
func (k *Kube) Release(name string, revision int) (*release.Release, error) {
	var (
		r   any
		err error
	)
	if revision > 0 {
		r, err = k.helm.Releases.Get(name, revision)
	} else {
		r, err = k.helm.Releases.Last(name)
	}
	if err != nil {
		return nil, fmt.Errorf("reading release %s: %w", name, err)
	}
	switch rel := r.(type) {
	case *release.Release:
		return rel, nil
	case release.Release:
		return &rel, nil
	}
	return nil, fmt.Errorf("unsupported release type %T", r)
}

func (k *Kube) resource(apiVersion, kind, namespace string) (dynamic.ResourceInterface, error) {
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil {
		return nil, err
	}
	m, err := k.mapper.RESTMapping(schema.GroupKind{Group: gv.Group, Kind: kind}, gv.Version)
	if err != nil {
		return nil, err
	}
	if m.Scope.Name() == meta.RESTScopeNameRoot {
		return k.dyn.Resource(m.Resource), nil
	}
	return k.dyn.Resource(m.Resource).Namespace(namespace), nil
}

// Get implements Cluster.
func (k *Kube) Get(ctx context.Context, apiVersion, kind, namespace, name string) (map[string]any, error) {
	ri, err := k.resource(apiVersion, kind, namespace)
	if err != nil {
		if meta.IsNoMatchError(err) {
			return nil, nil
		}
		return nil, err
	}
	u, err := ri.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return u.Object, nil
}

// List implements Cluster.
func (k *Kube) List(ctx context.Context, apiVersion, kind, namespace, selector string) ([]map[string]any, error) {
	ri, err := k.resource(apiVersion, kind, namespace)
	if err != nil {
		if meta.IsNoMatchError(err) {
			return nil, nil
		}
		return nil, err
	}
	l, err := ri.List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(l.Items))
	for _, it := range l.Items {
		out = append(out, it.Object)
	}
	return out, nil
}

// ServerVersion implements Cluster.
func (k *Kube) ServerVersion() (string, error) {
	v, err := k.discovery.ServerVersion()
	if err != nil {
		return "", err
	}
	return v.GitVersion, nil
}

// --- in-memory cluster for tests and offline use ---------------------------------

// Fake is an in-memory Cluster.
type Fake struct {
	Releases map[string][]*release.Release
	Objects  []map[string]any
	Version  string
}

// Release implements Cluster.
func (f *Fake) Release(name string, revision int) (*release.Release, error) {
	rs := f.Releases[name]
	if len(rs) == 0 {
		return nil, fmt.Errorf("release %q not found", name)
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].Version < rs[j].Version })
	if revision == 0 {
		return rs[len(rs)-1], nil
	}
	for _, r := range rs {
		if r.Version == revision {
			return r, nil
		}
	}
	return nil, errors.New("revision not found")
}

func objMeta(o map[string]any) (apiVersion, kind, ns, name string, labels map[string]any) {
	apiVersion, _ = o["apiVersion"].(string)
	kind, _ = o["kind"].(string)
	md, _ := o["metadata"].(map[string]any)
	ns, _ = md["namespace"].(string)
	name, _ = md["name"].(string)
	labels, _ = md["labels"].(map[string]any)
	return
}

// Get implements Cluster. Cluster-scoped objects have no namespace.
func (f *Fake) Get(_ context.Context, _ string, kind, namespace, name string) (map[string]any, error) {
	for _, o := range f.Objects {
		_, k, ns, n, _ := objMeta(o)
		if k == kind && n == name && (ns == namespace || ns == "") {
			return o, nil
		}
	}
	return nil, nil
}

// List implements Cluster. The selector supports "key=value" only.
func (f *Fake) List(_ context.Context, _ string, kind, namespace, selector string) ([]map[string]any, error) {
	var key, val string
	if selector != "" {
		var ok bool
		key, val, ok = strings.Cut(selector, "=")
		if !ok {
			return nil, fmt.Errorf("fake cluster supports key=value selectors only")
		}
	}
	var out []map[string]any
	for _, o := range f.Objects {
		_, k, ns, _, labels := objMeta(o)
		if k != kind || ns != namespace {
			continue
		}
		if key != "" && labels[key] != val {
			continue
		}
		out = append(out, o)
	}
	return out, nil
}

// ServerVersion implements Cluster.
func (f *Fake) ServerVersion() (string, error) {
	if f.Version == "" {
		return "v1.31.0", nil
	}
	return f.Version, nil
}
