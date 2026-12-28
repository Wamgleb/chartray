// Package source locates and loads a Helm chart from a local directory,
// a packaged .tgz archive, a chart repository or an OCI registry.
//
// It uses the Helm v4 SDK so that chart resolution behaves exactly like
// `helm template` / `helm install`.
package source

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/chart"
	"helm.sh/helm/v4/pkg/chart/loader"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/registry"
)

// Options controls where and how a chart is fetched. The fields mirror the
// matching `helm template` flags.
type Options struct {
	RepoURL               string // --repo
	Version               string // --version
	Username              string // --username
	Password              string // --password
	CaFile                string // --ca-file
	CertFile              string // --cert-file
	KeyFile               string // --key-file
	InsecureSkipTLSVerify bool   // --insecure-skip-tls-verify
	PlainHTTP             bool   // --plain-http
	PassCredentialsAll    bool   // --pass-credentials
	Verify                bool   // --verify
	Keyring               string // --keyring
	Devel                 bool   // --devel
}

// Kind describes where a chart was loaded from.
type Kind string

const (
	KindDirectory Kind = "directory"
	KindArchive   Kind = "archive"
	KindOCI       Kind = "oci"
	KindRepo      Kind = "repository"
)

// Chart is a loaded chart together with information about its origin.
type Chart struct {
	// Ref is the reference the user passed (path, OCI ref, repo/chart).
	Ref string
	// Path is the local path the chart was loaded from (a directory or a
	// cached .tgz for remote charts).
	Path string
	// Kind is where the chart came from.
	Kind Kind
	// Chart is the loaded chart.
	Chart *chartv2.Chart
}

// Load resolves ref and loads the chart. settings may be nil, in which case
// Helm's default environment settings (HELM_* variables) are used.
func Load(ref string, opts Options, settings *cli.EnvSettings) (*Chart, error) {
	if settings == nil {
		settings = cli.New()
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("chart reference is empty")
	}

	cpo := action.ChartPathOptions{
		RepoURL:               opts.RepoURL,
		Version:               opts.Version,
		Username:              opts.Username,
		Password:              opts.Password,
		CaFile:                opts.CaFile,
		CertFile:              opts.CertFile,
		KeyFile:               opts.KeyFile,
		InsecureSkipTLSVerify: opts.InsecureSkipTLSVerify,
		PlainHTTP:             opts.PlainHTTP,
		PassCredentialsAll:    opts.PassCredentialsAll,
		Verify:                opts.Verify,
		Keyring:               opts.Keyring,
	}
	if cpo.Version == "" && opts.Devel {
		cpo.Version = ">0.0.0-0"
	}

	// ChartPathOptions keeps its registry client private; the supported way
	// to set it is through an action that embeds the options.
	inst := action.NewInstall(action.NewConfiguration())
	inst.ChartPathOptions = cpo
	if registry.IsOCI(ref) || isOCIRepo(opts.RepoURL) {
		rc, err := newRegistryClient(opts, settings)
		if err != nil {
			return nil, fmt.Errorf("creating registry client: %w", err)
		}
		inst.SetRegistryClient(rc)
	}

	path, err := inst.LocateChart(ref, settings)
	if err != nil {
		return nil, fmt.Errorf("locating chart %q: %w", ref, err)
	}

	loaded, err := loader.Load(path)
	if err != nil {
		return nil, fmt.Errorf("loading chart from %s: %w", path, err)
	}
	ch, ok := loaded.(*chartv2.Chart)
	if !ok {
		return nil, fmt.Errorf("unsupported chart API version (%T): only apiVersion v1 and v2 charts are supported", loaded)
	}

	acc, err := chart.NewAccessor(ch)
	if err != nil {
		return nil, err
	}
	if t, _ := acc.MetadataAsMap()["Type"].(string); t != "" && t != "application" {
		return nil, fmt.Errorf("%s charts are not installable and cannot be scanned", t)
	}
	if req := acc.MetaDependencies(); len(req) > 0 {
		if err := action.CheckDependencies(ch, req); err != nil {
			return nil, fmt.Errorf("chart dependencies are missing, run 'helm dependency build' first: %w", err)
		}
	}

	return &Chart{Ref: ref, Path: path, Kind: kindOf(ref, opts), Chart: ch}, nil
}

func isOCIRepo(repoURL string) bool { return strings.HasPrefix(repoURL, "oci://") }

func kindOf(ref string, opts Options) Kind {
	switch {
	case registry.IsOCI(ref):
		return KindOCI
	case opts.RepoURL != "":
		return KindRepo
	}
	if fi, err := os.Stat(ref); err == nil {
		if fi.IsDir() {
			return KindDirectory
		}
		return KindArchive
	}
	return KindRepo
}

func newRegistryClient(opts Options, settings *cli.EnvSettings) (*registry.Client, error) {
	ro := []registry.ClientOption{
		registry.ClientOptDebug(settings.Debug),
		registry.ClientOptEnableCache(true),
		registry.ClientOptWriter(io.Discard),
		registry.ClientOptCredentialsFile(settings.RegistryConfig),
	}
	if opts.PlainHTTP {
		ro = append(ro, registry.ClientOptPlainHTTP())
	}
	if opts.CaFile != "" || (opts.CertFile != "" && opts.KeyFile != "") || opts.InsecureSkipTLSVerify {
		tc, err := tlsConfig(opts)
		if err != nil {
			return nil, err
		}
		ro = append(ro, registry.ClientOptHTTPClient(&http.Client{
			Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment},
		}))
	}
	if opts.Username != "" || opts.Password != "" {
		ro = append(ro, registry.ClientOptBasicAuth(opts.Username, opts.Password))
	}
	return registry.NewClient(ro...)
}

func tlsConfig(opts Options) (*tls.Config, error) {
	tc := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: opts.InsecureSkipTLSVerify, //nolint:gosec // explicit user opt-in, same as helm
	}
	if opts.CertFile != "" && opts.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading client certificate: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	if opts.CaFile != "" {
		pem, err := os.ReadFile(opts.CaFile)
		if err != nil {
			return nil, fmt.Errorf("reading CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %s", opts.CaFile)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}
