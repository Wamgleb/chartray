package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/pflag"

	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/cli/values"
	"helm.sh/helm/v4/pkg/getter"

	"github.com/Wamgleb/chartray/pkg/render"
	"github.com/Wamgleb/chartray/pkg/source"
	"github.com/Wamgleb/chartray/pkg/trivy"
)

// chartFlags holds the flags shared by every command that renders a chart.
type chartFlags struct {
	src    source.Options
	values values.Options
	render render.Options

	// trivy is set when --trivy is on; scan commands use it.
	trivy     *trivy.Scanner
	trivyOpts trivyFlags
}

type trivyFlags struct {
	enabled       bool
	binary        string
	scanners      []string
	offline       bool
	ignoreUnfixed bool
	timeout       time.Duration
}

// addTrivy registers the image scanning flags.
func (f *chartFlags) addTrivy(fs *pflag.FlagSet) {
	fs.BoolVar(&f.trivyOpts.enabled, "trivy", false, "also scan the chart's images with the trivy CLI")
	fs.StringVar(&f.trivyOpts.binary, "trivy-binary", "trivy", "trivy executable")
	fs.StringSliceVar(&f.trivyOpts.scanners, "trivy-scanners", []string{"vuln"}, "trivy scanners: vuln, secret")
	fs.BoolVar(&f.trivyOpts.offline, "trivy-offline", false, "do not update the trivy database (use a cached one)")
	fs.BoolVar(&f.trivyOpts.ignoreUnfixed, "trivy-ignore-unfixed", false, "hide vulnerabilities without a fix")
	fs.DurationVar(&f.trivyOpts.timeout, "trivy-timeout", 5*time.Minute, "timeout for scanning one image")
}

// setupTrivy builds the scanner when --trivy is on.
func (f *chartFlags) setupTrivy() error {
	if !f.trivyOpts.enabled {
		return nil
	}
	for _, s := range f.trivyOpts.scanners {
		if s != "vuln" && s != "secret" {
			return fmt.Errorf("--trivy-scanners: unknown scanner %q (want vuln or secret)", s)
		}
	}
	sc := trivy.New(trivy.Options{
		Binary: f.trivyOpts.binary, Scanners: f.trivyOpts.scanners, Offline: f.trivyOpts.offline,
		IgnoreUnfixed: f.trivyOpts.ignoreUnfixed, Timeout: f.trivyOpts.timeout,
	}, trivyRunner)
	if trivyRunner == nil {
		if err := sc.Available(); err != nil {
			return err
		}
	}
	f.trivy = sc
	return nil
}

// trivyRunner is replaced in tests.
var trivyRunner trivy.Runner

func (f *chartFlags) add(fs *pflag.FlagSet) {
	// Values, same names as helm.
	fs.StringSliceVarP(&f.values.ValueFiles, "values", "f", nil, "values file or URL (can be repeated)")
	fs.StringArrayVar(&f.values.Values, "set", nil, "set values on the command line (key1=val1,key2=val2)")
	fs.StringArrayVar(&f.values.StringValues, "set-string", nil, "set STRING values on the command line")
	fs.StringArrayVar(&f.values.FileValues, "set-file", nil, "set values from files (key1=path1)")
	fs.StringArrayVar(&f.values.JSONValues, "set-json", nil, "set JSON values on the command line")
	fs.StringArrayVar(&f.values.LiteralValues, "set-literal", nil, "set a literal STRING value on the command line")

	// Render.
	fs.StringVar(&f.render.ReleaseName, "release-name", render.DefaultReleaseName, "release name used for .Release.Name")
	fs.StringVarP(&f.render.Namespace, "namespace", "n", "", "namespace used for .Release.Namespace (default: HELM_NAMESPACE or kubeconfig, like helm)")
	fs.StringVar(&f.render.KubeVersion, "kube-version", "", "Kubernetes version used for .Capabilities.KubeVersion")
	fs.StringSliceVarP(&f.render.APIVersions, "api-versions", "a", nil, "extra API versions for .Capabilities.APIVersions (can be repeated)")
	fs.BoolVar(&f.render.IncludeCRDs, "include-crds", false, "include CRDs from the chart's crds/ directories")
	fs.BoolVar(&f.render.SkipTests, "skip-tests", false, "skip test hooks")
	fs.BoolVar(&f.render.DisableHooks, "no-hooks", false, "skip all hooks")
	fs.BoolVar(&f.render.IsUpgrade, "is-upgrade", false, "set .Release.IsUpgrade instead of .Release.IsInstall")
	fs.BoolVar(&f.render.SkipSchemaValidation, "skip-schema-validation", false, "skip values.schema.json validation")

	// Chart source.
	fs.StringVar(&f.src.RepoURL, "repo", "", "chart repository URL")
	fs.StringVar(&f.src.Version, "version", "", "chart version constraint (default: latest)")
	fs.BoolVar(&f.src.Devel, "devel", false, "allow development versions (ignored if --version is set)")
	fs.StringVar(&f.src.Username, "username", "", "repository or registry username")
	fs.StringVar(&f.src.Password, "password", "", "repository or registry password")
	fs.StringVar(&f.src.CaFile, "ca-file", "", "CA bundle for the repository or registry")
	fs.StringVar(&f.src.CertFile, "cert-file", "", "client certificate for the repository or registry")
	fs.StringVar(&f.src.KeyFile, "key-file", "", "client key for the repository or registry")
	fs.BoolVar(&f.src.InsecureSkipTLSVerify, "insecure-skip-tls-verify", false, "skip TLS verification for the chart download")
	fs.BoolVar(&f.src.PlainHTTP, "plain-http", false, "use plain HTTP for the chart download")
	fs.BoolVar(&f.src.PassCredentialsAll, "pass-credentials", false, "pass credentials to all domains")
	fs.BoolVar(&f.src.Verify, "verify", false, "verify the chart's provenance before using it")
	fs.StringVar(&f.src.Keyring, "keyring", "", "keyring for --verify")
}

// load resolves the chart, merges values and renders it.
func (f *chartFlags) load(ctx context.Context, ref string) (*source.Chart, *render.Result, error) {
	settings := cli.New()
	ch, err := source.Load(ref, f.src, settings)
	if err != nil {
		return nil, nil, err
	}
	vals, err := f.values.MergeValues(getter.All(settings))
	if err != nil {
		return nil, nil, fmt.Errorf("merging values: %w", err)
	}
	ro := f.render
	ro.Values = vals
	if ro.Namespace == "" {
		ro.Namespace = settings.Namespace()
	}
	res, err := render.Render(ctx, ch.Chart, ro)
	if err != nil {
		return nil, nil, err
	}
	return ch, res, nil
}
