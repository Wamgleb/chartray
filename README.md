# chartray

**Security X-ray for third-party Helm charts.**

Before you install someone else's chart, `chartray` answers one question:
*what exactly will this chart deploy into my cluster, with which privileges,
what does it expose, and what runs inside its images?*

Existing scanners check rendered manifests one resource at a time.
`chartray` treats the chart as a whole product: which values switch risky
behavior on, how Services, NetworkPolicies, ServiceAccounts and Pods are
connected, what is really running and listening in the cluster, and how
that differs from the chart.

It is built for two jobs at once:

- **CI gate**: stable JSON (and SARIF soon), `--fail-on` exit codes, one
  static binary.
- **Pentest and review recon**: a readable report of the attack surface of a
  chart or an installed release.

> **Status: pre-alpha (stage 0).** Chart loading, rendering identical to
> `helm template`, the finding model, table and JSON output, and two seed
> rules work today. The rule set, the object graph and everything else in the
> roadmap below are still to come. Interfaces will change.

## Install

```sh
go install github.com/Wamgleb/chartray/cmd/chartray@latest
```

Or build from source:

```sh
git clone https://github.com/Wamgleb/chartray && cd chartray
make build   # bin/chartray
```

Requires Go 1.26+. No cluster access is needed for `scan` and `render`.

## Usage

```sh
# A local chart directory or a packaged .tgz, with your values
chartray scan ./mychart -f values.yaml --set ingress.enabled=true

# A chart from a repository or an OCI registry
chartray scan ingress-nginx --repo https://kubernetes.github.io/ingress-nginx
chartray scan oci://ghcr.io/org/charts/app --version 1.2.3

# Render for the Kubernetes version and APIs of your cluster
chartray scan ./mychart --kube-version 1.31.0 -a monitoring.coreos.com/v1

# CI: JSON report, fail the job on high or critical findings
chartray scan ./mychart -o json --fail-on high > chartray.json

# See exactly what chartray analyzes (same bytes as `helm template`)
chartray render ./mychart -f values.yaml
```

Example output:

```
Chart:   basic 0.1.0 (app 1.0.0)
Source:  testdata/charts/basic (directory)
Release: release-name in namespace apps, Kubernetes v1.37.0
Objects: 8 (ConfigMap 2, Deployment 1, Job 1, Pod 1, PodDisruptionBudget 1, Secret 1, Service 1)
Findings: 2 (critical 2, high 0, medium 0, low 0, info 0)

SEVERITY  RULE        RESOURCE                            TEMPLATE                         DETAIL
CRITICAL  CR-POD-001  Deployment/apps/release-name-basic  basic/templates/deployment.yaml  container "app": privileged: true
CRITICAL  CR-POD-002  Deployment/apps/release-name-basic  basic/templates/deployment.yaml  volume "docker" mounts host path /var/run/docker.sock
```

All `helm template` value and rendering flags work the same way: `-f`,
`--set`, `--set-string`, `--set-file`, `--set-json`, `--set-literal`,
`-n/--namespace`, `--release-name`, `--kube-version`, `--api-versions`,
`--include-crds`, `--skip-tests`, `--no-hooks`, `--is-upgrade`,
`--skip-schema-validation`, and the chart source flags (`--repo`,
`--version`, `--devel`, `--username`, `--password`, TLS flags, `--verify`).

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan finished, no findings at or above `--fail-on` (default `none`) |
| 1 | chartray could not finish: bad input, chart not found, render error |
| 2 | Scan finished and found problems at or above `--fail-on` |

### JSON report

`-o json` prints a versioned report (`schemaVersion:
chartray.dev/report/v1alpha1`) with the chart, the render inputs, an
inventory of every rendered object (with its template file and subchart
chain) and the findings. Object content is never copied into the report, so
Secret data cannot leak through it.

## How it works

```
load (dir, .tgz, repo, OCI)  →  render (Helm v4 SDK)  →  objects  →  rules  →  report
```

- Rendering uses the Helm v4 SDK in client-only mode, the same code path as
  `helm template`. CI checks this: `hack/parity.sh` renders popular public
  charts with both tools and fails on any byte difference.
- Every rendered object keeps the template file that produced it
  (`# Source:`), the chain of subcharts it came from, and whether it is a
  hook, a test or a CRD.

## Roadmap

| Stage | Scope |
|-------|-------|
| 0 ✅ | CLI skeleton, loader, render identical to `helm template`, finding model, table and JSON |
| 1 | Object graph, Pod security checks, effective RBAC per workload, static network and Service checks, Pod Security Standards level, hooks and webhooks, SARIF, baseline file |
| 2 | Chart passport (Markdown), `chartray diff` between chart versions, optional Trivy, GitHub Action → **v0.1** |
| 3 | `chartray audit`: live release, three-way drift with noise filtering, HPA-aware replicas, `managedFields` attribution, EndpointSlice |
| 4 | Image X-ray (config, layers, SUID, secrets, tools), image vs chart checks, provenance and cosign |
| 5 | Values risk map, hardening values and post-renderer patches, subchart graph |
| 6 | `chartray ports`: runtime listeners vs declared ports, attack paths (MITRE ATT&CK for Containers) |

## Development

```sh
make test     # unit tests, including render parity against Helm's own template command
make lint     # gofmt and go vet
make parity   # byte-for-byte check against the real helm binary on public charts (needs network)
```

## License

[Apache License 2.0](LICENSE).
