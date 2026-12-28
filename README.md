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

- **CI gate**: SARIF for GitHub code scanning, stable JSON, `--fail-on`
  exit codes, baselines and expiring ignores, one static binary.
- **Pentest and review recon**: a readable report of the attack surface of a
  chart or an installed release.

> **Status: pre-alpha (stage 3).** Static analysis works:
> rendering identical to `helm template`, an object graph of the chart, 31
> rules (pod security, effective RBAC per workload, Services, Ingress and
> NetworkPolicy wiring, external exposure, admission webhooks), the Pod
> Security Standards level of every workload, a Markdown chart passport,
> security diff between chart versions, optional Trivy image scanning, and a
> GitHub Action. `chartray audit` checks an installed release in a live
> cluster for drift and exposure. Image X-ray and runtime checks are still to
> come. Interfaces will change.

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

# CI: SARIF for GitHub code scanning, fail the job on high or critical findings
chartray scan ./mychart -o sarif --fail-on high > chartray.sarif

# Accept today's findings and fail only on new ones
chartray scan ./mychart --write-baseline chartray-baseline.json
chartray scan ./mychart --baseline chartray-baseline.json --fail-on medium

# Chart passport for a wiki page or a PR comment
chartray scan ./mychart -o markdown > PASSPORT.md

# Is it safe to upgrade? New and fixed findings, access, exposure, images
chartray diff ingress-nginx --repo https://kubernetes.github.io/ingress-nginx \
  --old-version 4.11.0 --new-version 4.12.0 --fail-on high
chartray diff ./chart-v1 ./chart-v2 -f values.yaml -o markdown

# Add image vulnerabilities and embedded secrets from Trivy
chartray scan ./mychart --trivy --trivy-scanners vuln,secret

# Audit an installed release: drift, live exposure, namespace policies
chartray audit my-release -n prod

# Compare with the chart you are about to deploy as well
chartray audit my-release -n prod --chart ./mychart -f values-prod.yaml

# List the rules
chartray rules

# See exactly what chartray analyzes (same bytes as `helm template`)
chartray render ./mychart -f values.yaml
```

Example output (shortened, from `testdata/charts/risky`):

```
Chart:   risky 0.1.0 (app 0.1.0)
Release: release-name in namespace prod, Kubernetes v1.37.0
Objects: 22 (APIService 1, ClusterRole 4, ClusterRoleBinding 3, DaemonSet 1, Deployment 2, ...)

WORKLOADS
WORKLOAD                          SERVICE ACCOUNT        TOKEN    PSS         SERVICES               NETPOL
DaemonSet/release-name-agent      default                mounted  privileged  release-name-agent     -
Deployment/release-name-operator  release-name-operator  mounted  baseline    release-name-operator  -
Deployment/release-name-worker    release-name-worker    no       restricted  release-name-worker    release-name-worker

EXPOSED OUTSIDE THE CLUSTER
SERVICE                TYPE                     PORTS            ROUTES                WORKLOADS
release-name-operator  NodePort                 80/TCP,8443/TCP  -                     Deployment/release-name-operator
release-name-agent     ClusterIP+externalIPs    9100/TCP         -                     DaemonSet/release-name-agent
release-name-worker    LoadBalancer (internal)  9090/TCP         Ingress/release-name  Deployment/release-name-worker

Findings: 53 (critical 6, high 12, medium 16, low 14, info 5)

SEVERITY  RULE         RESOURCE                                  DETAIL
CRITICAL  CR-RBAC-002  ClusterRoleBinding/release-name-everyone  ClusterRole release-name-reader to Group system:authenticated; everyone in it can impersonate users, groups or service accounts
HIGH      CR-RBAC-001  Deployment/prod/release-name-operator     can read Secrets: ServiceAccount prod/release-name-operator, ClusterRoleBinding release-name-operator → ClusterRole release-name-operator, cluster-wide, allows get secrets
HIGH      CR-WH-001    MutatingWebhookConfiguration/release-name mutating webhook inject.risky.example.com can change every pod it sees (pods) in every namespace, including kube-system
...
```

All `helm template` value and rendering flags work the same way: `-f`,
`--set`, `--set-string`, `--set-file`, `--set-json`, `--set-literal`,
`-n/--namespace`, `--release-name`, `--kube-version`, `--api-versions`,
`--include-crds`, `--skip-tests`, `--no-hooks`, `--is-upgrade`,
`--skip-schema-validation`, and the chart source flags (`--repo`,
`--version`, `--devel`, `--username`, `--password`, TLS flags, `--verify`).

Scan flags: `-o table|json|sarif|markdown`, `--fail-on SEVERITY`,
`--min-severity SEVERITY` (output only), `--rules FILE` (your own CEL rules),
`--baseline FILE`, `--write-baseline FILE`, `--ignore-file FILE`, `--trivy`
(with `--trivy-scanners`, `--trivy-offline`, `--trivy-ignore-unfixed`,
`--trivy-binary`, `--trivy-timeout`).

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

## What it checks

`chartray rules` lists every rule. In short:

| Area | Rules |
|------|-------|
| Pods and containers (`CR-POD-*`) | privileged, host paths by sensitivity (runtime sockets, `/`, kubelet, `/etc`), root UID, missing runAsNonRoot, critical and dangerous capabilities, capabilities not dropped, privilege escalation, writable root filesystem, seccomp and AppArmor off or missing, hostPort, hostNetwork, hostPID, hostIPC, `latest` or missing tag, image not pinned by digest |
| RBAC (`CR-RBAC-*`) | effective permissions per workload, following Pod → ServiceAccount → binding → role, including aggregated ClusterRoles and the built-in `cluster-admin`, `admin`, `edit`, `view`: full control, impersonation, bind/escalate, `nodes/proxy`, reading Secrets, creating workloads, exec/attach, changing bindings, minting tokens, webhooks, CSR approval. Bindings to `system:authenticated` and friends, to users and to ServiceAccounts outside the chart. Wildcards. ClusterRoles that extend the built-in `admin`/`edit`/`view` |
| Network (`CR-NET-*`) | Service selectors that match nothing or several workloads, missing or mismatched target ports, public LoadBalancers without source ranges, NodePort, externalIPs, Ingress and Gateway API routes to missing Services or ports, NetworkPolicies that select nothing or allow everything, exposed workloads without a NetworkPolicy |
| Admission (`CR-WH-*`, `CR-API-*`) | mutating webhooks on all pods, webhooks that receive Secrets, fail-closed webhooks on all namespaces, external webhook URLs, aggregated APIs, APIServices without TLS verification |

Findings in Helm hooks (migration Jobs, tests) are marked as such. Every
workload also gets its Pod Security Standards level (`privileged`,
`baseline` or `restricted`) and the exact fields that block the next level.

### Your own rules

Single-object rules are CEL expressions, the language of Kubernetes
ValidatingAdmissionPolicy:

```yaml
# org-rules.yaml
rules:
  - id: ORG-001
    title: Images must come from our registry
    severity: high
    scope: container          # container, pod or object (with kinds: [...])
    when: '!string(container.?image.orValue("")).startsWith("registry.example.com/")'
    evidence: '"image %s".format([string(container.?image.orValue(""))])'
    remediation: Mirror the image to registry.example.com.
```

```sh
chartray scan ./mychart --rules org-rules.yaml
```

Variables: `container`, `pod` (the pod spec), `podMeta` (labels and
annotations) and `object` (the whole rendered object). The built-in rules in
[`pkg/analyze/rules`](pkg/analyze/rules) are examples.

### Baselines and ignores

`--write-baseline` stores the fingerprints of current findings, and
`--baseline` hides them later, so CI fails only on new problems. A previous
JSON report works as a baseline too.

An ignore file mutes findings for a while. Every entry needs a reason and an
expiry date; expired entries stop working and print a warning:

```yaml
# .chartray-ignore.yaml
ignores:
  - rule: CR-POD-002            # globs allowed
    resource: DaemonSet/*/node-exporter
    reason: node-exporter reads /proc and /sys by design
    expires: 2027-06-30
```

### Chart passport

`-o markdown` writes what a reviewer needs before installing a chart: what it
installs (and what is cluster-wide), every workload with its ServiceAccount,
token and Pod Security level, Kubernetes API access per ServiceAccount in
plain words, network exposure, images and whether they are pinned, Helm hooks,
and the findings. Text from the chart is escaped, so a chart cannot inject
markup into a PR comment.

### Security diff

`chartray diff` renders both versions with the same values and release
settings and reports new and fixed findings, gained or lost API access,
exposure changes, image changes, Pod Security level changes and added or
removed objects. `--fail-on high` fails only on findings the new version
adds. `--old-values` and `--new-values` add a values file to one side.

### Trivy

With `--trivy`, chartray runs the `trivy` CLI on every unique image of the
chart and adds one finding per image (`TRIVY-VULN`, and `TRIVY-SECRET` with
`--trivy-scanners vuln,secret`) with the counts, the worst vulnerabilities and
the workloads that use the image. Secret values are never copied into the
report. In CI, cache the Trivy database and use `--trivy-offline`. An image
that cannot be scanned produces a warning, not a failure.

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: Wamgleb/chartray@main   # pin to a release tag once one exists
    with:
      chart: charts/app
      args: -f charts/app/values-prod.yaml
      fail-on: high
      upload-sarif: "true"
```

The action writes `chartray.sarif`, adds the passport to the job summary and
fails on findings at or above `fail-on`. SARIF file locations point to the
template that produced each object when the chart is a directory in the
repository. See [`docs/ci`](docs/ci) for a full workflow and a GitLab CI job.

### Live audit

`chartray audit RELEASE` reads a Helm release from the cluster (the release
Secret Helm keeps in its namespace) and compares three things:

1. the chart and values you give with `--chart` (optional),
2. the manifest Helm recorded for the release,
3. the live objects in the cluster.

Drift only counts fields the chart sets, so defaults filled in by the API
server or admission controllers are not reported. Each change names the field
manager that owns it in `managedFields` (for example `kubectl-edit` or an
operator), and changes owned only by Helm are reported as info. Replicas
under a HorizontalPodAutoscaler are not drift unless they fall outside the
HPA range. Values of Secrets and environment variables are never printed.

It also runs every static rule against the live objects and adds live checks:
Services with no ready endpoints, endpoints that point at pods outside the
release, namespace `pod-security.kubernetes.io` labels that the workloads
would violate, and LoadBalancer addresses. Roles that the release binds but
does not ship are read from the cluster, so effective RBAC is complete.

`chartray audit` is read only. It needs `get` and `list` on the release's
objects and on the Helm release Secrets, `get` on namespaces and on the
ClusterRoles and Roles the release binds, `get` on Pods and ReplicaSets, and
`list` on EndpointSlices and HorizontalPodAutoscalers in the namespace. The built-in
`view` ClusterRole does not cover Secrets, so either add a Role for Secrets
with the label `owner=helm` or run it with your own credentials.

## How it works

```
load (dir, .tgz, repo, OCI)  →  render (Helm v4 SDK)  →  object graph  →  rules (CEL + Go)  →  report
```

- Rendering uses the Helm v4 SDK in client-only mode, the same code path as
  `helm template`. CI checks this: `hack/parity.sh` renders popular public
  charts with both tools and fails on any byte difference.
- Every rendered object keeps the template file that produced it
  (`# Source:`), the chain of subcharts it came from, and whether it is a
  hook, a test or a CRD.
- The object graph links Services to the workloads they select, workloads to
  their ServiceAccounts, Secrets, ConfigMaps and PVCs, bindings to roles and
  subjects, routes to Services, NetworkPolicies to the pods they isolate,
  aggregated ClusterRoles, and webhooks and APIServices to their Services.
- The JSON report never copies object content, so rendered Secret data
  cannot leak through it (covered by a test).

## Roadmap

| Stage | Scope |
|-------|-------|
| 0 ✅ | CLI skeleton, loader, render identical to `helm template`, finding model, table and JSON |
| 1 ✅ | Object graph, Pod security checks, effective RBAC per workload, static network and Service checks, Pod Security Standards level, hooks and webhooks, SARIF, baseline and ignore files, custom CEL rules |
| 2 ✅ | Chart passport (Markdown), `chartray diff` between chart versions, optional Trivy, GitHub Action, release pipeline → **v0.1** |
| 3 ✅ | `chartray audit`: live release, three-way drift with noise filtering, HPA-aware replicas, `managedFields` attribution, EndpointSlice |
| 4 | Image X-ray (config, layers, SUID, secrets, tools), image vs chart checks, provenance and cosign |
| 5 | Values risk map, hardening values and post-renderer patches, subchart graph |
| 6 | `chartray ports`: runtime listeners vs declared ports, attack paths (MITRE ATT&CK for Containers) |

## Releases

Pushing a `v*` tag runs GoReleaser and publishes binaries for Linux, macOS
and Windows (amd64 and arm64) with checksums.

## Development

```sh
make test     # unit tests, render parity against Helm's own template command, golden findings
              # (after changing a rule: go test ./pkg/analyze -update, then review testdata/golden)
make lint     # gofmt and go vet
make parity   # byte-for-byte check against the real helm binary on public charts (needs network)
```

## License

[Apache License 2.0](LICENSE).
