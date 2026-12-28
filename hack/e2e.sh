#!/usr/bin/env bash
# End-to-end test of 'chartray audit' against a real cluster (kind in CI).
#
# Usage: hack/e2e.sh HELM_BIN CHARTRAY_BIN
set -euo pipefail

helm_bin=${1:?helm binary}
chartray_bin=${2:?chartray binary}
ns=chartray-e2e
out=${OUT_DIR:-out/e2e}
mkdir -p "$out"

fail() { echo "FAIL: $*"; exit 1; }

kubectl create namespace "$ns"
kubectl label namespace "$ns" pod-security.kubernetes.io/warn=restricted
"$helm_bin" install app testdata/charts/basic -n "$ns" --wait --timeout 4m

# 1. A fresh release must show no drift above info: API defaults, status
#    and controller fields are not drift.
"$chartray_bin" audit app -n "$ns" -o json >"$out/clean.json"
"$chartray_bin" audit app -n "$ns" --chart testdata/charts/basic >"$out/clean.txt"
noisy=$(jq '[.findings[] | select((.ruleId | startswith("CR-DRIFT")) and .severity != "info")] | length' "$out/clean.json")
if [ "$noisy" != "0" ]; then
  jq '.findings[] | select(.ruleId | startswith("CR-DRIFT"))' "$out/clean.json"
  fail "fresh release shows $noisy drift finding(s)"
fi
grep -q "CR-DRIFT-003" "$out/clean.txt" && fail "the same chart and values differ from the release"
jq -e '[.findings[] | select(.ruleId == "CR-LIVE-003")] | length == 1' "$out/clean.json" >/dev/null ||
  fail "namespace warn=restricted not reported"
echo "ok   fresh release: no drift, PSS warning reported"

# 2. Change things by hand and audit again.
kubectl -n "$ns" set image deployment/app-basic app=nginx:1.27.3
kubectl -n "$ns" delete configmap app-basic-a
kubectl -n "$ns" patch service app-basic --type merge -p '{"spec":{"type":"NodePort"}}'
"$chartray_bin" audit app -n "$ns" -o json >"$out/drift.json"
"$chartray_bin" audit app -n "$ns" | tee "$out/drift.txt"

jq -e '[.findings[] | select(.ruleId == "CR-DRIFT-001" and (.path | endswith("[name=app].image")) and .severity == "high" and (.evidence | contains("kubectl")))] | length == 1' "$out/drift.json" >/dev/null ||
  fail "image change by kubectl not reported"
jq -e '[.findings[] | select(.ruleId == "CR-DRIFT-001" and .resource.kind == "Service" and (.path == "spec.type"))] | length == 1' "$out/drift.json" >/dev/null ||
  fail "Service type change not reported"
jq -e '[.findings[] | select(.ruleId == "CR-DRIFT-002" and .resource.name == "app-basic-a")] | length == 1' "$out/drift.json" >/dev/null ||
  fail "deleted ConfigMap not reported"
echo "ok   manual changes: image, Service type and deleted ConfigMap reported"

if "$chartray_bin" audit app -n "$ns" --fail-on high >/dev/null; then
  fail "--fail-on high did not fail"
fi
echo "ok   --fail-on high exits non-zero"
