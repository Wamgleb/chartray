#!/usr/bin/env bash
# Check that 'chartray render' prints exactly what 'helm template' prints.
#
# Usage: hack/parity.sh HELM_BIN CHARTRAY_BIN LIST_FILE [WORK_DIR]
#
# Each chart is pulled once with helm, then both tools render the same
# archive with the same flags. Local paths in LIST_FILE are used as is.
set -euo pipefail

helm_bin=${1:?helm binary}
chartray_bin=${2:?chartray binary}
list=${3:?chart list}
work=${4:-$(mktemp -d)}
mkdir -p "$work"

release=parity
namespace=parity
failed=0
checked=0

while IFS='|' read -r name ref repo extra; do
  name=$(echo "$name" | xargs)
  [[ -z "$name" || "$name" == \#* ]] && continue
  ref=$(echo "$ref" | xargs)
  repo=$(echo "$repo" | xargs)
  extra=$(echo "$extra" | xargs)
  [[ "$extra" == "-" ]] && extra=""
  # shellcheck disable=SC2206
  flags=($extra)

  chart="$ref"
  if [[ ! -e "$ref" ]]; then
    dest=$(mktemp -d "$work/$name.pull.XXXXXX")
    pull=(pull "$ref" --destination "$dest")
    [[ "$repo" != "-" && -n "$repo" ]] && pull+=(--repo "$repo")
    if ! "$helm_bin" "${pull[@]}" >/dev/null; then
      echo "FAIL $name: helm pull failed"
      failed=$((failed + 1))
      continue
    fi
    chart=$(ls "$dest"/*.tgz)
  fi

  "$helm_bin" template "$release" "$chart" -n "$namespace" "${flags[@]}" >"$work/$name.helm.yaml"
  "$chartray_bin" render "$chart" --release-name "$release" -n "$namespace" "${flags[@]}" >"$work/$name.chartray.yaml"
  checked=$((checked + 1))

  if cmp -s "$work/$name.helm.yaml" "$work/$name.chartray.yaml"; then
    docs=$(grep -c '^# Source:' "$work/$name.helm.yaml" || true)
    echo "ok   $name ($(basename "$chart"), $docs documents)"
  else
    echo "FAIL $name: render differs from helm template"
    diff -u "$work/$name.helm.yaml" "$work/$name.chartray.yaml" | head -40 || true
    failed=$((failed + 1))
    continue
  fi

  # The scan must not crash on real charts either.
  if ! "$chartray_bin" scan "$chart" --release-name "$release" -n "$namespace" "${flags[@]}" -o json >"$work/$name.report.json"; then
    echo "FAIL $name: chartray scan failed"
    failed=$((failed + 1))
  elif command -v jq >/dev/null; then
    jq -r --arg n "$name" '"     \($n) findings: " + ([.summary.findings | to_entries[] | select(.value > 0) | "\(.key) \(.value)"] | join(", "))' "$work/$name.report.json"
    if ! jq -e '[.findings[].fingerprint] | length == (unique | length)' "$work/$name.report.json" >/dev/null; then
      echo "FAIL $name: duplicate finding fingerprints"
      failed=$((failed + 1))
    fi
    jq -r '.findings[] | select(.severity == "critical" or .severity == "high") | "       \(.severity) \(.ruleId) \(.resource.kind)/\(.resource.name): \(.evidence)"' "$work/$name.report.json"
  fi
done <"$list"

echo "checked $checked chart(s), $failed failure(s); outputs in $work"
[[ $failed -eq 0 && $checked -gt 0 ]]
