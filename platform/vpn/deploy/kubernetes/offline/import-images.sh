#!/usr/bin/env bash
set -euo pipefail

bundle="${1:-.}"
lock="${2:-${bundle}/artifacts.lock.tsv}"
ctr_bin="${CTR_BIN:-ctr}"
namespace="${CONTAINERD_NAMESPACE:-k8s.io}"

"$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/verify-bundle.sh" "${bundle}" "${lock}"
command -v "${ctr_bin}" >/dev/null 2>&1 || { echo "ctr is required" >&2; exit 69; }
test "$(id -u)" -eq 0 || { echo "run as root on each Kubernetes node" >&2; exit 77; }

while IFS=$'\t' read -r kind name relative expected runtime_reference canonical_digest extra || test -n "${kind}"; do
  test "${kind}" = image || continue
  "${ctr_bin}" --namespace "${namespace}" images import "${bundle}/${relative}"
  details="$("${ctr_bin}" --namespace "${namespace}" images info "${runtime_reference}")"
  printf '%s' "${details}" | grep -F -- "${canonical_digest}" >/dev/null || {
    echo "imported image ${runtime_reference} did not resolve to locked digest ${canonical_digest}" >&2
    exit 65
  }
done < "${lock}"

echo "all locked images imported into containerd namespace ${namespace}; no network operation was used"
