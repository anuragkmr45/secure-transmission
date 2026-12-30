#!/usr/bin/env bash
set -euo pipefail

bundle="${1:-.}"
lock="${2:-${bundle}/artifacts.lock.tsv}"
test -f "${lock}" || { echo "lock manifest not found: ${lock}" >&2; exit 64; }
bundle="$(cd -- "${bundle}" && pwd -P)"

if grep -n -F CHANGE_ME "${lock}"; then
  echo "lock manifest contains unresolved sentinels" >&2
  exit 65
fi

declare -A seen_artifact_rows=()
declare -A required_artifact_rows=(
  ["tool:helm"]=0
  ["tool:kubeconform-v0.7.0"]=0
  ["tool:kubernetes-json-schema"]=0
  ["tool:kubeadm-v1.36.3"]=0
  ["tool:kubelet-v1.36.3"]=0
  ["tool:kubectl-v1.36.3"]=0
  ["tool:containerd"]=0
  ["chart:secure-transmission-0.1.0"]=0
  ["image:secure-transmission-api"]=0
  ["image:secure-transmission-web"]=0
  ["image:secure-transmission-firewall"]=0
  ["image:secure-transmission-gateway"]=0
  ["image:kube-apiserver"]=0
  ["image:kube-controller-manager"]=0
  ["image:kube-scheduler"]=0
  ["image:kube-proxy"]=0
  ["image:etcd"]=0
  ["image:coredns"]=0
  ["image:pause"]=0
  ["image:site-cni"]=0
)

while IFS=$'\t' read -r kind name relative expected runtime_reference canonical_digest extra || test -n "${kind}"; do
  case "${kind}" in
    ""|\#*) continue ;;
    tool|chart|image|evidence) ;;
    *) echo "unknown artifact kind for ${name}: ${kind}" >&2; exit 65 ;;
  esac
  identity="${kind}:${name}"
  test -z "${seen_artifact_rows[${identity}]+x}" || {
    echo "duplicate artifact lock row for ${identity}" >&2
    exit 65
  }
  seen_artifact_rows["${identity}"]=1
  if test -n "${required_artifact_rows[${identity}]+x}"; then
    required_artifact_rows["${identity}"]=1
  fi
  test -z "${extra:-}" || { echo "too many fields for ${name}" >&2; exit 65; }
  case "${relative}" in
    /*|*..*|*\\*|[A-Za-z]:*) echo "unsafe relative path for ${name}: ${relative}" >&2; exit 65 ;;
  esac
  [[ "${expected}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid SHA-256 for ${name}" >&2; exit 65; }
  test "${#expected}" -eq 64 || { echo "SHA-256 must be 64 hex characters for ${name}" >&2; exit 65; }
  file="${bundle}/${relative}"
  test -f "${file}" || { echo "missing artifact ${file}" >&2; exit 66; }
  test ! -L "${file}" || { echo "artifact payload must be a regular, non-symlink file for ${name}: ${relative}" >&2; exit 65; }
  resolved_file="$(readlink -f -- "${file}")"
  case "${resolved_file}" in
    "${bundle}"/*) ;;
    *) echo "artifact path escapes the bundle for ${name}: ${relative}" >&2; exit 65 ;;
  esac
  actual="$(sha256sum "${file}" | awk '{print $1}')"
  test "${actual}" = "${expected}" || {
    echo "checksum mismatch for ${name}: expected ${expected}, got ${actual}" >&2
    exit 65
  }
  if test "${kind}" = image; then
    [[ "${canonical_digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "invalid image digest for ${name}" >&2; exit 65; }
    test "${#canonical_digest}" -eq 71 || { echo "invalid image digest length for ${name}" >&2; exit 65; }
    test "${runtime_reference}" != "-" || { echo "image reference missing for ${name}" >&2; exit 65; }
    [[ -n "${runtime_reference}" && "${runtime_reference}" != -* && ! "${runtime_reference}" =~ [[:space:][:cntrl:]] ]] \
      || { echo "invalid image runtime reference for ${name}" >&2; exit 65; }
    case "${runtime_reference}" in
      *@*)
        test "${runtime_reference##*@}" = "${canonical_digest}" \
          || { echo "image runtime reference digest differs from canonical digest for ${name}" >&2; exit 65; }
        ;;
    esac
    case "${name}" in
      secure-transmission-*)
        test "${runtime_reference##*@}" = "${canonical_digest}" \
          || { echo "project image runtime reference must use its canonical digest for ${name}" >&2; exit 65; }
        ;;
    esac
  fi
done < "${lock}"

for identity in "${!required_artifact_rows[@]}"; do
  test "${required_artifact_rows[${identity}]}" = "1" || {
    echo "required artifact lock row missing for ${identity}" >&2
    exit 65
  }
done

echo "offline artifact manifest and all payload SHA-256 checks passed"
