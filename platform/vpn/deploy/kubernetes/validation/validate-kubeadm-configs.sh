#!/usr/bin/env bash
set -euo pipefail

kubeadm_bin="${KUBEADM_BIN:-kubeadm}"
test "$#" -ge 3 || {
  echo "usage: validate-kubeadm-configs.sh INIT.yaml JOIN-CP.yaml JOIN-WORKER.yaml [...]" >&2
  exit 64
}
command -v "${kubeadm_bin}" >/dev/null 2>&1 || {
  echo "the checksum-verified kubeadm v1.36.3 binary must already be installed" >&2
  exit 69
}
version="$("${kubeadm_bin}" version -o short)"
test "${version}" = v1.36.3 || {
  echo "expected kubeadm v1.36.3, found ${version}" >&2
  exit 65
}

for config in "$@"; do
  test -f "${config}" || { echo "missing config: ${config}" >&2; exit 66; }
  if grep -n -F CHANGE_ME "${config}"; then
    echo "unresolved sentinel in ${config}" >&2
    exit 65
  fi
  "${kubeadm_bin}" config validate --config "${config}"
done

echo "all kubeadm v1beta4 configs passed native kubeadm v1.36.3 validation"
