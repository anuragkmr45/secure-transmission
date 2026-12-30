#!/usr/bin/env bash
set -euo pipefail

usage()
{
    cat >&2 <<'EOF'
Usage:
  rotate-tunnel-client-crl.sh SITE_VALUES CLIENT_CRL CLIENT_CA [RELEASE]

Safely publishes a replacement broker client-certificate CRL and rolls every
NGINX web replica so its in-memory ssl_crl state is refreshed. SITE_VALUES must
already contain web.clientCrlSha256 equal to the CRL file's SHA-256.

The script uses the chart to derive the namespace, Secret name, Secret key,
and expected digest. It patches only the CRL key; it never replaces the other
TLS Secret data.
EOF
    exit 64
}

test "$#" -ge 3 && test "$#" -le 4 || usage

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
chart="${root}/charts/secure-transmission"
values="$1"
crl="$2"
client_ca="$3"
release="${4:-secure-transmission}"
minimum_remaining_seconds="${CRL_MINIMUM_REMAINING_SECONDS:-86400}"

for command_name in helm kubectl openssl sha256sum base64 jq date awk grep sed; do
    command -v "${command_name}" >/dev/null 2>&1 || {
        echo "required offline tool is unavailable: ${command_name}" >&2
        exit 69
    }
done

test -f "${values}" || {
    echo "site values not found: ${values}" >&2
    exit 66
}
test -f "${crl}" || {
    echo "client CRL not found: ${crl}" >&2
    exit 66
}
test -f "${client_ca}" || {
    echo "client CA bundle not found: ${client_ca}" >&2
    exit 66
}
case "${minimum_remaining_seconds}" in
    ''|*[!0-9]*) echo "CRL_MINIMUM_REMAINING_SECONDS must be an integer" >&2; exit 64 ;;
esac

openssl crl -in "${crl}" -noout -verify -CAfile "${client_ca}" >/dev/null
last_update="$(
    openssl crl -in "${crl}" -noout -lastupdate |
    sed -n 's/^lastUpdate=//p'
)"
next_update="$(
    openssl crl -in "${crl}" -noout -nextupdate |
    sed -n 's/^nextUpdate=//p'
)"
test -n "${last_update}" && test -n "${next_update}" || {
    echo "the CRL must contain lastUpdate and nextUpdate" >&2
    exit 65
}

now_epoch="$(date -u +%s)"
last_epoch="$(date -u -d "${last_update}" +%s)"
next_epoch="$(date -u -d "${next_update}" +%s)"
if test "${last_epoch}" -gt "${now_epoch}"; then
    echo "the CRL lastUpdate is in the future" >&2
    exit 65
fi
if test "$((next_epoch - now_epoch))" -lt "${minimum_remaining_seconds}"; then
    echo "the CRL expires too soon; require at least ${minimum_remaining_seconds}s remaining" >&2
    exit 65
fi

crl_sha256="$(sha256sum "${crl}" | awk '{print $1}')"
rendered="$(mktemp)"
trap 'rm -f "${rendered}"' EXIT

helm template "${release}" "${chart}" \
    --namespace "${CONTROL_NAMESPACE:-secure-transmission-control}" \
    --kube-version 1.36.3 \
    --values "${values}" \
    --show-only templates/web-deployment.yaml > "${rendered}"

namespace="$(
    awk '$1 == "namespace:" { print $2; exit }' "${rendered}"
)"
expected_sha256="$(
    awk '$1 == "secure-transmission.io/tunnel-client-crl-sha256:" {
        gsub(/"/, "", $2); print $2; exit
    }' "${rendered}"
)"
secret_name="$(
    awk '$1 == "secretName:" { print $2; exit }' "${rendered}"
)"
crl_key="$(
    awk '
        $1 == "-" && $2 == "key:" { key = $3 }
        $1 == "path:" && $2 == "tunnel_client_crl" { print key; exit }
    ' "${rendered}"
)"

test -n "${namespace}" &&
test -n "${expected_sha256}" &&
test -n "${secret_name}" &&
test -n "${crl_key}" || {
    echo "could not derive the CRL deployment contract from the rendered chart" >&2
    exit 65
}
if test "${expected_sha256}" != "${crl_sha256}"; then
    echo "web.clientCrlSha256 does not match ${crl}; expected ${crl_sha256}" >&2
    exit 65
fi
case "${crl_key}" in
    *[!A-Za-z0-9._-]*|'') echo "rendered CRL Secret key is invalid" >&2; exit 65 ;;
esac

kubectl -n "${namespace}" get secret "${secret_name}" >/dev/null
encoded_crl="$(base64 < "${crl}" | tr -d '\r\n')"
secret_patch="$(
    jq -cn --arg key "${crl_key}" --arg value "${encoded_crl}" \
        '{data: {($key): $value}}'
)"
kubectl -n "${namespace}" patch secret "${secret_name}" \
    --type merge \
    --patch "${secret_patch}" >/dev/null

if ! helm upgrade "${release}" "${chart}" \
    --namespace "${namespace}" \
    --kube-version 1.36.3 \
    --values "${values}" \
    --atomic \
    --wait \
    --timeout 10m; then
    # Security-first fallback: keep the new CRL and force the same digest into
    # the pod template even if Helm release reconciliation failed. This leaves
    # visible Helm drift and returns failure, but does not leave NGINX using a
    # stale in-memory revocation list.
    emergency_patch="$(
        jq -cn --arg digest "${crl_sha256}" \
            '{"spec":{"template":{"metadata":{"annotations":{
              "secure-transmission.io/tunnel-client-crl-sha256":$digest
            }}}}}'
    )"
    kubectl -n "${namespace}" patch deployment secure-transmission-web \
        --type merge \
        --patch "${emergency_patch}" >/dev/null
    kubectl -n "${namespace}" rollout status \
        deployment/secure-transmission-web \
        --timeout=10m
    echo "Helm upgrade failed; an emergency CRL rollout completed. Reconcile the Helm release before other changes." >&2
    exit 70
fi

kubectl -n "${namespace}" rollout status \
    deployment/secure-transmission-web \
    --timeout=10m

selector="app.kubernetes.io/instance=${release},app.kubernetes.io/component=web"
kubectl -n "${namespace}" wait \
    --for=condition=Ready \
    pod \
    -l "${selector}" \
    --timeout=5m >/dev/null

mapfile -t pods < <(
    kubectl -n "${namespace}" get pods \
        -l "${selector}" \
        -o json |
    jq -r '
      .items[]
      | select(.metadata.deletionTimestamp == null)
      | select(.status.phase == "Running")
      | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))
      | select((.status.containerStatuses // []) | length > 0)
      | select(all((.status.containerStatuses // [])[]; .ready == true))
      | .metadata.name
    '
)
test "${#pods[@]}" -ge 2 || {
    echo "fewer than two Ready web replicas were found after CRL rotation" >&2
    exit 70
}

for pod in "${pods[@]}"; do
    mounted_sha256="$(
        kubectl -n "${namespace}" exec "${pod}" -c web -- \
            sha256sum /run/secrets/tunnel_client_crl |
        awk '{print $1}'
    )"
    if test "${mounted_sha256}" != "${crl_sha256}"; then
        echo "${pod} has the wrong mounted CRL digest" >&2
        exit 70
    fi
    printf '[PASS] %s loaded CRL %s\n' "${pod}" "${crl_sha256}"
done

cat <<EOF
[PASS] client CRL signature, lifetime, Secret update, zero-unavailable rollout,
       and mounted digest verification completed.
Next mandatory acceptance check: run verify-broker-crl-rejection.sh with a
certificate whose serial is present in this CRL.
EOF
