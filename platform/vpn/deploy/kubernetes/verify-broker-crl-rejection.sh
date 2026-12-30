#!/usr/bin/env bash
set -euo pipefail

usage()
{
    cat >&2 <<'EOF'
Usage:
  verify-broker-crl-rejection.sh SITE_VALUES REVOKED_CERT REVOKED_KEY [RELEASE]

Probes every Ready NGINX web replica directly through a temporary local
port-forward. The supplied certificate must be present in the active CRL.
Success requires each replica to report OpenSSL verification error 23
(certificate revoked); an unrelated TLS or network failure does not pass.
EOF
    exit 64
}

test "$#" -ge 3 && test "$#" -le 4 || usage
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
chart="${root}/charts/secure-transmission"
values="$1"
revoked_cert="$2"
revoked_key="$3"
release="${4:-secure-transmission}"

for command_name in helm kubectl openssl sha256sum jq awk grep mktemp timeout seq sleep; do
    command -v "${command_name}" >/dev/null 2>&1 || {
        echo "required offline tool is unavailable: ${command_name}" >&2
        exit 69
    }
done
test -f "${values}" && test -f "${revoked_cert}" && test -f "${revoked_key}" || usage

cert_public="$(
    openssl x509 -in "${revoked_cert}" -pubkey -noout |
    openssl pkey -pubin -outform DER |
    sha256sum |
    awk '{print $1}'
)"
key_public="$(
    openssl pkey -in "${revoked_key}" -pubout -outform DER |
    sha256sum |
    awk '{print $1}'
)"
test "${cert_public}" = "${key_public}" || {
    echo "revoked certificate and private key do not match" >&2
    exit 65
}

rendered="$(mktemp)"
trap 'rm -f "${rendered}"' EXIT
helm template "${release}" "${chart}" \
    --namespace "${CONTROL_NAMESPACE:-secure-transmission-control}" \
    --kube-version 1.36.3 \
    --values "${values}" \
    --show-only templates/web-deployment.yaml > "${rendered}"
namespace="$(awk '$1 == "namespace:" { print $2; exit }' "${rendered}")"
broker_fqdn="$(
    awk '
      $1 == "-" && $2 == "name:" && $3 == "TUNNEL_BROKER_FQDN" { found = 1; next }
      found && $1 == "value:" { gsub(/"/, "", $2); print $2; exit }
    ' "${rendered}"
)"
test -n "${namespace}" && test -n "${broker_fqdn}" || {
    echo "could not derive namespace and broker FQDN from the chart" >&2
    exit 65
}

selector="app.kubernetes.io/instance=${release},app.kubernetes.io/component=web"
mapfile -t pods < <(
    kubectl -n "${namespace}" get pods -l "${selector}" -o json |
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
    echo "at least two Ready web replicas are required" >&2
    exit 70
}

port=18443
for pod in "${pods[@]}"; do
    forward_log="$(mktemp)"
    probe_log="$(mktemp)"
    kubectl -n "${namespace}" port-forward "pod/${pod}" "${port}:8443" \
        >"${forward_log}" 2>&1 &
    forward_pid=$!
    cleanup_probe()
    {
        kill "${forward_pid}" 2>/dev/null || true
        wait "${forward_pid}" 2>/dev/null || true
        rm -f "${forward_log}" "${probe_log}"
    }
    trap cleanup_probe EXIT

    ready=0
    for _ in $(seq 1 50); do
        if grep -F "Forwarding from" "${forward_log}" >/dev/null 2>&1; then
            ready=1
            break
        fi
        if ! kill -0 "${forward_pid}" 2>/dev/null; then
            cat "${forward_log}" >&2
            exit 70
        fi
        sleep 0.1
    done
    test "${ready}" -eq 1 || {
        cat "${forward_log}" >&2
        echo "port-forward did not become ready for ${pod}" >&2
        exit 70
    }

    {
        printf 'GET /api/v1/tunnel/gateway-policy HTTP/1.1\r\n'
        printf 'Host: %s\r\n' "${broker_fqdn}"
        printf 'Connection: close\r\n\r\n'
    } |
    timeout 10 openssl s_client \
        -connect "127.0.0.1:${port}" \
        -servername "${broker_fqdn}" \
        -cert "${revoked_cert}" \
        -key "${revoked_key}" \
        -quiet >"${probe_log}" 2>&1 || true

    if ! grep -Eiq 'certificate revoked|alert number 44|verify error:num=23' "${probe_log}"; then
        echo "${pod} did not prove CRL error 23 for the revoked certificate" >&2
        cat "${probe_log}" >&2
        exit 70
    fi
    printf '[PASS] %s rejected the revoked certificate\n' "${pod}"
    cleanup_probe
    trap 'rm -f "${rendered}"' EXIT
    port=$((port + 1))
done

echo "[PASS] every Ready broker replica rejected the revoked certificate"
