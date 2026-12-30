#!/usr/bin/env bash
set -euo pipefail

usage()
{
    echo "Usage: check-tunnel-client-crl.sh CLIENT_CRL CLIENT_CA [METRICS_FILE|-] [WARN_BEFORE_SECONDS]" >&2
    exit 64
}

test "$#" -ge 2 && test "$#" -le 4 || usage
crl="$1"
client_ca="$2"
metrics_file="${3:--}"
warn_before="${4:-604800}"

for command_name in openssl sha256sum date sed awk; do
    command -v "${command_name}" >/dev/null 2>&1 || {
        echo "required tool is unavailable: ${command_name}" >&2
        exit 69
    }
done
case "${warn_before}" in
    ''|*[!0-9]*) echo "WARN_BEFORE_SECONDS must be an integer" >&2; exit 64 ;;
esac

signature_valid=1
if ! openssl crl -in "${crl}" -noout -verify -CAfile "${client_ca}" >/dev/null 2>&1; then
    signature_valid=0
fi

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
age_seconds="$((now_epoch - last_epoch))"
remaining_seconds="$((next_epoch - now_epoch))"
valid=1
if test "${signature_valid}" -ne 1 ||
   test "${age_seconds}" -lt 0 ||
   test "${remaining_seconds}" -le 0; then
    valid=0
fi
digest="$(sha256sum "${crl}" | awk '{print $1}')"

body="$(
    cat <<EOF
# HELP secure_transmission_tunnel_client_crl_valid Whether the client CRL is signed, active, and unexpired.
# TYPE secure_transmission_tunnel_client_crl_valid gauge
secure_transmission_tunnel_client_crl_valid ${valid}
# HELP secure_transmission_tunnel_client_crl_signature_valid Whether the CRL signature verifies against the commissioned client CA.
# TYPE secure_transmission_tunnel_client_crl_signature_valid gauge
secure_transmission_tunnel_client_crl_signature_valid ${signature_valid}
# HELP secure_transmission_tunnel_client_crl_age_seconds Seconds since CRL lastUpdate.
# TYPE secure_transmission_tunnel_client_crl_age_seconds gauge
secure_transmission_tunnel_client_crl_age_seconds ${age_seconds}
# HELP secure_transmission_tunnel_client_crl_seconds_until_expiry Seconds until CRL nextUpdate.
# TYPE secure_transmission_tunnel_client_crl_seconds_until_expiry gauge
secure_transmission_tunnel_client_crl_seconds_until_expiry ${remaining_seconds}
# HELP secure_transmission_tunnel_client_crl_info Current CRL SHA-256 identity.
# TYPE secure_transmission_tunnel_client_crl_info gauge
secure_transmission_tunnel_client_crl_info{sha256="${digest}"} 1
EOF
)"

if test "${metrics_file}" = "-"; then
    printf '%s\n' "${body}"
else
    metrics_dir="$(dirname "${metrics_file}")"
    test -d "${metrics_dir}" || {
        echo "metrics directory does not exist: ${metrics_dir}" >&2
        exit 66
    }
    temporary="$(mktemp "${metrics_dir}/.tunnel-client-crl.XXXXXX")"
    trap 'rm -f "${temporary}"' EXIT
    printf '%s\n' "${body}" > "${temporary}"
    chmod 0644 "${temporary}"
    mv -f "${temporary}" "${metrics_file}"
    trap - EXIT
fi

if test "${valid}" -ne 1 || test "${remaining_seconds}" -lt "${warn_before}"; then
    echo "client CRL is invalid, expired, or within ${warn_before}s of expiry" >&2
    exit 2
fi
