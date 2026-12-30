#!/usr/bin/env sh
set -eu

manager_url=${HEXDNS_MANAGER_URL:-http://172.22.128.114:18080}
username=${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}
display_name=${HEXDNS_LAB_ADMIN_DISPLAY_NAME:-Lab Admin}

if [ -z "${HEXDNS_LAB_ADMIN_PASSWORD:-}" ]; then
  printf 'Password for %s: ' "$username" >&2
  stty -echo
  IFS= read -r password
  stty echo
  printf '\n' >&2
else
  password=$HEXDNS_LAB_ADMIN_PASSWORD
fi

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT INT TERM
bootstrap_body="$tmpdir/bootstrap.json"
login_body="$tmpdir/login.json"
bootstrap_response="$tmpdir/bootstrap-response.json"
login_response="$tmpdir/login-response.json"

python3 - "$bootstrap_body" "$login_body" "$username" "$password" "$display_name" <<'PY'
import json
import os
import sys

bootstrap_path, login_path, username, password, display_name = sys.argv[1:]
with open(bootstrap_path, "x", encoding="utf-8") as handle:
    json.dump(
        {"username": username, "password": password, "displayName": display_name},
        handle,
        separators=(",", ":"),
    )
with open(login_path, "x", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password}, handle, separators=(",", ":"))
os.chmod(bootstrap_path, 0o600)
os.chmod(login_path, 0o600)
PY

bootstrap_status=$(
  curl -sS -o "$bootstrap_response" -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-bootstrap-admin-$(date +%s%N)" \
    -X POST "$manager_url/api/v1/auth/bootstrap" \
    --data-binary @"$bootstrap_body"
)

case "$bootstrap_status" in
  201)
    printf 'Created first HexDNS admin user: %s\n' "$username"
    ;;
  409)
    printf 'Bootstrap is already closed. Checking login for %s...\n' "$username"
    ;;
  *)
    printf 'ERROR: bootstrap failed with HTTP %s\n' "$bootstrap_status" >&2
    cat "$bootstrap_response" >&2
    exit 1
    ;;
esac

login_status=$(
  curl -sS -o "$login_response" -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -X POST "$manager_url/api/v1/auth/login" \
    --data-binary @"$login_body"
)

if [ "$login_status" = "200" ]; then
  printf 'Login verified for %s at %s\n' "$username" "$manager_url"
else
  printf 'ERROR: login failed for %s with HTTP %s\n' "$username" "$login_status" >&2
  printf 'If bootstrap is already closed, the first admin may already exist with a different password.\n' >&2
  exit 1
fi
