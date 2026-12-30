#!/usr/bin/env bash
set -euo pipefail

GO_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"
PRODUCT_VERSION=""
WORK_DIR=".hexdns-airgap-work/redaction-smoke"
CONFIG_PATH="$WORK_DIR/agent.json"

fail() {
  printf 'log-redaction-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || fail "docker is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
if ! PRODUCT_VERSION="$(python3 scripts/release/product_version.py)"; then
  fail "canonical product version is invalid"
fi
mkdir -p "$WORK_DIR"
cat > "$CONFIG_PATH" <<'JSON'
{
  "nodeId": "redaction-node",
  "hostname": "redaction-node",
  "site": "DC1",
  "roles": ["resolver"],
  "managerUrl": "https://127.0.0.1:18080",
  "listenAddr": "127.0.0.1:19090",
  "stateDir": "/tmp/hexdns-redaction-agent",
  "enrollmentToken": "hexdns_enroll_secret-value",
  "nodeCredential": "hexdns_node_secret-value",
  "clientKeyPath": "/tmp/private.key"
}
JSON

output="$(docker run --rm -v "$PWD":/workspace -w /workspace/services/agent "$GO_IMAGE" \
  go run -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION" ./cmd/hexdns-agent config-dump --config "/workspace/$CONFIG_PATH" --redacted)"

printf '%s\n' "$output" | grep -q '\[REDACTED\]' || fail "redacted output did not contain redaction marker"
if printf '%s\n' "$output" | grep -E 'hexdns_enroll_secret|hexdns_node_secret|private.key' >/dev/null; then
  printf '%s\n' "$output" >&2
  fail "redacted output leaked secret marker"
fi

metrics="$(docker run --rm -v "$PWD":/workspace -w /workspace/services/agent "$GO_IMAGE" \
  go run -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION" ./cmd/hexdns-agent metrics --config "/workspace/$CONFIG_PATH")"
printf '%s\n' "$metrics" | grep -q 'hexdns_agent_allow_apply' || fail "agent metrics missing allow apply metric"
if printf '%s\n' "$metrics" | grep -E 'hexdns_enroll_secret|hexdns_node_secret|private.key' >/dev/null; then
  fail "agent metrics leaked secret marker"
fi

printf 'log-redaction-smoke: PASS\n'
