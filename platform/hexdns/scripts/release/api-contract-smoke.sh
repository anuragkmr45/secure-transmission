#!/usr/bin/env bash
set -euo pipefail

OPENAPI_FILE="${OPENAPI_FILE:-services/manager-api/openapi/openapi.yaml}"
SERVER_FILE="${SERVER_FILE:-services/manager-api/internal/api/server.go}"
FIXTURE_DIR="${FIXTURE_DIR:-docs/release/api-fixtures}"
VERSION="$(tr -d '[:space:]' < VERSION)"

fail() {
  printf 'api-contract-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

require_tool ruby
require_tool python3

[ -f "$OPENAPI_FILE" ] || fail "missing OpenAPI file: $OPENAPI_FILE"
[ -f "$SERVER_FILE" ] || fail "missing server route file: $SERVER_FILE"

ruby -ryaml - "$OPENAPI_FILE" "$VERSION" <<'RUBY'
file = ARGV.fetch(0)
expected_version = ARGV.fetch(1)
doc = YAML.load_file(file)
abort("missing openapi version") unless doc.is_a?(Hash) && doc["openapi"].to_s.start_with?("3.")
abort("missing info.version") unless doc.dig("info", "version").to_s == expected_version
abort("missing paths") unless doc["paths"].is_a?(Hash)
abort("missing components.schemas") unless doc.dig("components", "schemas").is_a?(Hash)
required = %w[
  /api/v1/auth/login
  /api/v1/auth/me
  /api/v1/ops/status
  /api/v1/zones
  /api/v1/change-requests
  /api/v1/nodes
  /api/v1/topology
  /api/v1/topology/replication-status
  /api/v1/topology/tsig-keys/custody-status
  /api/v1/backups
  /api/v1/support-bundles
  /api/v1/audit/integrity/status
  /api/v1/security/compliance/summary
  /api/v1/ops/metrics-summary
  /api/v1/zones/{id}/dnssec
  /api/v1/secure-dns/status
]
missing = required.reject { |path| doc["paths"].key?(path) }
abort("OpenAPI missing required frontend paths: #{missing.join(", ")}") unless missing.empty?
RUBY

for route in \
  "/api/v1/auth/login" \
  "/api/v1/auth/me" \
  "/api/v1/ops/status" \
  "/api/v1/zones" \
  "/api/v1/change-requests" \
  "/api/v1/nodes" \
  "/api/v1/topology" \
  "/api/v1/topology/replication-status" \
  "/api/v1/topology/tsig-keys/custody-status" \
  "/api/v1/backups" \
  "/api/v1/support-bundles" \
  "/api/v1/audit/integrity/status" \
  "/api/v1/security/compliance/summary" \
  "/api/v1/ops/metrics-summary" \
  "/api/v1/zones/{id}/dnssec" \
  "/api/v1/secure-dns/status"; do
  grep -q "$route" "$SERVER_FILE" || fail "server route not registered: $route"
done

scripts/release/frontend-contract-fixtures.py --check --output "$FIXTURE_DIR"

python3 - "$FIXTURE_DIR" <<'PY'
import json
import re
import sys
from pathlib import Path

fixture_dir = Path(sys.argv[1])
forbidden = re.compile(
    r"(BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY|hexdns_tok_|hexdns_node_|hexdns_enroll_|"
    r"hexdns-lab-admin-change-me|lab-api-key|pdns-lab-only|hexdns-lab-only|"
    r"tsig-secret|node_credential|enrollment_token)",
    re.IGNORECASE,
)
for path in sorted(fixture_dir.glob("*.json")):
    text = path.read_text()
    if forbidden.search(text):
        raise SystemExit(f"{path} contains forbidden secret marker")
    json.loads(text)
print(f"api-contract-smoke: parsed {len(list(fixture_dir.glob('*.json')))} fixture files")
PY

printf 'api-contract-smoke: PASS openapi=%s fixtures=verified\n' "$VERSION"
