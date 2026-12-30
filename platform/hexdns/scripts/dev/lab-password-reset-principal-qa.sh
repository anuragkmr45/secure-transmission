#!/usr/bin/env bash
set -euo pipefail

umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$REPO_ROOT"

BASE_COMPOSE_FILE="deploy/lab/docker-compose.frontend-quality.yml"
HEAD_FULL="$(git rev-parse HEAD)"
HEAD_SHORT="${HEAD_FULL:0:8}"
RUN_EPOCH="$(date +%s)"
RUN_ID="b0038-${HEAD_SHORT}-${RUN_EPOCH}-$$"
PROJECT_NAME="hexdns_b0038_${HEAD_SHORT}_${RUN_EPOCH}_$$"
FRONTEND_NETWORK="${PROJECT_NAME}_frontend"
WORK_ROOT=".hexdns-airgap-work/password-reset-principal-qa-evidence"
TEMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-b0038-qa.XXXXXX")"
OVERRIDE_FILE="$TEMP_ROOT/compose.override.yml"
CREDENTIALS_FILE="$TEMP_ROOT/credentials.json"
RESULT_FILE="$TEMP_ROOT/result.json"
MANAGER_LOG_FILE="$TEMP_ROOT/manager.log"
EVIDENCE_PATH="$WORK_ROOT/$RUN_ID.json"

MANAGER_IMAGE_ID=""
POSTGRES_IMAGE_ID=""
QUALITY_IMAGE_ID=""
SOURCE_FINGERPRINT_BEFORE=""
SOURCE_FINGERPRINT_AFTER=""
RESOURCES_STARTED=0

fail() {
  printf 'password-reset-principal-qa: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'password-reset-principal-qa: %s\n' "$*"
}

compose() {
  HEXDNS_FRONTEND_MANAGER_IMAGE_ID="$MANAGER_IMAGE_ID" \
  HEXDNS_FRONTEND_POSTGRES_IMAGE_ID="$POSTGRES_IMAGE_ID" \
  HEXDNS_FRONTEND_QUALITY_IMAGE_ID="$QUALITY_IMAGE_ID" \
  HEXDNS_FRONTEND_NETWORK="$FRONTEND_NETWORK" \
  HEXDNS_EVIDENCE_RUN_ID="$RUN_ID" \
  HEXDNS_B0038_CLIENT_PATH="$REPO_ROOT/scripts/dev/password-reset-principal-client.mjs" \
    docker compose --project-name "$PROJECT_NAME" \
      -f "$BASE_COMPOSE_FILE" -f "$OVERRIDE_FILE" "$@"
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [ "$RESOURCES_STARTED" -eq 1 ]; then
    compose down --volumes --remove-orphans --timeout 20 >/dev/null 2>&1 || true
  fi
  rm -rf "$TEMP_ROOT"
  exit "$status"
}
trap cleanup EXIT INT TERM

for tool in docker git python3 rg shasum; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool '$tool' is missing"
done

for name in COMPOSE_PROJECT_NAME HEXDNS_FRONTEND_MANAGER_IMAGE_ID HEXDNS_FRONTEND_POSTGRES_IMAGE_ID HEXDNS_FRONTEND_QUALITY_IMAGE_ID HEXDNS_FRONTEND_NETWORK HEXDNS_EVIDENCE_RUN_ID HEXDNS_B0038_CLIENT_PATH; do
  [ -z "${!name:-}" ] || fail "ambient $name is forbidden"
done

python3 - "$CREDENTIALS_FILE" "$RUN_EPOCH" <<'PY'
import json
import os
import secrets
import sys

path, epoch = sys.argv[1:]
with open(path, "x", encoding="utf-8") as handle:
    json.dump({
        "username": f"b0038-admin-{epoch}",
        "originalPassword": "B0038-Original-" + secrets.token_urlsafe(24) + "-9!",
        "machinePassword": "B0038-Machine-" + secrets.token_urlsafe(24) + "-7!",
        "humanPassword": "B0038-Human-" + secrets.token_urlsafe(24) + "-5!",
    }, handle)
os.chmod(path, 0o600)
PY

printf '%s\n' \
  'services:' \
  '  qa-client:' \
  '    image: ${HEXDNS_FRONTEND_QUALITY_IMAGE_ID:?immutable local quality image ID is required}' \
  '    pull_policy: never' \
  '    entrypoint: ["tail", "-f", "/dev/null"]' \
  '    depends_on:' \
  '      manager-api:' \
  '        condition: service_healthy' \
  '    user: "10001:10001"' \
  '    read_only: true' \
  '    cap_drop: [ALL]' \
  '    security_opt: ["no-new-privileges:true"]' \
  '    pids_limit: 64' \
  '    mem_limit: 256m' \
  '    tmpfs:' \
  '      - /tmp:rw,nosuid,nodev,noexec,size=16m,mode=0700,uid=10001,gid=10001' \
  '    volumes:' \
  '      - ${HEXDNS_B0038_CLIENT_PATH:?QA client path is required}:/opt/hexdns/password-reset-principal-client.mjs:ro' \
  '    networks: [frontend]' >"$OVERRIDE_FILE"

SOURCE_FINGERPRINT_BEFORE="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/incremental_worktree_fingerprint.py --root .)"
MANAGER_IMAGE_ID="$(scripts/quality/frontend-docker.sh manager-image-id)"
POSTGRES_IMAGE_ID="$(scripts/quality/frontend-docker.sh postgres-image-id)"
QUALITY_IMAGE_ID="$(scripts/quality/frontend-docker.sh image-id)"

info "starting isolated current-source Manager/PostgreSQL project $PROJECT_NAME"
RESOURCES_STARTED=1
compose up -d --wait --pull never manager-api qa-client

migration_count="$(compose exec -T manager-db psql -U hexdns -d hexdns_manager -Atqc 'SELECT count(*) FROM schema_migrations;')"
expected_migration_count="$(python3 -c 'import pathlib; print(len(list(pathlib.Path("services/manager-api/migrations").glob("[0-9][0-9][0-9]_*.sql"))))')"
[ "$migration_count" = "$expected_migration_count" ] || fail "applied $migration_count migrations, expected $expected_migration_count"

compose exec -T qa-client node /opt/hexdns/password-reset-principal-client.mjs <"$CREDENTIALS_FILE" >"$RESULT_FILE"
python3 - "$RESULT_FILE" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    result = json.load(handle)
expected = {
    "schemaVersion": 1,
    "status": "pass",
    "machineDeniedStatus": 403,
    "originalLoginAfterDenialStatus": 200,
    "machineReplacementLoginStatus": 401,
    "humanResetStatus": 200,
    "originalLoginAfterHumanResetStatus": 401,
    "humanReplacementLoginStatus": 200,
    "resetSessionRevokedStatus": 401,
    "parallelResetSessionRevokedStatus": 401,
    "machineInventoryStatus": 200,
    "denialAuditCount": 1,
    "resetAuditCount": 1,
    "sensitiveOutputExposure": False,
    "browserSurfaceUsed": False,
}
if result != expected:
    raise SystemExit(f"unexpected sanitized QA result: {result!r}")
PY

db_state="$(compose exec -T manager-db psql -U hexdns -d hexdns_manager -Atqc "
SELECT
  (SELECT count(*) FROM users) || '|' ||
  (SELECT count(*) FROM api_tokens) || '|' ||
  (SELECT count(*) FROM audit_events
    WHERE action = 'authz.human_principal_required'
      AND result = 'denied'
      AND actor_type = 'api_token'
      AND error_code = 'HUMAN_PRINCIPAL_REQUIRED') || '|' ||
  (SELECT count(*) FROM audit_events
    WHERE action = 'security.user.password_reset'
      AND result = 'success');")"
[ "$db_state" = "1|1|1|1" ] || fail "persisted user/token/audit state was $db_state, expected 1|1|1|1"

audit_sensitive_fields="$(compose exec -T manager-db psql -U hexdns -d hexdns_manager -Atqc "
SELECT count(*) FROM audit_events
WHERE action = 'authz.human_principal_required'
  AND (COALESCE(before_value::text, '') ~ 'hexdns_(tok|sess)_[0-9a-f]{64}'
    OR COALESCE(after_value::text, '') ~ 'hexdns_(tok|sess)_[0-9a-f]{64}'
    OR COALESCE(error_message, '') ~ 'hexdns_(tok|sess)_[0-9a-f]{64}'
    OR COALESCE(before_value::text, '') LIKE '%B0038-%'
    OR COALESCE(after_value::text, '') LIKE '%B0038-%'
    OR COALESCE(error_message, '') LIKE '%B0038-%');")"
[ "$audit_sensitive_fields" = "0" ] || fail "denial audit retained credential or password material"

compose logs --no-color manager-api >"$MANAGER_LOG_FILE"
while IFS= read -r secret; do
  if rg -F --quiet -- "$secret" "$MANAGER_LOG_FILE"; then
    unset secret
    fail "Manager logs contain a QA credential or password"
  fi
done < <(python3 -c 'import json,sys; value=json.load(open(sys.argv[1], encoding="utf-8")); print(value["originalPassword"]); print(value["machinePassword"]); print(value["humanPassword"])' "$CREDENTIALS_FILE")
unset secret
if rg --quiet 'hexdns_(tok|sess)_[0-9a-f]{64}' "$MANAGER_LOG_FILE"; then
  fail "Manager logs contain a raw session or API credential"
fi

SOURCE_FINGERPRINT_AFTER="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/incremental_worktree_fingerprint.py --root .)"
[ "$SOURCE_FINGERPRINT_AFTER" = "$SOURCE_FINGERPRINT_BEFORE" ] || fail "source changed during QA"

compose down --volumes --remove-orphans --timeout 20
RESOURCES_STARTED=0
scripts/ci/verify-project-cleanup.sh "$PROJECT_NAME"

mkdir -p "$WORK_ROOT"
python3 - "$RESULT_FILE" "$EVIDENCE_PATH" "$RUN_ID" "$HEAD_FULL" "$SOURCE_FINGERPRINT_BEFORE" "$MANAGER_IMAGE_ID" "$POSTGRES_IMAGE_ID" "$QUALITY_IMAGE_ID" "$migration_count" "$db_state" <<'PY'
import json
import os
import sys
from datetime import datetime, timezone

(
    result_path,
    evidence_path,
    run_id,
    head,
    fingerprint,
    manager_image,
    postgres_image,
    quality_image,
    migrations,
    db_state,
) = sys.argv[1:]
with open(result_path, encoding="utf-8") as handle:
    result = json.load(handle)
users, tokens, denied, reset = (int(value) for value in db_state.split("|"))
evidence = {
    "schemaVersion": 1,
    "runId": run_id,
    "sourceHead": head,
    "sourceFingerprint": fingerprint,
    "managerImageId": manager_image,
    "postgresImageId": postgres_image,
    "qualityImageId": quality_image,
    "migrationCount": int(migrations),
    "persistedState": {
        "userCount": users,
        "tokenCount": tokens,
        "machineDenialAuditCount": denied,
        "successfulPasswordResetAuditCount": reset,
    },
    "result": result,
    "cleanup": True,
    "productionQualified": False,
    "cleanTargetQualified": False,
    "recordedAt": datetime.now(timezone.utc).isoformat(),
}
os.makedirs(os.path.dirname(evidence_path), exist_ok=True)
with open(evidence_path, "x", encoding="utf-8") as handle:
    json.dump(evidence, handle, sort_keys=True, separators=(",", ":"))
    handle.write("\n")
PY

evidence_sha="$(shasum -a 256 "$EVIDENCE_PATH" | awk '{print $1}')"
info "PASS run=$RUN_ID migrations=$migration_count state=$db_state evidence=$EVIDENCE_PATH sha256=$evidence_sha"
