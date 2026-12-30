#!/usr/bin/env bash
set -euo pipefail

umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$REPO_ROOT"

HEAD_SHORT="$(git rev-parse --short=8 HEAD)"
RUN_ID="zone-change-set-${HEAD_SHORT}-$(date +%s)-$$"
NETWORK="hexdns_${RUN_ID}"
POSTGRES_CONTAINER="hexdns-postgres-${RUN_ID}"
TEMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-zone-change-set-qa.XXXXXX")"
GO_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"
POSTGRES_IMAGE=""
STARTED=0

fail() {
  printf 'zone-change-set-qa: ERROR: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  local result=$?
  trap - EXIT HUP INT TERM
  if [ "$STARTED" -eq 1 ]; then
    docker rm -f "$POSTGRES_CONTAINER" >/dev/null 2>&1 || result=1
    docker network rm "$NETWORK" >/dev/null 2>&1 || result=1
  fi
  rm -rf -- "$TEMP_ROOT" || result=1
  exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

for tool in docker git seq; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool '$tool' is missing"
done
docker info >/dev/null 2>&1 || fail "Docker daemon is unavailable"

docker image inspect "$GO_IMAGE" >/dev/null 2>&1 || fail "required local image $GO_IMAGE is unavailable"
POSTGRES_IMAGE="$(scripts/quality/frontend-docker.sh postgres-image-id)" \
  || fail "repository-approved PostgreSQL fixture image is unavailable"

docker network create --internal "$NETWORK" >/dev/null
STARTED=1
docker run -d --name "$POSTGRES_CONTAINER" --network "$NETWORK" \
  --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,noexec,size=512m \
  -e POSTGRES_USER=hexdns -e POSTGRES_PASSWORD=hexdns-zone-change-set-qa-only \
  -e POSTGRES_DB=hexdns_manager \
  "$POSTGRES_IMAGE" >/dev/null

ready=0
for _attempt in $(seq 1 60); do
  if docker exec "$POSTGRES_CONTAINER" pg_isready -U hexdns -d hexdns_manager >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
[ "$ready" -eq 1 ] || fail "isolated PostgreSQL did not become ready"

docker run --rm \
  -v "$REPO_ROOT:/workspace:ro" -v "$TEMP_ROOT:/out" \
  -w /workspace/services/manager-api "$GO_IMAGE" \
  go test -c -o /out/store.test ./internal/store

docker run --rm --network "$NETWORK" \
  -e HEXDNS_POSTGRES_INTEGRATION_URL="postgresql://hexdns:hexdns-zone-change-set-qa-only@${POSTGRES_CONTAINER}:5432/hexdns_manager?sslmode=disable" \
  -e HEXDNS_MIGRATIONS_DIR=migrations \
  -v "$REPO_ROOT:/workspace:ro" -v "$TEMP_ROOT:/out:ro" \
  -w /workspace/services/manager-api "$GO_IMAGE" \
  /out/store.test -test.run '^(TestPostgresACMEDNS01ActivationRequiresVerifiedPendingIntent|TestPostgresZone(ChangeSetContract|ProviderMutationFenceContract))$' -test.v

docker rm -f "$POSTGRES_CONTAINER" >/dev/null
docker network rm "$NETWORK" >/dev/null
STARTED=0
printf 'zone-change-set-qa: PASS migration=031-to-current-populated-and-legacy-033-repair postgres=real change-set-concurrency=one-winner-one-stale provider-fence=one-winner-and-ambiguous-quarantine provider-idempotency=exact-success-read-only-replay provider-reconciliation=exact-readback-single-winner-idempotent-release acme-pending-activation=provider-verified-before-manager-active zone-delivery-fence=monotonic-node-bound-and-stale-commit-rejected metadata-precondition=stale-rejected change-set-ledger=append-only provider-ledger=dispatch-first-audited-delete-protected-state-machine reconciliation-ledger=append-only-and-required audit=redacted cleanup=zero-resources\n'
