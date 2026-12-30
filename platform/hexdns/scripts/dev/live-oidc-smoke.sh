#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"

readonly KEYCLOAK_IMAGE_REF="quay.io/keycloak/keycloak@sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0"
readonly KEYCLOAK_IMAGE_ID="sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0"
readonly EXPECTED_PLATFORM="linux/arm64"
readonly WORK_ROOT="$REPO_ROOT/.hexdns-airgap-work/live-oidc-evidence"

for tool in docker git python3 sha256sum stat; do
  command -v "$tool" >/dev/null 2>&1 || {
    printf 'live-oidc-smoke: ERROR: required tool %s is missing\n' "$tool" >&2
    exit 2
  }
done

for name in \
  HEXDNS_LIVE_OIDC_CLIENT_SECRET \
  HEXDNS_LIVE_OIDC_USER_PASSWORD \
  HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD \
  HEXDNS_LIVE_OIDC_DATABASE_PASSWORD \
  HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_PASSWORD \
  HEXDNS_LIVE_OIDC_MANAGER_PASSWORD \
  HEXDNS_LIVE_OIDC_SESSION_KEYRING \
  HEXDNS_LIVE_OIDC_RATE_LIMIT_HASH_KEYRING; do
  [ -z "${!name:-}" ] || {
    printf 'live-oidc-smoke: ERROR: ambient %s is forbidden\n' "$name" >&2
    exit 2
  }
done

SOURCE_COMMIT=$(git rev-parse HEAD)
SOURCE_FINGERPRINT=$(PYTHONDONTWRITEBYTECODE=1 python3 \
  scripts/quality/incremental_worktree_fingerprint.py --root .)
QUALITY_IMAGE_ID=$(scripts/quality/frontend-docker.sh image-id)
MANAGER_IMAGE_ID=$(scripts/quality/frontend-docker.sh manager-image-id)
POSTGRES_IMAGE_ID=$(scripts/quality/frontend-docker.sh postgres-image-id)

case "$SOURCE_COMMIT" in
  *[!0-9a-f]*|'') printf '%s\n' 'live-oidc-smoke: ERROR: source commit is invalid' >&2; exit 2 ;;
esac
case "$SOURCE_FINGERPRINT" in
  *[!0-9a-f]*|'') printf '%s\n' 'live-oidc-smoke: ERROR: source fingerprint is invalid' >&2; exit 2 ;;
esac
for image_id in "$QUALITY_IMAGE_ID" "$MANAGER_IMAGE_ID" "$POSTGRES_IMAGE_ID"; do
case "$image_id" in
  sha256:[0-9a-f][0-9a-f]*) ;;
  *) printf '%s\n' 'live-oidc-smoke: ERROR: a fixture image ID is invalid' >&2; exit 2 ;;
esac
done
[ "${#SOURCE_COMMIT}" -eq 40 ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: source commit length is invalid' >&2
  exit 2
}
[ "${#SOURCE_FINGERPRINT}" -eq 64 ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: source fingerprint length is invalid' >&2
  exit 2
}
for image_id in "$QUALITY_IMAGE_ID" "$MANAGER_IMAGE_ID" "$POSTGRES_IMAGE_ID"; do
  [ "${#image_id}" -eq 71 ] || {
    printf '%s\n' 'live-oidc-smoke: ERROR: fixture image ID length is invalid' >&2
    exit 2
  }
done

actual_keycloak_id=$(docker image inspect --format '{{.Id}}' "$KEYCLOAK_IMAGE_REF" 2>/dev/null) || {
  printf '%s\n' 'live-oidc-smoke: ERROR: pinned Keycloak image is absent; acquire it explicitly before entering the air gap' >&2
  exit 2
}
[ "$actual_keycloak_id" = "$KEYCLOAK_IMAGE_ID" ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: Keycloak image ID does not match the pinned digest' >&2
  exit 2
}
keycloak_platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$KEYCLOAK_IMAGE_REF")
quality_platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$QUALITY_IMAGE_ID")
manager_platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$MANAGER_IMAGE_ID")
postgres_platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$POSTGRES_IMAGE_ID")
[ "$keycloak_platform" = "$EXPECTED_PLATFORM" ] \
  && [ "$quality_platform" = "$EXPECTED_PLATFORM" ] \
  && [ "$manager_platform" = "$EXPECTED_PLATFORM" ] \
  && [ "$postgres_platform" = "$EXPECTED_PLATFORM" ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: live OIDC images must be linux/arm64' >&2
  exit 2
}

RUN_ID="${HEXDNS_LIVE_OIDC_RUN_ID:-b0008-live-oidc-${SOURCE_COMMIT:0:8}-$$}"
case "$RUN_ID" in
  *[!a-z0-9_.-]*|'') printf '%s\n' 'live-oidc-smoke: ERROR: run ID is invalid' >&2; exit 2 ;;
esac
[ "${#RUN_ID}" -le 63 ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: run ID is too long' >&2
  exit 2
}

readonly RESOURCE_LABEL="com.hexdns.live-oidc.run=$RUN_ID"
readonly NETWORK_NAME="hexdns-live-oidc-$RUN_ID"
readonly KEYCLOAK_TLS_VOLUME="hexdns-live-oidc-keycloak-tls-$RUN_ID"
readonly BFF_TLS_VOLUME="hexdns-live-oidc-bff-tls-$RUN_ID"
readonly MANAGER_TLS_VOLUME="hexdns-live-oidc-manager-tls-$RUN_ID"
readonly BFF_MANAGER_TLS_VOLUME="hexdns-live-oidc-bff-manager-tls-$RUN_ID"
readonly DATA_VOLUME="hexdns-live-oidc-data-$RUN_ID"
readonly MANAGER_DATABASE_VOLUME="hexdns-live-oidc-manager-db-$RUN_ID"
readonly ARTIFACT_VOLUME="hexdns-live-oidc-artifacts-$RUN_ID"
readonly MANAGER_DB_NAME="hexdns-live-oidc-manager-db-$RUN_ID"
readonly MANAGER_MIGRATE_NAME="hexdns-live-oidc-manager-migrate-$RUN_ID"
readonly MANAGER_NAME="hexdns-live-oidc-manager-$RUN_ID"
readonly MANAGER_SETUP_NAME="hexdns-live-oidc-manager-setup-$RUN_ID"
readonly KEYCLOAK_NAME="hexdns-live-oidc-keycloak-$RUN_ID"
readonly BFF_NAME="hexdns-live-oidc-bff-$RUN_ID"
readonly RUNNER_NAME="hexdns-live-oidc-runner-$RUN_ID"
readonly KEYCLOAK_RUNTIME_IMAGE_REF="hexdns/live-oidc-keycloak:$RUN_ID"
readonly EVIDENCE_PATH="$WORK_ROOT/$RUN_ID.json"
EVIDENCE_TMP="$WORK_ROOT/.$RUN_ID.json.tmp.$$"
KEYCLOAK_RUNTIME_IMAGE_ID=""

NETWORK_OWNED=false
KEYCLOAK_TLS_VOLUME_OWNED=false
BFF_TLS_VOLUME_OWNED=false
MANAGER_TLS_VOLUME_OWNED=false
BFF_MANAGER_TLS_VOLUME_OWNED=false
DATA_VOLUME_OWNED=false
MANAGER_DATABASE_VOLUME_OWNED=false
ARTIFACT_VOLUME_OWNED=false
MANAGER_DB_OWNED=false
MANAGER_MIGRATE_OWNED=false
MANAGER_OWNED=false
MANAGER_SETUP_OWNED=false
KEYCLOAK_OWNED=false
BFF_OWNED=false
RUNNER_OWNED=false
KEYCLOAK_RUNTIME_IMAGE_OWNED=false

container_is_owned() {
  local name=$1
  [ "$(docker inspect --format '{{index .Config.Labels "com.hexdns.live-oidc.run"}}' "$name" 2>/dev/null)" = "$RUN_ID" ]
}

volume_is_owned() {
  local name=$1
  [ "$(docker volume inspect --format '{{index .Labels "com.hexdns.live-oidc.run"}}' "$name" 2>/dev/null)" = "$RUN_ID" ]
}

network_is_owned() {
  [ "$(docker network inspect --format '{{index .Labels "com.hexdns.live-oidc.run"}}' "$NETWORK_NAME" 2>/dev/null)" = "$RUN_ID" ]
}

image_is_owned() {
  [ "$(docker image inspect --format '{{index .Config.Labels "com.hexdns.live-oidc.run"}}' "$KEYCLOAK_RUNTIME_IMAGE_REF" 2>/dev/null)" = "$RUN_ID" ] \
    && [ "$(docker image inspect --format '{{index .Config.Labels "com.hexdns.live-oidc.source-fingerprint"}}' "$KEYCLOAK_RUNTIME_IMAGE_REF" 2>/dev/null)" = "$SOURCE_FINGERPRINT" ]
}

cleanup() {
  (
    set +e
    unset HEXDNS_LIVE_OIDC_USER_PASSWORD HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD \
      HEXDNS_LIVE_OIDC_CLIENT_SECRET \
      HEXDNS_LIVE_OIDC_DATABASE_PASSWORD HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_PASSWORD \
      HEXDNS_LIVE_OIDC_MANAGER_PASSWORD HEXDNS_LIVE_OIDC_SESSION_KEYRING \
      HEXDNS_LIVE_OIDC_RATE_LIMIT_HASH_KEYRING KC_HTTPS_KEY_STORE_PASSWORD
    if [ "$RUNNER_OWNED" = true ] && container_is_owned "$RUNNER_NAME"; then
      docker rm -f "$RUNNER_NAME" >/dev/null 2>&1
    fi
    if [ "$BFF_OWNED" = true ] && container_is_owned "$BFF_NAME"; then
      docker rm -f "$BFF_NAME" >/dev/null 2>&1
    fi
    if [ "$MANAGER_SETUP_OWNED" = true ] && container_is_owned "$MANAGER_SETUP_NAME"; then
      docker rm -f "$MANAGER_SETUP_NAME" >/dev/null 2>&1
    fi
    if [ "$MANAGER_OWNED" = true ] && container_is_owned "$MANAGER_NAME"; then
      docker rm -f "$MANAGER_NAME" >/dev/null 2>&1
    fi
    if [ "$MANAGER_MIGRATE_OWNED" = true ] && container_is_owned "$MANAGER_MIGRATE_NAME"; then
      docker rm -f "$MANAGER_MIGRATE_NAME" >/dev/null 2>&1
    fi
    if [ "$KEYCLOAK_OWNED" = true ] && container_is_owned "$KEYCLOAK_NAME"; then
      docker rm -f "$KEYCLOAK_NAME" >/dev/null 2>&1
    fi
    if [ "$MANAGER_DB_OWNED" = true ] && container_is_owned "$MANAGER_DB_NAME"; then
      docker rm -f "$MANAGER_DB_NAME" >/dev/null 2>&1
    fi
    if [ "$KEYCLOAK_RUNTIME_IMAGE_OWNED" = true ] && image_is_owned; then
      docker image rm "$KEYCLOAK_RUNTIME_IMAGE_REF" >/dev/null 2>&1
    fi
    if [ "$ARTIFACT_VOLUME_OWNED" = true ] && volume_is_owned "$ARTIFACT_VOLUME"; then
      docker volume rm "$ARTIFACT_VOLUME" >/dev/null 2>&1
    fi
    if [ "$DATA_VOLUME_OWNED" = true ] && volume_is_owned "$DATA_VOLUME"; then
      docker volume rm "$DATA_VOLUME" >/dev/null 2>&1
    fi
    if [ "$MANAGER_DATABASE_VOLUME_OWNED" = true ] && volume_is_owned "$MANAGER_DATABASE_VOLUME"; then
      docker volume rm "$MANAGER_DATABASE_VOLUME" >/dev/null 2>&1
    fi
    if [ "$BFF_TLS_VOLUME_OWNED" = true ] && volume_is_owned "$BFF_TLS_VOLUME"; then
      docker volume rm "$BFF_TLS_VOLUME" >/dev/null 2>&1
    fi
    if [ "$MANAGER_TLS_VOLUME_OWNED" = true ] && volume_is_owned "$MANAGER_TLS_VOLUME"; then
      docker volume rm "$MANAGER_TLS_VOLUME" >/dev/null 2>&1
    fi
    if [ "$BFF_MANAGER_TLS_VOLUME_OWNED" = true ] && volume_is_owned "$BFF_MANAGER_TLS_VOLUME"; then
      docker volume rm "$BFF_MANAGER_TLS_VOLUME" >/dev/null 2>&1
    fi
    if [ "$KEYCLOAK_TLS_VOLUME_OWNED" = true ] && volume_is_owned "$KEYCLOAK_TLS_VOLUME"; then
      docker volume rm "$KEYCLOAK_TLS_VOLUME" >/dev/null 2>&1
    fi
    if [ "$NETWORK_OWNED" = true ] && network_is_owned; then
      docker network rm "$NETWORK_NAME" >/dev/null 2>&1
    fi
    [ -z "$EVIDENCE_TMP" ] || rm -f -- "$EVIDENCE_TMP"
  )
}

verify_cleanup() {
  local leftovers
  leftovers=$(docker ps -aq --filter "label=$RESOURCE_LABEL")
  [ -z "$leftovers" ] || return 1
  leftovers=$(docker volume ls -q --filter "label=$RESOURCE_LABEL")
  [ -z "$leftovers" ] || return 1
  leftovers=$(docker network ls -q --filter "label=$RESOURCE_LABEL")
  [ -z "$leftovers" ] || return 1
  ! docker image inspect "$KEYCLOAK_RUNTIME_IMAGE_REF" >/dev/null 2>&1 || return 1
}

trap cleanup EXIT HUP INT TERM

mkdir -p "$WORK_ROOT"
[ -d "$WORK_ROOT" ] && [ ! -L "$WORK_ROOT" ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: evidence directory is invalid' >&2
  exit 2
}
chmod 0700 "$WORK_ROOT"
[ ! -e "$EVIDENCE_PATH" ] && [ ! -L "$EVIDENCE_PATH" ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: evidence path already exists' >&2
  exit 2
}
[ -f hexdns-console/e2e/live-oidc/Keycloak.Dockerfile ] \
  && [ ! -L hexdns-console/e2e/live-oidc/Keycloak.Dockerfile ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: Keycloak runtime Dockerfile is invalid' >&2
  exit 2
}
if docker image inspect "$KEYCLOAK_RUNTIME_IMAGE_REF" >/dev/null 2>&1; then
  printf '%s\n' 'live-oidc-smoke: ERROR: run-owned Keycloak runtime image already exists' >&2
  exit 2
fi

KEYCLOAK_RUNTIME_IMAGE_OWNED=true
docker build --network=none --pull=false \
  --provenance=false \
  --sbom=false \
  --build-arg "HEXDNS_SOURCE_FINGERPRINT=$SOURCE_FINGERPRINT" \
  --build-arg "HEXDNS_LIVE_OIDC_RUN_ID=$RUN_ID" \
  --file hexdns-console/e2e/live-oidc/Keycloak.Dockerfile \
  --tag "$KEYCLOAK_RUNTIME_IMAGE_REF" \
  hexdns-console/e2e/live-oidc >/dev/null
KEYCLOAK_RUNTIME_IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$KEYCLOAK_RUNTIME_IMAGE_REF")
case "$KEYCLOAK_RUNTIME_IMAGE_ID" in
  sha256:[0-9a-f][0-9a-f]*) ;;
  *) printf '%s\n' 'live-oidc-smoke: ERROR: Keycloak runtime image ID is invalid' >&2; exit 2 ;;
esac
[ "${#KEYCLOAK_RUNTIME_IMAGE_ID}" -eq 71 ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: Keycloak runtime image ID length is invalid' >&2
  exit 2
}
[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$KEYCLOAK_RUNTIME_IMAGE_REF")" = "$EXPECTED_PLATFORM" ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: Keycloak runtime image platform is invalid' >&2
  exit 2
}
image_is_owned || {
  printf '%s\n' 'live-oidc-smoke: ERROR: Keycloak runtime image ownership labels are invalid' >&2
  exit 2
}
[ "$(docker image inspect --format '{{index .Config.Labels "com.hexdns.live-oidc.base-image-id"}}' "$KEYCLOAK_RUNTIME_IMAGE_REF")" = "$KEYCLOAK_IMAGE_ID" ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: Keycloak runtime base-image label is invalid' >&2
  exit 2
}

for resource in \
  "$NETWORK_NAME" \
  "$KEYCLOAK_TLS_VOLUME" \
  "$BFF_TLS_VOLUME" \
  "$MANAGER_TLS_VOLUME" \
  "$BFF_MANAGER_TLS_VOLUME" \
  "$DATA_VOLUME" \
  "$MANAGER_DATABASE_VOLUME" \
  "$ARTIFACT_VOLUME" \
  "$MANAGER_DB_NAME" \
  "$MANAGER_MIGRATE_NAME" \
  "$MANAGER_NAME" \
  "$MANAGER_SETUP_NAME" \
  "$KEYCLOAK_NAME" \
  "$BFF_NAME" \
  "$RUNNER_NAME"; do
  if docker inspect "$resource" >/dev/null 2>&1 \
    || docker volume inspect "$resource" >/dev/null 2>&1 \
    || docker network inspect "$resource" >/dev/null 2>&1; then
    printf '%s\n' 'live-oidc-smoke: ERROR: a run-owned resource name already exists' >&2
    exit 2
  fi
done

docker network create --internal --label "$RESOURCE_LABEL" "$NETWORK_NAME" >/dev/null
NETWORK_OWNED=true
docker volume create --label "$RESOURCE_LABEL" "$KEYCLOAK_TLS_VOLUME" >/dev/null
KEYCLOAK_TLS_VOLUME_OWNED=true
docker volume create --label "$RESOURCE_LABEL" "$BFF_TLS_VOLUME" >/dev/null
BFF_TLS_VOLUME_OWNED=true
docker volume create --label "$RESOURCE_LABEL" "$MANAGER_TLS_VOLUME" >/dev/null
MANAGER_TLS_VOLUME_OWNED=true
docker volume create --label "$RESOURCE_LABEL" "$BFF_MANAGER_TLS_VOLUME" >/dev/null
BFF_MANAGER_TLS_VOLUME_OWNED=true
docker volume create --label "$RESOURCE_LABEL" "$DATA_VOLUME" >/dev/null
DATA_VOLUME_OWNED=true
docker volume create --label "$RESOURCE_LABEL" "$MANAGER_DATABASE_VOLUME" >/dev/null
MANAGER_DATABASE_VOLUME_OWNED=true
docker volume create --label "$RESOURCE_LABEL" "$ARTIFACT_VOLUME" >/dev/null
ARTIFACT_VOLUME_OWNED=true

HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
HEXDNS_LIVE_OIDC_CLIENT_SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
HEXDNS_LIVE_OIDC_USER_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
HEXDNS_LIVE_OIDC_DATABASE_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
HEXDNS_LIVE_OIDC_MANAGER_PASSWORD=$(python3 -c 'import secrets; print("Aa1!" + secrets.token_urlsafe(48))')
HEXDNS_LIVE_OIDC_SESSION_KEYRING=$(python3 -c 'import base64,json,secrets; print(json.dumps({"activeKeyId":"live-current","keys":{"live-current":base64.b64encode(secrets.token_bytes(32)).decode("ascii")}},separators=(",",":")))')
HEXDNS_LIVE_OIDC_RATE_LIMIT_HASH_KEYRING=$(python3 -c 'import base64,json,secrets; print(json.dumps({"activeKeyId":"live-current","keys":{"live-current":base64.b64encode(secrets.token_bytes(32)).decode("ascii")}},separators=(",",":")))')
KC_HTTPS_KEY_STORE_PASSWORD=$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD
export HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD HEXDNS_LIVE_OIDC_USER_PASSWORD \
  HEXDNS_LIVE_OIDC_CLIENT_SECRET \
  HEXDNS_LIVE_OIDC_DATABASE_PASSWORD HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_PASSWORD \
  HEXDNS_LIVE_OIDC_MANAGER_PASSWORD HEXDNS_LIVE_OIDC_SESSION_KEYRING \
  HEXDNS_LIVE_OIDC_RATE_LIMIT_HASH_KEYRING KC_HTTPS_KEY_STORE_PASSWORD

docker run --rm \
  --network none \
  --read-only \
  --user 1000:0 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 128 \
  --memory 512m \
  --cpus 1 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=0700,uid=1000,gid=0 \
  --env HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD \
  --env HEXDNS_LIVE_OIDC_TLS_ROLE=keycloak \
  --env HEXDNS_LIVE_OIDC_TLS_DIRECTORY=/opt/keycloak/data \
  --mount "type=volume,src=$KEYCLOAK_TLS_VOLUME,dst=/opt/keycloak/data" \
  --mount "type=bind,src=$REPO_ROOT/hexdns-console/e2e/live-oidc/init-tls.sh,dst=/run/hexdns/init-tls.sh,readonly" \
  --entrypoint /run/hexdns/init-tls.sh \
  "$KEYCLOAK_IMAGE_REF"

docker run --rm \
  --network none \
  --read-only \
  --user 10001:10001 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 128 \
  --memory 256m \
  --cpus 1 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=0700,uid=10001,gid=10001 \
  --env HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD \
  --env HEXDNS_LIVE_OIDC_TLS_ROLE=bff \
  --env HEXDNS_LIVE_OIDC_TLS_DIRECTORY=/artifacts \
  --mount "type=volume,src=$BFF_TLS_VOLUME,dst=/artifacts" \
  --mount "type=bind,src=$REPO_ROOT/hexdns-console/e2e/live-oidc/init-tls.sh,dst=/run/hexdns/init-tls.sh,readonly" \
  --entrypoint /run/hexdns/init-tls.sh \
  "$QUALITY_IMAGE_ID"

docker run --rm \
  --network none \
  --read-only \
  --user 10001:10001 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 32 \
  --memory 64m \
  --cpus 1 \
  --mount "type=volume,src=$BFF_MANAGER_TLS_VOLUME,dst=/artifacts" \
  --entrypoint /bin/sh \
  "$QUALITY_IMAGE_ID" -euc 'test -d /artifacts && test -w /artifacts'

docker run --rm \
  --network none \
  --read-only \
  --user 10001:10001 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 128 \
  --memory 256m \
  --cpus 1 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=0700,uid=10001,gid=10001 \
  --env HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD \
  --env HEXDNS_LIVE_OIDC_TLS_ROLE=manager \
  --env HEXDNS_LIVE_OIDC_TLS_DIRECTORY=/artifacts \
  --env HEXDNS_LIVE_OIDC_MANAGER_CLIENT_TLS_DIRECTORY=/client-artifacts \
  --mount "type=volume,src=$MANAGER_TLS_VOLUME,dst=/artifacts" \
  --mount "type=volume,src=$BFF_MANAGER_TLS_VOLUME,dst=/client-artifacts" \
  --mount "type=bind,src=$REPO_ROOT/hexdns-console/e2e/live-oidc/init-tls.sh,dst=/run/hexdns/init-tls.sh,readonly" \
  --entrypoint /run/hexdns/init-tls.sh \
  "$QUALITY_IMAGE_ID"

docker run --rm \
  --network none \
  --read-only \
  --user 10001:10001 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 64 \
  --memory 128m \
  --cpus 1 \
  --env HEXDNS_LIVE_OIDC_CLIENT_SECRET \
  --mount "type=volume,src=$KEYCLOAK_TLS_VOLUME,dst=/keycloak-tls,readonly" \
  --mount "type=volume,src=$BFF_TLS_VOLUME,dst=/artifacts" \
  --entrypoint /bin/sh \
  "$QUALITY_IMAGE_ID" -euc \
  'test -f /keycloak-tls/ca.crt && test ! -L /keycloak-tls/ca.crt; install -m 0444 /keycloak-tls/ca.crt /artifacts/ca.crt; umask 077; printf %s "$HEXDNS_LIVE_OIDC_CLIENT_SECRET" > /artifacts/oidc-client-secret; chmod 0400 /artifacts/oidc-client-secret'

docker run --rm \
  --network none \
  --read-only \
  --user 1000:0 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 64 \
  --memory 128m \
  --cpus 1 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m,mode=0700 \
  --mount "type=volume,src=$DATA_VOLUME,dst=/opt/keycloak/data" \
  --entrypoint /bin/bash \
  "$KEYCLOAK_IMAGE_REF" -euc \
  'mkdir -p /opt/keycloak/data/import; chmod 0700 /opt/keycloak/data /opt/keycloak/data/import'

docker create \
  --name "$MANAGER_DB_NAME" \
  --label "$RESOURCE_LABEL" \
  --network "$NETWORK_NAME" \
  --network-alias manager-db \
  --security-opt no-new-privileges:true \
  --pids-limit 256 \
  --memory 768m \
  --cpus 1 \
  --env POSTGRES_USER=hexdns \
  --env "POSTGRES_PASSWORD=$HEXDNS_LIVE_OIDC_DATABASE_PASSWORD" \
  --env POSTGRES_DB=hexdns_manager \
  --mount "type=volume,src=$MANAGER_DATABASE_VOLUME,dst=/var/lib/postgresql/data" \
  "$POSTGRES_IMAGE_ID" >/dev/null
MANAGER_DB_OWNED=true
docker start "$MANAGER_DB_NAME" >/dev/null

manager_db_ready=false
for _ in $(seq 1 60); do
  if docker exec "$MANAGER_DB_NAME" pg_isready -U hexdns -d hexdns_manager >/dev/null 2>&1; then
    manager_db_ready=true
    break
  fi
  sleep 1
done
[ "$manager_db_ready" = true ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: PostgreSQL did not become ready' >&2
  exit 1
}

docker create \
  --name "$MANAGER_MIGRATE_NAME" \
  --label "$RESOURCE_LABEL" \
  --network "$NETWORK_NAME" \
  --read-only \
  --user 65532:65532 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 64 \
  --memory 256m \
  --cpus 1 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=32m,mode=0700,uid=65532,gid=65532 \
  --env "HEXDNS_DATABASE_URL=postgresql://hexdns:$HEXDNS_LIVE_OIDC_DATABASE_PASSWORD@manager-db:5432/hexdns_manager?sslmode=disable" \
  --env HEXDNS_DNS_PROVIDER=mock \
  "$MANAGER_IMAGE_ID" migrate >/dev/null
MANAGER_MIGRATE_OWNED=true
docker start -a "$MANAGER_MIGRATE_NAME"

docker create \
  --name "$KEYCLOAK_NAME" \
  --label "$RESOURCE_LABEL" \
  --network "$NETWORK_NAME" \
  --network-alias keycloak \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 512 \
  --memory 1536m \
  --cpus 2 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m,mode=0700,uid=1000,gid=0 \
  --env HEXDNS_LIVE_OIDC_CLIENT_SECRET \
  --env HEXDNS_LIVE_OIDC_USER_PASSWORD \
  --env KC_DB=dev-file \
  --env KC_HOSTNAME=https://keycloak:8443 \
  --env KC_HTTP_ENABLED=false \
  --env KC_HTTPS_KEY_STORE_FILE=/tls/keycloak.p12 \
  --env KC_HTTPS_KEY_STORE_PASSWORD \
  --mount "type=volume,src=$DATA_VOLUME,dst=/opt/keycloak/data" \
  --mount "type=volume,src=$KEYCLOAK_TLS_VOLUME,dst=/tls,readonly" \
  --mount "type=bind,src=$REPO_ROOT/hexdns-console/e2e/live-oidc/hexdns-live-realm.json,dst=/opt/keycloak/data/import/hexdns-live-realm.json,readonly" \
  "$KEYCLOAK_RUNTIME_IMAGE_ID" start --optimized --import-realm >/dev/null
KEYCLOAK_OWNED=true

docker create \
  --name "$MANAGER_NAME" \
  --label "$RESOURCE_LABEL" \
  --network "$NETWORK_NAME" \
  --network-alias manager \
  --read-only \
  --user 10001:10001 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 128 \
  --memory 512m \
  --cpus 1 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=96m,mode=0700,uid=10001,gid=10001 \
  --env HEXDNS_TLS_ENABLED=true \
  --env HEXDNS_TLS_ADDR=:8443 \
  --env HEXDNS_TLS_CERT_FILE=/manager-tls/manager.crt \
  --env HEXDNS_TLS_KEY_FILE=/manager-tls/manager.key \
  --env HEXDNS_TLS_CLIENT_CA_FILE=/manager-tls/manager-ca.crt \
  --env HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT=true \
  --env "HEXDNS_DATABASE_URL=postgresql://hexdns:$HEXDNS_LIVE_OIDC_DATABASE_PASSWORD@manager-db:5432/hexdns_manager?sslmode=disable" \
  --env HEXDNS_DNS_PROVIDER=mock \
  --env HEXDNS_IDENTITY_PROVIDER=oidc \
  --env HEXDNS_OIDC_ENABLED=true \
  --env HEXDNS_OIDC_ISSUER_URL=https://keycloak:8443/realms/hexdns-live \
  --env HEXDNS_OIDC_AUDIENCE=hexdns-manager \
  --env HEXDNS_OIDC_AUTHORIZED_PARTY=hexdns-console \
  --env HEXDNS_OIDC_JWKS_URL=https://keycloak:8443/realms/hexdns-live/protocol/openid-connect/certs \
  --env HEXDNS_OIDC_CA_FILE=/oidc-tls/ca.crt \
  --env HEXDNS_OIDC_ALLOW_INSECURE_HTTP=false \
  --env HEXDNS_OIDC_REQUIRED_ACR_VALUES=1 \
  --env HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS=120 \
  --env HEXDNS_ENABLE_ZONE_CHANGE_SETS=false \
  --env HEXDNS_ENABLE_RESTORE=false \
  --env HEXDNS_BACKUP_DIR=/tmp/hexdns-backups \
  --env HEXDNS_SUPPORT_BUNDLE_DIR=/tmp/hexdns-support \
  --env HEXDNS_AUDIT_ANCHOR_DIR=/tmp/hexdns-audit-anchors \
  --env HEXDNS_LOG_REDACT_SECRETS=true \
  --mount "type=volume,src=$KEYCLOAK_TLS_VOLUME,dst=/oidc-tls,readonly" \
  --mount "type=volume,src=$MANAGER_TLS_VOLUME,dst=/manager-tls,readonly" \
  "$MANAGER_IMAGE_ID" >/dev/null
MANAGER_OWNED=true

docker create \
  --name "$MANAGER_SETUP_NAME" \
  --label "$RESOURCE_LABEL" \
  --network "$NETWORK_NAME" \
  --read-only \
  --user 10001:10001 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 64 \
  --memory 256m \
  --cpus 1 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=32m,mode=0700,uid=10001,gid=10001 \
  --env "HEXDNS_LIVE_OIDC_ADMIN_DATABASE_URL=postgresql://hexdns:$HEXDNS_LIVE_OIDC_DATABASE_PASSWORD@manager-db:5432/hexdns_manager" \
  --env "HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_URL=postgresql://hexdns_bff_live:$HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_PASSWORD@manager-db:5432/hexdns_manager" \
  --env HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_PASSWORD \
  --env HEXDNS_LIVE_OIDC_MANAGER_PASSWORD \
  --env HEXDNS_LIVE_OIDC_SESSION_KEYRING \
  --env HEXDNS_LIVE_OIDC_MANAGER_TLS_DIRECTORY=/manager-tls \
  --mount "type=volume,src=$BFF_MANAGER_TLS_VOLUME,dst=/manager-tls,readonly" \
  --mount "type=volume,src=$ARTIFACT_VOLUME,dst=/artifacts" \
  --entrypoint node \
  "$QUALITY_IMAGE_ID" e2e/live-oidc/setup.mjs >/dev/null
MANAGER_SETUP_OWNED=true

docker create \
  --name "$BFF_NAME" \
  --label "$RESOURCE_LABEL" \
  --network "$NETWORK_NAME" \
  --network-alias bff \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 128 \
  --memory 512m \
  --cpus 1 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=0700,uid=10001,gid=10001 \
  --env HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD \
  --env HEXDNS_LIVE_OIDC_CLIENT_SECRET_FILE=/tls/oidc-client-secret \
  --env HEXDNS_LIVE_OIDC_TLS_DIRECTORY=/tls \
  --env HEXDNS_LIVE_OIDC_MANAGER_TLS_DIRECTORY=/manager-tls \
  --env "HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_URL=postgresql://hexdns_bff_live:$HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_PASSWORD@manager-db:5432/hexdns_manager" \
  --env HEXDNS_LIVE_OIDC_SESSION_KEYRING \
  --env HEXDNS_LIVE_OIDC_RATE_LIMIT_HASH_KEYRING \
  --mount "type=volume,src=$BFF_TLS_VOLUME,dst=/tls,readonly" \
  --mount "type=volume,src=$BFF_MANAGER_TLS_VOLUME,dst=/manager-tls,readonly" \
  --entrypoint node \
  "$QUALITY_IMAGE_ID" e2e/live-oidc/server.mjs >/dev/null
BFF_OWNED=true

docker create \
  --name "$RUNNER_NAME" \
  --label "$RESOURCE_LABEL" \
  --network "$NETWORK_NAME" \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 512 \
  --memory 1536m \
  --cpus 2 \
  --shm-size 1g \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m,mode=0700,uid=10001,gid=10001 \
  --env HEXDNS_LIVE_OIDC_USER_PASSWORD \
  --env HEXDNS_LIVE_OIDC_USERNAME=qa-operator \
  --env "HEXDNS_LIVE_OIDC_SOURCE_COMMIT=$SOURCE_COMMIT" \
  --env "HEXDNS_LIVE_OIDC_SOURCE_FINGERPRINT=$SOURCE_FINGERPRINT" \
  --env "HEXDNS_LIVE_OIDC_QUALITY_IMAGE_ID=$QUALITY_IMAGE_ID" \
  --env "HEXDNS_LIVE_OIDC_MANAGER_IMAGE_ID=$MANAGER_IMAGE_ID" \
  --env "HEXDNS_LIVE_OIDC_POSTGRES_IMAGE_ID=$POSTGRES_IMAGE_ID" \
  --env "HEXDNS_LIVE_OIDC_KEYCLOAK_IMAGE_ID=$KEYCLOAK_IMAGE_ID" \
  --env "HEXDNS_LIVE_OIDC_KEYCLOAK_RUNTIME_IMAGE_ID=$KEYCLOAK_RUNTIME_IMAGE_ID" \
  --mount "type=volume,src=$ARTIFACT_VOLUME,dst=/artifacts" \
  --entrypoint node \
  "$QUALITY_IMAGE_ID" e2e/live-oidc/lifecycle.mjs >/dev/null
RUNNER_OWNED=true

docker start "$KEYCLOAK_NAME" >/dev/null
docker start "$MANAGER_NAME" >/dev/null
if ! docker start -a "$MANAGER_SETUP_NAME"; then
  printf '%s\n' 'live-oidc-smoke: ERROR: Manager/PostgreSQL OIDC setup failed' >&2
  docker logs --tail 120 "$MANAGER_NAME" >&2 || true
  docker logs --tail 120 "$KEYCLOAK_NAME" >&2 || true
  docker logs --tail 120 "$MANAGER_DB_NAME" >&2 || true
  exit 1
fi
docker start "$BFF_NAME" >/dev/null

if ! python3 - "$RUNNER_NAME" <<'PY'
import subprocess
import sys

name = sys.argv[1]
try:
    result = subprocess.run(["docker", "start", "-a", name], timeout=180, check=False)
except subprocess.TimeoutExpired:
    subprocess.run(["docker", "kill", name], check=False, stdout=subprocess.DEVNULL)
    raise SystemExit(124)
raise SystemExit(result.returncode)
PY
then
  printf '%s\n' 'live-oidc-smoke: ERROR: live provider lifecycle failed' >&2
  docker logs --tail 80 "$BFF_NAME" >&2 || true
  docker logs --tail 120 "$MANAGER_NAME" >&2 || true
  docker logs --tail 120 "$KEYCLOAK_NAME" >&2 || true
  exit 1
fi

docker cp "$RUNNER_NAME:/artifacts/live-oidc-result.json" "$EVIDENCE_TMP" >/dev/null
chmod 0600 "$EVIDENCE_TMP"
PYTHONDONTWRITEBYTECODE=1 python3 - \
  "$EVIDENCE_TMP" \
  "$SOURCE_COMMIT" \
  "$SOURCE_FINGERPRINT" \
  "$QUALITY_IMAGE_ID" \
  "$MANAGER_IMAGE_ID" \
  "$POSTGRES_IMAGE_ID" \
  "$KEYCLOAK_IMAGE_ID" \
  "$KEYCLOAK_RUNTIME_IMAGE_ID" <<'PY'
import json
import os
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
value = json.loads(path.read_text(encoding="utf-8"))
assert value["schemaVersion"] == "hexdns.live-oidc-qa/v7"
assert value["status"] == "pass"
assert value["sourceCommit"] == sys.argv[2]
assert value["sourceFingerprint"] == sys.argv[3]
assert value["qualityImageId"] == sys.argv[4]
assert value["managerImageId"] == sys.argv[5]
assert value["postgresImageId"] == sys.argv[6]
assert value["keycloakImageId"] == sys.argv[7]
assert value["keycloakRuntimeImageId"] == sys.argv[8]
assert value["provider"]["authorizationCode"] is True
assert value["provider"]["confidentialClient"] is True
assert value["provider"]["pkceS256"] is True
assert value["provider"]["discoveryAndJwks"] is True
assert value["provider"]["refreshCalls"] >= 1
assert value["provider"]["authenticationAssuranceEnforced"] is True
assert value["provider"]["accessTokenChanged"] is True
assert value["provider"]["actionStepUp"]["staleMutationDenied"] is True
assert value["provider"]["actionStepUp"]["deniedMutationForwarded"] is False
assert value["provider"]["actionStepUp"]["sameIdentity"] is True
assert isinstance(value["provider"]["actionStepUp"]["providerUsernamePrompted"], bool)
assert value["provider"]["actionStepUp"]["deliberateRetryForwarded"] is True
assert value["provider"]["actionStepUp"]["replacementRefreshTokenAccepted"] is True
assert value["provider"]["cleanupCalls"] >= 1
assert value["provider"]["refreshTokenRejected"] is True
assert value["manager"]["oidcAuthorized"] is True
assert value["manager"]["authenticationAssuranceEnforced"] is True
assert value["manager"]["requests"] >= 2
assert value["manager"]["tlsValidated"] is True
assert value["manager"]["mutualTlsRequired"] is True
assert value["postgres"] == {
    "storeReady": True,
    "managerRelationAccessDenied": True,
    "encryptedSessionRowsBeforeLogout": 1,
    "sessionRowsAfterLogout": 0,
}
assert value["browser"]["bearerRequestHeaders"] == 0
assert value["browser"]["localStorageEntries"] == 0
assert value["browser"]["sessionStorageEntries"] == 0
assert value["browser"]["cookie"] == {
    "name": "__Host-hexdns_session",
    "httpOnly": True,
    "secure": True,
    "sameSite": "Strict",
    "maxAgeSecondsUpperBound": 121,
}
serialized = json.dumps(value, sort_keys=True).lower()
assert os.environ["HEXDNS_LIVE_OIDC_CLIENT_SECRET"] not in path.read_text(encoding="utf-8")
for forbidden in (
    "qa-operator",
    "authorization: bearer",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
):
    assert forbidden not in serialized
PY

mv "$EVIDENCE_TMP" "$EVIDENCE_PATH"
EVIDENCE_TMP=""
evidence_sha256=$(sha256sum "$EVIDENCE_PATH")
evidence_sha256=${evidence_sha256%% *}

cleanup
unset HEXDNS_LIVE_OIDC_USER_PASSWORD HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD \
  HEXDNS_LIVE_OIDC_CLIENT_SECRET \
  HEXDNS_LIVE_OIDC_DATABASE_PASSWORD HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_PASSWORD \
  HEXDNS_LIVE_OIDC_MANAGER_PASSWORD HEXDNS_LIVE_OIDC_SESSION_KEYRING \
  HEXDNS_LIVE_OIDC_RATE_LIMIT_HASH_KEYRING KC_HTTPS_KEY_STORE_PASSWORD
trap - EXIT HUP INT TERM
verify_cleanup || {
  printf '%s\n' 'live-oidc-smoke: ERROR: exact cleanup verification failed' >&2
  exit 2
}

after_fingerprint=$(PYTHONDONTWRITEBYTECODE=1 python3 \
  scripts/quality/incremental_worktree_fingerprint.py --root .)
[ "$after_fingerprint" = "$SOURCE_FINGERPRINT" ] || {
  printf '%s\n' 'live-oidc-smoke: ERROR: source changed during live OIDC QA' >&2
  exit 2
}

printf 'live-oidc-smoke: PASS run=%s evidence=%s sha256=%s cleanup=pass\n' \
  "$RUN_ID" "$EVIDENCE_PATH" "$evidence_sha256"
