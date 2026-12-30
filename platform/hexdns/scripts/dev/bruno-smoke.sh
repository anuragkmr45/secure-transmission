#!/usr/bin/env sh
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
BRUNO_ENV_NAME="${BRUNO_ENV:-docker-lab}"
BRUNO_REPORT_DIR="${BRUNO_REPORT_DIR:-}"

run_bru() {
  if [ -n "${BRUNO_CLI:-}" ]; then
    # Intentionally allow BRUNO_CLI="npx @usebruno/cli" style overrides.
    # shellcheck disable=SC2086
    ${BRUNO_CLI} "$@"
  else
    npx @usebruno/cli "$@"
  fi
}

report_args() {
  name="$1"
  if [ -n "$BRUNO_REPORT_DIR" ]; then
    mkdir -p "$ROOT_DIR/$BRUNO_REPORT_DIR"
    printf '%s\n' \
      "--reporter-json" "$ROOT_DIR/$BRUNO_REPORT_DIR/$name.json" \
      "--reporter-junit" "$ROOT_DIR/$BRUNO_REPORT_DIR/$name.xml" \
      "--reporter-skip-all-headers" \
      "--reporter-skip-body"
  fi
}

case "${1:-}" in
  manager-public)
    cd "$ROOT_DIR/api-clients/bruno/manager"
    set -- run _qa-smoke/public _qa-smoke/negative --env "$BRUNO_ENV_NAME" --bail
    if [ -n "$BRUNO_REPORT_DIR" ]; then
      set -- "$@" $(report_args manager-public)
    fi
    run_bru "$@"
    ;;
  manager-auth)
    : "${BRUNO_MANAGER_USERNAME:?BRUNO_MANAGER_USERNAME is required}"
    : "${BRUNO_MANAGER_PASSWORD:?BRUNO_MANAGER_PASSWORD is required}"
    cd "$ROOT_DIR/api-clients/bruno/manager"
    set -- run _qa-smoke/authenticated --env "$BRUNO_ENV_NAME" --bail \
      --env-var "username=$BRUNO_MANAGER_USERNAME" \
      --env-var "password=$BRUNO_MANAGER_PASSWORD"
    if [ -n "$BRUNO_REPORT_DIR" ]; then
      set -- "$@" $(report_args manager-auth)
    fi
    run_bru "$@"
    ;;
  hexshield)
    : "${BRUNO_HEXSHIELD_TOKEN:?BRUNO_HEXSHIELD_TOKEN is required}"
    cd "$ROOT_DIR/api-clients/bruno/hexshield"
    set -- run _qa-smoke/authenticated _qa-smoke/negative --env "$BRUNO_ENV_NAME" --bail \
      --env-var "token=$BRUNO_HEXSHIELD_TOKEN"
    if [ -n "$BRUNO_REPORT_DIR" ]; then
      set -- "$@" $(report_args hexshield)
    fi
    run_bru "$@"
    ;;
  *)
    printf '%s\n' "Usage: $0 manager-public|manager-auth|hexshield" >&2
    printf '%s\n' "Set BRUNO_ENV=local|docker-lab|ci. Set BRUNO_REPORT_DIR=.bruno-reports to retain local reports." >&2
    exit 2
    ;;
esac
