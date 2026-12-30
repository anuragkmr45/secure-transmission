#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: start-all.sh [options] [zone]

Starts the single-host on-prem/dev stack in production VM order:
  1. VM2 database containers
  2. VM3 DNS data-plane containers
  3. VM1 management containers
  4. Manager zone registration
  5. VM4 trust/CA containers

Options:
  --skip-register  Start containers but do not call register-domain.sh.
  --skip-trust     Do not start VM4 trust/CA containers.
  --skip-health    Do not run health-check.sh at the end.
  -h, --help       Show this help.

The optional zone argument overrides HEXDNS_BOOTSTRAP_ZONE for registration.
USAGE
}

if [ ! -f "$env_file" ]; then
  echo "missing env file: $env_file" >&2
  echo "copy deploy/onprem/.env.example to deploy/onprem/.env and fill it first" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
. "$env_file"
set +a
project_prefix=${HEXDNS_COMPOSE_PROJECT_PREFIX:-${COMPOSE_PROJECT_NAME:-hexdns}}

register_domain=true
start_trust=true
run_health=true
zone_arg=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-register)
      register_domain=false
      ;;
    --skip-trust)
      start_trust=false
      ;;
    --skip-health)
      run_health=false
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --*)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -n "$zone_arg" ]; then
        echo "only one zone argument is supported" >&2
        usage >&2
        exit 2
      fi
      zone_arg=$1
      ;;
  esac
  shift
done

container_id() {
  compose_file=$1
  service=$2
  docker compose --env-file "$env_file" -p "$(compose_project "$compose_file")" -f "$compose_file" ps -a -q "$service" 2>/dev/null || true
}

compose_project() {
  case "$1" in
    docker-compose.vm1-management.yml)
      printf '%s-vm1-management' "$project_prefix"
      ;;
    docker-compose.vm2-database.yml)
      printf '%s-vm2-database' "$project_prefix"
      ;;
    docker-compose.vm3-dns-data-plane.yml)
      printf '%s-vm3-dns-data-plane' "$project_prefix"
      ;;
    docker-compose.vm4-trust-ca.yml)
      printf '%s-vm4-trust-ca' "$project_prefix"
      ;;
    *)
      printf '%s' "$project_prefix"
      ;;
  esac
}

container_state() {
  id=$1
  docker inspect -f '{{.State.Status}}' "$id" 2>/dev/null || true
}

container_health() {
  id=$1
  docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$id" 2>/dev/null || true
}

container_exit_code() {
  id=$1
  docker inspect -f '{{.State.ExitCode}}' "$id" 2>/dev/null || true
}

host_has_ip() {
  ip=$1
  if [ "$ip" = "0.0.0.0" ] || [ "$ip" = "127.0.0.1" ] || [ "$ip" = "localhost" ]; then
    return 0
  fi
  if command -v ip >/dev/null 2>&1; then
    ip addr show | grep -Eq "inet $ip(/| )"
    return $?
  fi
  if command -v ifconfig >/dev/null 2>&1; then
    ifconfig | grep -Eq "inet $ip([[:space:]]|/)"
    return $?
  fi
  return 0
}

require_host_ip() {
  name=$1
  ip=$2
  if host_has_ip "$ip"; then
    return 0
  fi
  echo "$name=$ip is not assigned to this host, so Docker cannot bind ports to it." >&2
  echo "Set $name to this machine's active LAN IP or to 127.0.0.1 for local-only dev." >&2
  exit 1
}

wait_for_running() {
  compose_file=$1
  service=$2
  timeout=${3:-90}
  start=$(date +%s)
  while :; do
    id=$(container_id "$compose_file" "$service")
    if [ -n "$id" ] && [ "$(container_state "$id")" = "running" ]; then
      health=$(container_health "$id")
      if [ "$health" = "none" ] || [ "$health" = "healthy" ]; then
        echo "ready: $service"
        return 0
      fi
    fi
    now=$(date +%s)
    if [ $((now - start)) -ge "$timeout" ]; then
      echo "timeout waiting for $service to run" >&2
      return 1
    fi
    sleep 2
  done
}

wait_for_completed() {
  compose_file=$1
  service=$2
  timeout=${3:-120}
  start=$(date +%s)
  while :; do
    id=$(container_id "$compose_file" "$service")
    if [ -n "$id" ]; then
      state=$(container_state "$id")
      exit_code=$(container_exit_code "$id")
      if [ "$state" = "exited" ] && [ "$exit_code" = "0" ]; then
        echo "completed: $service"
        return 0
      fi
      if [ "$state" = "exited" ] && [ "$exit_code" != "0" ]; then
        echo "$service exited with code $exit_code" >&2
        return 1
      fi
    fi
    now=$(date +%s)
    if [ $((now - start)) -ge "$timeout" ]; then
      echo "timeout waiting for $service to complete" >&2
      return 1
    fi
    sleep 2
  done
}

cd "$onprem_dir"

require_host_ip HEXDNS_MANAGEMENT_IP "${HEXDNS_MANAGEMENT_IP:-10.20.10.10}"
require_host_ip HEXDNS_DATABASE_IP "${HEXDNS_DATABASE_IP:-10.20.10.20}"
require_host_ip HEXDNS_DNS_IP "${HEXDNS_DNS_IP:-10.20.10.30}"
if [ "$start_trust" = true ]; then
  require_host_ip HEXDNS_TRUST_IP "${HEXDNS_TRUST_IP:-10.20.10.40}"
fi

echo "starting VM2 database containers"
"$script_dir/start-vm2-database.sh"
wait_for_running docker-compose.vm2-database.yml manager-db 120
wait_for_running docker-compose.vm2-database.yml pdns-db 120

echo "starting VM3 DNS data-plane containers"
"$script_dir/start-vm3-dns-data-plane.sh"
wait_for_running docker-compose.vm3-dns-data-plane.yml pdns-auth 120
wait_for_running docker-compose.vm3-dns-data-plane.yml unbound 120
wait_for_running docker-compose.vm3-dns-data-plane.yml dnsdist 120

if [ "${HEXDNS_AUTO_BUILD_DEV_IMAGES:-true}" = "true" ]; then
  echo "building missing local HexDNS dev images"
  "$script_dir/build-dev-images.sh"
fi

echo "starting VM1 management containers"
"$script_dir/start-vm1-management.sh"
wait_for_completed docker-compose.vm1-management.yml manager-migrate 180
wait_for_running docker-compose.vm1-management.yml manager-api 120
wait_for_running docker-compose.vm1-management.yml admin-console 120

if [ "$register_domain" = true ]; then
  echo "registering bootstrap zone through Manager API"
  if [ -n "$zone_arg" ]; then
    "$script_dir/register-domain.sh" "$zone_arg"
  else
    "$script_dir/register-domain.sh"
  fi
else
  echo "skipping bootstrap zone registration"
fi

if [ "$start_trust" = true ]; then
  echo "starting VM4 trust/CA containers"
  "$script_dir/start-vm4-trust-ca.sh"
  wait_for_running docker-compose.vm4-trust-ca.yml step-ca 120
  wait_for_running docker-compose.vm4-trust-ca.yml hexshield-runner 120
else
  echo "skipping VM4 trust/CA containers"
fi

if [ "$run_health" = true ]; then
  health_args=""
  if [ "$start_trust" = false ]; then
    health_args="$health_args --skip-trust"
  fi
  if [ "$register_domain" = false ]; then
    health_args="$health_args --containers-only"
  fi
  # Intentionally split health_args into script arguments.
  # shellcheck disable=SC2086
  "$script_dir/health-check.sh" $health_args
fi

echo "HexDNS single-host stack start complete"
