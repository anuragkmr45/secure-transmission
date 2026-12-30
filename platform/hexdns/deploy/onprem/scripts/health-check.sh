#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: health-check.sh [options]

Checks the exact on-prem Docker Compose services, Docker networks, host port
bindings, and basic Manager/DNS live probes for the single-host dev layout.

Options:
  --containers-only  Skip curl/dig live probes.
  --skip-trust       Skip VM4 trust/CA network, services, and port checks.
  -h, --help         Show this help.
USAGE
}

if [ ! -f "$env_file" ]; then
  echo "missing env file: $env_file" >&2
  echo "copy deploy/onprem/.env.example to deploy/onprem/.env and fill it first" >&2
  exit 1
fi

containers_only=false
skip_trust=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --containers-only)
      containers_only=true
      ;;
    --skip-trust)
      skip_trust=true
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

set -a
# shellcheck disable=SC1090
. "$env_file"
set +a

HEXDNS_MANAGEMENT_IP=${HEXDNS_MANAGEMENT_IP:-10.20.10.10}
HEXDNS_DATABASE_IP=${HEXDNS_DATABASE_IP:-10.20.10.20}
HEXDNS_DNS_IP=${HEXDNS_DNS_IP:-10.20.10.30}
HEXDNS_TRUST_IP=${HEXDNS_TRUST_IP:-10.20.10.40}
HEXDNS_MANAGER_PORT=${HEXDNS_MANAGER_PORT:-8443}
HEXDNS_PDNS_DB_PORT=${HEXDNS_PDNS_DB_PORT:-5433}
HEXDNS_MANAGER_SCHEME=${HEXDNS_MANAGER_SCHEME:-https}
HEXDNS_MANAGER_FQDN=${HEXDNS_MANAGER_FQDN:-}
HEXDNS_MANAGER_TLS_DIR=${HEXDNS_MANAGER_TLS_DIR:-/etc/hexdns/tls}
HEXDNS_MANAGER_TLS_REQUIRE_CLIENT_CERT=${HEXDNS_MANAGER_TLS_REQUIRE_CLIENT_CERT:-true}
HEXDNS_CONSOLE_TLS_DIR=${HEXDNS_CONSOLE_TLS_DIR:-/etc/hexdns/console-tls}
HEXDNS_CONSOLE_CA_FILE=${HEXDNS_CONSOLE_CA_FILE:-}
HEXDNS_POWERDNS_API_KEY=${HEXDNS_POWERDNS_API_KEY:-placeholder-powerdns-api-key}
HEXDNS_POWERDNS_API_URL=${HEXDNS_POWERDNS_API_URL:-http://$HEXDNS_DNS_IP:8081}
HEXDNS_POWERDNS_TLS_DIR=${HEXDNS_POWERDNS_TLS_DIR:-/etc/hexdns/powerdns-tls}
HEXDNS_POWERDNS_CA_FILE=${HEXDNS_POWERDNS_CA_FILE:-}
HEXDNS_POWERDNS_CLIENT_CERT_FILE=${HEXDNS_POWERDNS_CLIENT_CERT_FILE:-}
HEXDNS_POWERDNS_CLIENT_KEY_FILE=${HEXDNS_POWERDNS_CLIENT_KEY_FILE:-}
HEXDNS_POWERDNS_SERVER_ID=${HEXDNS_POWERDNS_SERVER_ID:-localhost}
HEXDNS_BOOTSTRAP_ZONE=${HEXDNS_BOOTSTRAP_ZONE:-corp.internal.}
HEXDNS_DNS_PROBE_ZONE=${HEXDNS_DNS_PROBE_ZONE:-$HEXDNS_BOOTSTRAP_ZONE}
STEP_CA_PORT=${STEP_CA_PORT:-9000}

project_prefix=${HEXDNS_COMPOSE_PROJECT_PREFIX:-${COMPOSE_PROJECT_NAME:-hexdns}}
failures=0
warnings=0

pass() {
  printf 'PASS %-34s %s\n' "$1" "$2"
}

warn() {
  warnings=$((warnings + 1))
  printf 'WARN %-34s %s\n' "$1" "$2" >&2
}

fail() {
  failures=$((failures + 1))
  printf 'FAIL %-34s %s\n' "$1" "$2" >&2
}

valid_powerdns_server_id() {
  case "$1" in
    ""|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-]*)
      return 1
      ;;
  esac
  [ "${#1}" -le 128 ]
}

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

inspect_value() {
  id=$1
  template=$2
  docker inspect -f "$template" "$id" 2>/dev/null || true
}

network_name() {
  case "$1" in
    database)
      printf '%s-vm2-database_%s' "$project_prefix" "$1"
      ;;
    dnsplane)
      printf '%s-vm3-dns-data-plane_%s' "$project_prefix" "$1"
      ;;
    management)
      printf '%s-vm1-management_%s' "$project_prefix" "$1"
      ;;
    trust)
      printf '%s-vm4-trust-ca_%s' "$project_prefix" "$1"
      ;;
    *)
      printf '%s_%s' "$project_prefix" "$1"
      ;;
  esac
}

check_network() {
  short_name=$1
  full_name=$(network_name "$short_name")
  if docker network inspect "$full_name" >/dev/null 2>&1; then
    pass "network:$full_name" "exists"
  else
    fail "network:$full_name" "missing"
  fi
}

check_service() {
  compose_file=$1
  service=$2
  short_network=$3
  expected_mode=$4

  id=$(container_id "$compose_file" "$service")
  if [ -z "$id" ]; then
    fail "container:$service" "missing"
    return
  fi

  name=$(inspect_value "$id" '{{.Name}}' | sed 's#^/##')
  state=$(inspect_value "$id" '{{.State.Status}}')
  exit_code=$(inspect_value "$id" '{{.State.ExitCode}}')
  health=$(inspect_value "$id" '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}')

  case "$expected_mode" in
    completed)
      if [ "$state" = "exited" ] && [ "$exit_code" = "0" ]; then
        pass "container:$service" "$name completed successfully"
      else
        fail "container:$service" "$name state=$state exit=$exit_code"
      fi
      ;;
    running)
      if [ "$state" != "running" ]; then
        fail "container:$service" "$name state=$state"
      elif [ "$health" = "unhealthy" ] || [ "$health" = "starting" ]; then
        fail "container:$service" "$name health=$health"
      else
        pass "container:$service" "$name state=running health=$health"
      fi
      ;;
    *)
      fail "container:$service" "unknown expected mode $expected_mode"
      ;;
  esac

  expected_network=$(network_name "$short_network")
  networks=$(inspect_value "$id" '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}')
  case " $networks " in
    *" $expected_network "*)
      pass "network:$service" "attached to $expected_network"
      ;;
    *)
      fail "network:$service" "expected $expected_network, got: $networks"
      ;;
  esac
}

check_port_binding() {
  compose_file=$1
  service=$2
  container_port=$3
  proto=$4
  expected_ip=$5
  expected_port=$6

  id=$(container_id "$compose_file" "$service")
  if [ -z "$id" ]; then
    fail "port:$service" "container missing"
    return
  fi

  port_key="$container_port/$proto"
  template='{{range $p := index .NetworkSettings.Ports "'"$port_key"'"}}{{$p.HostIp}}:{{$p.HostPort}} {{end}}'
  bindings=$(inspect_value "$id" "$template")
  expected="$expected_ip:$expected_port"
  case " $bindings " in
    *" $expected "*)
      pass "port:$service:$port_key" "$expected"
      ;;
    *)
      fail "port:$service:$port_key" "expected $expected, got: ${bindings:-none}"
      ;;
  esac
}

curl_manager() {
  path=$1
  manager_host=${HEXDNS_MANAGER_FQDN:-$HEXDNS_MANAGEMENT_IP}
  url="$HEXDNS_MANAGER_SCHEME://$manager_host:$HEXDNS_MANAGER_PORT$path"
  set -- curl -fsS --max-time 5
  if [ "$manager_host" != "$HEXDNS_MANAGEMENT_IP" ]; then
    set -- "$@" --resolve "$manager_host:$HEXDNS_MANAGER_PORT:$HEXDNS_MANAGEMENT_IP"
  fi

  if [ "$HEXDNS_MANAGER_SCHEME" = "https" ]; then
    manager_ca=${HEXDNS_MANAGER_CA_FILE:-}
    if [ -z "$manager_ca" ]; then
      manager_ca="$HEXDNS_MANAGER_TLS_DIR/ca.crt"
    fi
    if [ ! -f "$manager_ca" ]; then
      fail "http:manager$path" "HTTPS CA bundle is missing; refusing an insecure probe"
      return
    fi
    set -- "$@" --cacert "$manager_ca"

    manager_cert=${HEXDNS_MANAGER_CLIENT_CERT_FILE:-}
    manager_key=${HEXDNS_MANAGER_CLIENT_KEY_FILE:-}
    if [ -z "$manager_cert" ]; then
      manager_cert="$HEXDNS_MANAGER_TLS_DIR/client.crt"
    fi
    if [ -z "$manager_key" ]; then
      manager_key="$HEXDNS_MANAGER_TLS_DIR/client.key"
    fi
    if [ -f "$manager_cert" ] && [ -f "$manager_key" ]; then
      set -- "$@" --cert "$manager_cert" --key "$manager_key"
    elif [ -n "${HEXDNS_MANAGER_CLIENT_CERT_FILE:-}" ] || [ -n "${HEXDNS_MANAGER_CLIENT_KEY_FILE:-}" ] || [ "$HEXDNS_MANAGER_TLS_REQUIRE_CLIENT_CERT" = "true" ]; then
      fail "http:manager$path" "client cert required but a complete pair was not found"
      return
    fi
  elif [ "$HEXDNS_MANAGER_SCHEME" != "http" ]; then
    fail "http:manager$path" "unsupported Manager scheme: $HEXDNS_MANAGER_SCHEME"
    return
  fi

  if "$@" "$url" >/dev/null 2>&1; then
    pass "http:manager$path" "$url"
  else
    fail "http:manager$path" "$url failed"
  fi
}

curl_powerdns() {
  case "$HEXDNS_POWERDNS_API_KEY" in
    ""|placeholder-*|CHANGE_ME*)
      warn "http:powerdns" "PowerDNS API key is a placeholder; skipping API probe"
      return
      ;;
  esac

  powerdns_base=${HEXDNS_POWERDNS_API_URL%/}
  case "$powerdns_base" in
    http://*|https://*) ;;
    *)
      fail "http:powerdns" "unsupported PowerDNS API URL scheme"
      return
      ;;
  esac
  if ! valid_powerdns_server_id "$HEXDNS_POWERDNS_SERVER_ID"; then
    fail "http:powerdns" "PowerDNS server ID is invalid"
    return
  fi
  url="$powerdns_base/api/v1/servers/$HEXDNS_POWERDNS_SERVER_ID"
  set -- curl -fsS --max-time 5
  case "$powerdns_base" in
    https://*)
      powerdns_ca=${HEXDNS_POWERDNS_CA_FILE:-}
      if [ -z "$powerdns_ca" ]; then
        powerdns_ca="$HEXDNS_POWERDNS_TLS_DIR/ca.crt"
      fi
      if [ ! -f "$powerdns_ca" ]; then
        fail "http:powerdns" "HTTPS CA bundle is missing; refusing an insecure probe"
        return
      fi
      set -- "$@" --cacert "$powerdns_ca"

      powerdns_cert=${HEXDNS_POWERDNS_CLIENT_CERT_FILE:-}
      powerdns_key=${HEXDNS_POWERDNS_CLIENT_KEY_FILE:-}
      if [ -n "$powerdns_cert" ] || [ -n "$powerdns_key" ]; then
        if [ -z "$powerdns_cert" ] || [ -z "$powerdns_key" ] || [ ! -f "$powerdns_cert" ] || [ ! -f "$powerdns_key" ]; then
          fail "http:powerdns" "configured HTTPS client certificate requires a complete pair"
          return
        fi
        set -- "$@" --cert "$powerdns_cert" --key "$powerdns_key"
      fi
      ;;
  esac

  if printf 'X-API-Key: %s\n' "$HEXDNS_POWERDNS_API_KEY" | "$@" --header @- "$url" >/dev/null 2>&1; then
    pass "http:powerdns" "$url"
  else
    fail "http:powerdns" "$url failed"
  fi
}

curl_console() {
  console_host=${HEXDNS_MANAGER_FQDN:-$HEXDNS_MANAGEMENT_IP}
  url="https://$console_host/"
  set -- curl -fsS --max-time 5
  if [ "$console_host" != "$HEXDNS_MANAGEMENT_IP" ]; then
    set -- "$@" --resolve "$console_host:443:$HEXDNS_MANAGEMENT_IP"
  fi

  console_ca=${HEXDNS_CONSOLE_CA_FILE:-}
  if [ -z "$console_ca" ]; then
    console_ca="$HEXDNS_CONSOLE_TLS_DIR/ca.crt"
  fi
  if [ ! -f "$console_ca" ]; then
    fail "http:admin-console" "HTTPS CA bundle is missing; refusing an insecure probe"
    return
  fi
  set -- "$@" --cacert "$console_ca"

  if "$@" "$url" >/dev/null 2>&1; then
    pass "http:admin-console" "$url"
  else
    fail "http:admin-console" "$url failed"
  fi
}

dig_zone() {
  zone=$(printf '%s' "$HEXDNS_DNS_PROBE_ZONE" | sed 's/[.]$//')
  if dig @"$HEXDNS_DNS_IP" "$zone" SOA +time=2 +tries=1 +short >/dev/null 2>&1; then
    answer=$(dig @"$HEXDNS_DNS_IP" "$zone" SOA +time=2 +tries=1 +short 2>/dev/null | sed -n '1p')
    if [ -n "$answer" ]; then
      pass "dns:bootstrap-zone" "@$HEXDNS_DNS_IP $zone SOA"
    else
      fail "dns:bootstrap-zone" "@$HEXDNS_DNS_IP $zone SOA returned no answer"
    fi
  else
    fail "dns:bootstrap-zone" "@$HEXDNS_DNS_IP $zone SOA failed"
  fi
}

cd "$onprem_dir"

echo "== Docker networks =="
check_network database
check_network dnsplane
check_network management
if [ "$skip_trust" = false ]; then
  check_network trust
fi

echo
echo "== Containers and expected networks =="
check_service docker-compose.vm2-database.yml manager-db database running
check_service docker-compose.vm2-database.yml pdns-db database running
check_service docker-compose.vm3-dns-data-plane.yml pdns-auth dnsplane running
check_service docker-compose.vm3-dns-data-plane.yml unbound dnsplane running
check_service docker-compose.vm3-dns-data-plane.yml dnsdist dnsplane running
check_service docker-compose.vm1-management.yml manager-migrate management completed
check_service docker-compose.vm1-management.yml manager-api management running
check_service docker-compose.vm1-management.yml admin-console management running
if [ "$skip_trust" = false ]; then
  check_service docker-compose.vm4-trust-ca.yml step-ca trust running
  check_service docker-compose.vm4-trust-ca.yml hexshield-runner trust running
fi

echo
echo "== Host port bindings =="
check_port_binding docker-compose.vm2-database.yml manager-db 5432 tcp "$HEXDNS_DATABASE_IP" 5432
check_port_binding docker-compose.vm2-database.yml pdns-db 5432 tcp "$HEXDNS_DATABASE_IP" "$HEXDNS_PDNS_DB_PORT"
check_port_binding docker-compose.vm3-dns-data-plane.yml pdns-auth 8081 tcp "$HEXDNS_DNS_IP" 8081
check_port_binding docker-compose.vm3-dns-data-plane.yml dnsdist 53 udp "$HEXDNS_DNS_IP" 53
check_port_binding docker-compose.vm3-dns-data-plane.yml dnsdist 53 tcp "$HEXDNS_DNS_IP" 53
check_port_binding docker-compose.vm1-management.yml manager-api 8443 tcp "$HEXDNS_MANAGEMENT_IP" 8443
check_port_binding docker-compose.vm1-management.yml admin-console 443 tcp "$HEXDNS_MANAGEMENT_IP" 443
if [ "$skip_trust" = false ]; then
  check_port_binding docker-compose.vm4-trust-ca.yml step-ca 9000 tcp "$HEXDNS_TRUST_IP" "$STEP_CA_PORT"
fi

if [ "$containers_only" = false ]; then
  echo
  echo "== Live probes =="
  if command -v curl >/dev/null 2>&1; then
    curl_manager /healthz
    curl_manager /readyz
    curl_powerdns
    curl_console
  else
    warn "live:http" "curl not found; skipping HTTP probes"
  fi

  if command -v dig >/dev/null 2>&1; then
    dig_zone
  else
    warn "live:dns" "dig not found; skipping DNS probe"
  fi
fi

echo
if [ "$failures" -gt 0 ]; then
  echo "health check failed: $failures failure(s), $warnings warning(s)" >&2
  exit 1
fi

echo "health check passed: $warnings warning(s)"
