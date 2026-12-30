#!/usr/bin/env bash
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
env_file="$repo_root/deploy/lab/.env"

build=false
console=false
down_first=true

usage() {
  cat <<'USAGE'
Usage: scripts/dev/lab-restart-updated.sh [--build] [--console] [--no-down]

Restarts the HexDNS lab stack after source/config/env changes.

Defaults:
  - uses deploy/lab/.env
  - uses deploy/lab/docker-compose.yml
  - uses deploy/lab/docker-compose.lan.yml when present
  - uses deploy/lab/docker-compose.dnsfix.yml when present
  - uses --profile manager
  - runs docker compose down without -v, so Docker volumes are preserved
  - runs docker compose up -d --force-recreate

Options:
  --build     Rebuild services that have a build section.
  --console   Also restart the hexdns-console Vite dev server.
  --no-down   Skip docker compose down; only force-recreate with up.
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --build)
      build=true
      ;;
    --console)
      console=true
      ;;
    --no-down)
      down_first=false
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'unknown option: %s\n\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [ ! -f "$env_file" ]; then
  printf 'missing env file: %s\n' "$env_file" >&2
  exit 1
fi

compose_files=(
  -f "$repo_root/deploy/lab/docker-compose.yml"
)

if [ -f "$repo_root/deploy/lab/docker-compose.lan.yml" ]; then
  compose_files+=(-f "$repo_root/deploy/lab/docker-compose.lan.yml")
fi

if [ -f "$repo_root/deploy/lab/docker-compose.dnsfix.yml" ]; then
  compose_files+=(-f "$repo_root/deploy/lab/docker-compose.dnsfix.yml")
fi

compose_base=(
  docker compose
  --env-file "$env_file"
  "${compose_files[@]}"
  --profile manager
)

printf 'HexDNS lab restart using:\n'
printf '  env: %s\n' "$env_file"
printf '  compose files:\n'
for ((i = 1; i < ${#compose_files[@]}; i += 2)); do
  printf '    %s\n' "${compose_files[$i]}"
done
printf '\n'

cd "$repo_root"

if [ "$down_first" = true ]; then
  printf 'Stopping lab stack without deleting volumes...\n'
  "${compose_base[@]}" down
fi

up_args=(up -d --force-recreate)
if [ "$build" = true ]; then
  up_args+=(--build)
fi

printf 'Starting lab stack with updated source/env...\n'
"${compose_base[@]}" "${up_args[@]}"

printf '\nCurrent lab container status:\n'
"${compose_base[@]}" ps -a

printf '\nManager health:\n'
if ! curl -fsS --max-time 5 http://127.0.0.1:18080/healthz; then
  printf '\nmanager health check failed; showing recent manager logs:\n' >&2
  "${compose_base[@]}" logs --tail=80 manager-migrate manager-api >&2 || true
fi
printf '\n'

if [ "$console" = true ]; then
  console_dir="$repo_root/hexdns-console"
  console_host=$(awk -F= '/^HEXDNS_LAN_IP=/{print $2}' "$env_file" | tail -1)
  console_origin=$(awk -F= '/^HEXDNS_BFF_PUBLIC_ORIGIN=/{print $2}' "$env_file" | tail -1)
  console_port=5173

  if [ -n "$console_origin" ]; then
    parsed_port=$(printf '%s\n' "$console_origin" | sed -nE 's#^https?://[^:/]+:([0-9]+).*#\1#p')
    if [ -n "$parsed_port" ]; then
      console_port="$parsed_port"
    fi
  fi

  if [ -z "$console_host" ]; then
    console_host=127.0.0.1
  fi

  printf '\nRestarting console dev server on %s:%s...\n' "$console_host" "$console_port"
  pkill -f "$console_dir/node_modules/.bin/vite dev --host .* --port $console_port" 2>/dev/null || true
  (
    cd "$console_dir"
    nohup npm run dev -- --host "$console_host" --port "$console_port" > "$repo_root/.hexdns-console-dev.log" 2>&1 &
  )
  printf 'Console log: %s\n' "$repo_root/.hexdns-console-dev.log"
  printf 'Console URL: http://%s:%s/\n' "$console_host" "$console_port"
fi

printf '\nDone. Docker volumes were preserved.\n'
