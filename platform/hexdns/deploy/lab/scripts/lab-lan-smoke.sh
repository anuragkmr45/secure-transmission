#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
lab_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
repo_root=$(CDPATH= cd -- "$lab_dir/../.." && pwd)
env_file=${HEXDNS_LAB_ENV_FILE:-$lab_dir/.env}

load_env() {
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|\#*) continue ;;
    esac
    key=${line%%=*}
    value=${line#*=}
    case "$key" in
      ''|*[!A-Za-z0-9_]*|[0-9]*)
        continue
        ;;
    esac
    export "$key=$value"
  done < "$env_file"
}

"$script_dir/lab-lan-up.sh"

load_env

lan_ip=${HEXDNS_LAN_IP:-172.22.128.114}
manager_port=${HEXDNS_MANAGER_EXPOSE_PORT:-18080}

curl -fsS "http://$lan_ip:$manager_port/readyz" >/dev/null

if command -v dig >/dev/null 2>&1; then
  dig "@$lan_ip" repo.corp.internal. A +time=2 +tries=1 >/dev/null
else
  printf 'WARNING: dig is not installed; skipping DNS CLI probe.\n' >&2
fi

cd "$repo_root"
make lab-dns-smoke
