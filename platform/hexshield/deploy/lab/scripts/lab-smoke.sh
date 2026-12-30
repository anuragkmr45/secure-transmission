#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../../.." && pwd)

"$script_dir/lab-up.sh"

cd "$repo_root"
npm run cp1:compose-smoke
npm run qa:hexdns:external-gateway-preflight
