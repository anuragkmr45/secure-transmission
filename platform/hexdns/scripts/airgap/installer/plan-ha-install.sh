#!/usr/bin/env bash
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
topology="examples/topology/two-site-ha.yaml"
mode="dry-run"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --topology) topology="$2"; shift 2 ;;
    --mode) mode="$2"; shift 2 ;;
    *) printf 'plan-ha-install: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

"$script_dir/validate-topology.sh" --topology "$topology" --mode production >/dev/null

cat <<EOF
plan-ha-install: mode=${mode}
plan-ha-install: topology=${topology}
plan-ha-install: install order:
  1. verify offline bundle, checksums, and local toolchain
  2. provision Manager and PostgreSQL
  3. enroll hidden primary authoritative node
  4. enroll authoritative secondary nodes
  5. create TSIG key custody using file-key mode or approved external custody
  6. render transfer ACLs and TSIG config through agents
  7. enroll site-local resolvers
  8. enroll dnsdist edge nodes
  9. run DNS probes, AXFR/TSIG transfer checks, support bundle, and acceptance checks
plan-ha-install: destructive_actions=false
plan-ha-install: PASS
EOF
