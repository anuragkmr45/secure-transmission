#!/usr/bin/env bash
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
topology="examples/topology/two-site-ha.yaml"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --topology) topology="$2"; shift 2 ;;
    *) printf 'plan-ha-upgrade: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

"$script_dir/validate-topology.sh" --topology "$topology" --mode production >/dev/null

cat <<EOF
plan-ha-upgrade: topology=${topology}
plan-ha-upgrade: sequence:
  1. verify recent backup and support bundle
  2. verify topology health and replication SLO
  3. upgrade authoritative secondary nodes one at a time
  4. verify AXFR/TSIG transfer and SOA serial match
  5. upgrade resolver pool one node at a time
  6. verify DNS probes
  7. upgrade dnsdist edge nodes one at a time
  8. upgrade hidden primary last
  9. run acceptance checks
plan-ha-upgrade: execution=false
plan-ha-upgrade: PASS
EOF
