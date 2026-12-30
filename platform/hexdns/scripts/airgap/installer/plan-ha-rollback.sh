#!/usr/bin/env bash
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
topology="examples/topology/two-site-ha.yaml"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --topology) topology="$2"; shift 2 ;;
    *) printf 'plan-ha-rollback: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

"$script_dir/validate-topology.sh" --topology "$topology" --mode production >/dev/null

cat <<EOF
plan-ha-rollback: topology=${topology}
plan-ha-rollback: sequence:
  1. stop further upgrade steps
  2. rollback changed edge nodes in reverse order
  3. rollback changed resolver nodes in reverse order
  4. rollback changed authoritative nodes, hidden primary last if changed
  5. restore last-known-good config through agent rollback
  6. verify DNS probes and replication SLO
  7. run acceptance checks and generate support bundle
plan-ha-rollback: execution=false
plan-ha-rollback: PASS
EOF
