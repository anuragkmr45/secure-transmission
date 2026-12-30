#!/usr/bin/env bash
set -euo pipefail

INVENTORY=""
ALLOW_HOST_PORT_53=0

usage() {
  cat <<'USAGE'
Usage: validate-ha-inventory.sh --inventory <file> [--allow-host-port-53]

Validates a production-style HexDNS Airgap HA inventory. This script is
dry-run only and intentionally does not mutate local or remote systems.
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --inventory|--topology) INVENTORY="${2:-}"; shift 2 ;;
    --allow-host-port-53) ALLOW_HOST_PORT_53=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'validate-ha-inventory: ERROR: unknown argument %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$INVENTORY" ] || { printf 'validate-ha-inventory: ERROR: --inventory is required\n' >&2; exit 2; }
if ! command -v python3 >/dev/null 2>&1; then
  printf 'validate-ha-inventory: ERROR: python3 is required for inventory custody checks\n' >&2
  exit 1
fi

python3 - "$INVENTORY" <<'PY'
import stat
import sys
from pathlib import Path

inventory = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"validate-ha-inventory: ERROR: {message}", file=sys.stderr)
    sys.exit(1)

try:
    info = inventory.lstat()
except FileNotFoundError:
    reject(f"inventory not found: {inventory}")
if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
    reject(f"inventory must be a regular non-symlink file: {inventory}")
if info.st_nlink != 1:
    reject(f"inventory must not be hardlinked: {inventory}")
if info.st_mode & 0o022:
    reject(f"inventory must not be group/world writable: {inventory}")
PY

content="$(sed 's/#.*$//' "$INVENTORY")"
failures=0
warnings=0
findings='[]'

add_finding() {
  local severity="$1" rule="$2" message="$3"
  [ "$severity" = "fail" ] && failures=$((failures + 1)) || warnings=$((warnings + 1))
  findings="$(python3 - "$findings" "$severity" "$rule" "$message" <<'PY'
import json, sys
items = json.loads(sys.argv[1])
items.append({"severity": sys.argv[2], "ruleId": sys.argv[3], "message": sys.argv[4]})
print(json.dumps(items, separators=(",", ":")))
PY
)"
}

has() { printf '%s\n' "$content" | grep -Eq "$1"; }
count_role() { printf '%s\n' "$content" | grep -Ec "roles: .*${1}" || true; }

has '^environment:[[:space:]]*production' || add_finding fail deployment.environment.required "environment must be production for production HA validation"
has 'hiddenPrimary:[[:space:]]*true' || add_finding fail deployment.hidden_primary.required "hidden primary authoritative node is required"
auth_count=$(( $(count_role 'auth-primary') + $(count_role 'auth-secondary') ))
[ "$auth_count" -ge 2 ] || add_finding fail deployment.auth.redundancy.required "production requires at least two authoritative servers"
[ "$(count_role 'auth-secondary')" -ge 1 ] || add_finding fail deployment.auth.secondary.required "production requires an authoritative secondary"
for site in $(printf '%s\n' "$content" | awk '
  /^[[:space:]]*-[[:space:]]*code:/ {print $3}
  /^[[:space:]]*code:/ {print $2}
' | tr -d '"' | sort -u); do
  [ -n "$site" ] || continue
  resolvers="$(awk -v site="$site" '
    /hostname:/ {in_node=1; node_site=""; roles=""}
    in_node && /site:/ {node_site=$2}
    in_node && /roles:/ {roles=$0; if (node_site == site && roles ~ /resolver/) count++}
    END {print count+0}' "$INVENTORY")"
  edges="$(awk -v site="$site" '
    /hostname:/ {in_node=1; node_site=""; roles=""}
    in_node && /site:/ {node_site=$2}
    in_node && /roles:/ {roles=$0; if (node_site == site && roles ~ /edge/) count++}
    END {print count+0}' "$INVENTORY")"
  [ "$resolvers" -ge 2 ] || add_finding fail deployment.site.resolver.redundancy.required "site $site requires at least two resolvers"
  [ "$edges" -ge 1 ] || add_finding fail deployment.site.edge.required "site $site requires an edge node"
done
has 'strictAirgap:[[:space:]]*true' || add_finding fail deployment.strict_airgap.required "strict air-gap behavior must be explicit"
if has '0\.0\.0\.0/0|::/0'; then
  add_finding fail deployment.open_resolver.blocked "trusted CIDR would create an open resolver"
fi
has 'tsigPolicy:' || add_finding fail deployment.tsig.required "TSIG policy is required"
has 'required:[[:space:]]*true' || add_finding fail deployment.requirements.required "backup/support/acceptance requirements must be explicit"
has 'encryptionEnabled:[[:space:]]*true' || add_finding fail deployment.tsig.encryption.required "TSIG encryption-at-rest must be enabled for production inventory"
has 'custodyMode:[[:space:]]*file-key|secretCustodyMode:[[:space:]]*file-key' || add_finding fail deployment.tsig.custody.required "TSIG custody mode must be file-key or approved equivalent"
has 'backupRequirement:' || add_finding fail deployment.backup.required "backup requirement is required"
has 'supportBundleRequirement:' || add_finding fail deployment.support_bundle.required "support bundle requirement is required"
has 'acceptanceRequirements:' || add_finding fail deployment.acceptance.required "acceptance requirements are required"
has 'replicationSLO:' || add_finding fail deployment.replication_slo.required "replication SLO is required"
has 'warningSeconds:' || add_finding fail deployment.replication_slo.warning.required "replication warning threshold is required"
has 'criticalSeconds:' || add_finding fail deployment.replication_slo.critical.required "replication critical threshold is required"
has 'rollbackPolicy:' || add_finding fail deployment.rollback.required "rollback policy is required"
has 'lastKnownGood:[[:space:]]*true' || add_finding fail deployment.rollback.last_known_good.required "last-known-good rollback policy is required"
has 'maintenanceWindow:' || add_finding fail deployment.maintenance_window.required "maintenance window is required"
if has 'directDnsApplyEnabled:[[:space:]]*true'; then
  add_finding fail deployment.direct_dns_apply.disabled "direct DNS apply must be disabled in production inventory"
fi
if has 'restoreExecutionEnabled:[[:space:]]*true'; then
  add_finding fail deployment.restore.execution.disabled "restore execution must be disabled by default"
fi
if has 'reloadEnabled:[[:space:]]*true' && ! has 'commands:'; then
  add_finding fail deployment.reload.commands.required "reload enabled requires explicit controller commands"
fi
if has ':[[:space:]]*53([[:space:]]|$)' && [ "$ALLOW_HOST_PORT_53" -ne 1 ]; then
  add_finding fail deployment.host_port_53.blocked "host port 53 requires --allow-host-port-53"
fi

status=pass
[ "$warnings" -gt 0 ] && status=warning
[ "$failures" -gt 0 ] && status=fail
python3 - "$status" "$failures" "$warnings" "$findings" "$INVENTORY" <<'PY'
import json, sys
print(json.dumps({
  "status": sys.argv[1],
  "failures": int(sys.argv[2]),
  "warnings": int(sys.argv[3]),
  "inventory": sys.argv[5],
  "findings": json.loads(sys.argv[4]),
}, indent=2))
PY
[ "$failures" -eq 0 ]
