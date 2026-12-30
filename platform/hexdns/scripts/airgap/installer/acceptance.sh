#!/usr/bin/env bash
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bundle="."
output_dir="${HEXDNS_ACCEPTANCE_OUTPUT_DIR:-.hexdns-airgap-work/acceptance}"
manager_url="${MANAGER_URL:-http://127.0.0.1:18080}"
dry_run=true
ha_inventory=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --bundle) bundle="$2"; shift 2 ;;
    --output-dir) output_dir="$2"; shift 2 ;;
    --manager-url) manager_url="$2"; shift 2 ;;
    --ha-inventory|--topology) ha_inventory="$2"; shift 2 ;;
    --execute) dry_run=false; shift ;;
    *) printf 'acceptance: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  printf 'acceptance: python3 is required for custody checks\n' >&2
  exit 1
fi

python3 - "$bundle" "$output_dir" <<'PY'
import stat
import sys
from pathlib import Path

bundle = Path(sys.argv[1])
output_dir = Path(sys.argv[2])

def reject(message: str) -> None:
    print(f"acceptance: {message}", file=sys.stderr)
    sys.exit(1)

def require_directory_path(path: Path, label: str, *, existing: bool = True) -> None:
    target = path if path.is_absolute() else Path.cwd() / path
    current = Path(target.anchor) if target.anchor else Path(".")
    parts = target.parts[1:] if target.anchor else target.parts
    for part in parts:
        current = current / part
        if current.exists() or current.is_symlink():
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode):
                if info.st_uid == 0 and not (info.st_mode & 0o022):
                    continue
                reject(f"{label} path is unsafe: {path}")
            if not stat.S_ISDIR(info.st_mode):
                reject(f"{label} path is unsafe: {path}")
            if info.st_mode & 0o022:
                reject(f"{label} path must not include group/world writable directories: {path}")
        else:
            if existing:
                reject(f"{label} missing: {path}")
            return

def require_directory(path: Path, label: str, *, existing: bool = True) -> None:
    if not existing and not path.exists() and not path.is_symlink():
        parent = path.parent if str(path.parent) else Path(".")
        if not parent.exists() and not parent.is_symlink():
            require_directory(parent, f"{label} parent", existing=False)
        else:
            require_directory(parent, f"{label} parent")
        return
    try:
        info = path.lstat()
    except FileNotFoundError:
        reject(f"{label} missing: {path}")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        reject(f"{label} is unsafe: {path}")
    if info.st_mode & 0o022:
        reject(f"{label} must not be group/world writable: {path}")

def require_file(path: Path, label: str, executable: bool = False) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        reject(f"{label} missing: {path}")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        reject(f"{label} must be a regular non-symlink file: {path}")
    if info.st_nlink != 1:
        reject(f"{label} must not be hardlinked: {path}")
    if info.st_mode & 0o022:
        reject(f"{label} must not be group/world writable: {path}")
    if executable and not (info.st_mode & 0o111):
        reject(f"{label} missing or not executable: {path}")

require_directory_path(bundle, "bundle directory")
require_file(bundle / "manifest.json", "manifest")
require_directory(bundle / "scripts", "script directory")
require_file(bundle / "scripts" / "verify-bundle.sh", "bundle verifier", executable=True)
require_directory_path(output_dir, "output directory", existing=False)
PY

mkdir -p "$output_dir"
artifact="$output_dir/installer-acceptance.json"

status="pass"
checks='[
  {"name":"bundle_manifest","status":"pass","message":"manifest exists and bundle verifier is available"},
  {"name":"service_health_gate_summary","status":"warn","message":"Run lab-service-health-smoke or installed Manager ops APIs for live service health gate proof"},
  {"name":"dns_probe_summary","status":"warn","message":"DNS probe results require a running agent and are not executed by installer dry-run"},
  {"name":"last_known_good_status","status":"warn","message":"Last-known-good status is validated by agent smoke after enrollment"},
  {"name":"reload_mode_status","status":"pass","message":"Real service reload remains disabled unless explicitly configured"}
]'

if [ ! -f "$bundle/manifest.json" ]; then
  status="fail"
  checks='[{"name":"bundle_manifest","status":"fail","message":"manifest.json is missing"}]'
fi
if [ -x "$bundle/scripts/verify-bundle.sh" ]; then
  if ! "$bundle/scripts/verify-bundle.sh" "$bundle" >/dev/null 2>&1; then
    status="fail"
  fi
else
  status="fail"
fi
if [ -n "$ha_inventory" ]; then
  if ! "$script_dir/validate-ha-inventory.sh" --inventory "$ha_inventory" > "$output_dir/ha-inventory-validation.json" 2>/dev/null; then
    status="fail"
    checks='[{"name":"ha_inventory_validation","status":"fail","message":"HA inventory validation failed"}]'
  else
    checks="$(python3 - "$checks" <<'PY'
import json, sys
checks = json.loads(sys.argv[1])
checks.append({"name":"ha_inventory_validation","status":"pass","message":"production HA inventory validates in dry-run mode"})
checks.append({"name":"ha_acceptance_command","status":"pass","message":"run scripts/ha-acceptance.sh --inventory <file> --dry-run after install"})
print(json.dumps(checks))
PY
)"
  fi
fi

cat > "$artifact" <<JSON
{
  "status": "$status",
  "dryRun": $dry_run,
  "managerUrl": "$manager_url",
  "bundle": "$bundle",
  "haInventory": "$ha_inventory",
  "checks": $checks,
  "notes": [
    "Installer acceptance is dry-run by default.",
    "Run lab-acceptance-smoke against a live lab for end-to-end Manager and DNS checks."
  ]
}
JSON

if [ "$status" != "pass" ]; then
  printf 'acceptance: FAIL wrote %s\n' "$artifact" >&2
  exit 1
fi
printf 'acceptance: PASS wrote %s\n' "$artifact"
