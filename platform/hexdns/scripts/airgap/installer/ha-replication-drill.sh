#!/usr/bin/env bash
set -euo pipefail
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INVENTORY=""
OUT_DIR="${HEXDNS_AIRGAP_WORK_DIR:-.hexdns-airgap-work}/ha-runbooks"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --inventory|--topology) INVENTORY="${2:-}"; shift 2 ;;
    --dry-run) shift ;;
    *) printf 'ha-replication-drill: ERROR: unknown argument %s\n' "$1" >&2; exit 2 ;;
  esac
done
[ -n "$INVENTORY" ] || { printf 'ha-replication-drill: ERROR: --inventory is required\n' >&2; exit 2; }
if ! command -v python3 >/dev/null 2>&1; then
  printf 'ha-replication-drill: ERROR: python3 is required for work-root custody checks\n' >&2
  exit 1
fi

python3 - "${HEXDNS_AIRGAP_WORK_DIR:-.hexdns-airgap-work}" <<'PY'
import stat
import sys
from pathlib import Path

work_root = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"ha-replication-drill: ERROR: {message}", file=sys.stderr)
    sys.exit(1)

def require_directory_path(path: Path, label: str, *, existing: bool) -> None:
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
        elif existing:
            reject(f"{label} missing: {path}")
            return

require_directory_path(work_root, "work root", existing=False)
PY
mkdir -p "$OUT_DIR"
"$script_dir/validate-ha-inventory.sh" --inventory "$INVENTORY" >/dev/null
printf '{"status":"pass","mode":"dry-run","drill":"replication","mutated":false}\n' > "$OUT_DIR/ha-replication-drill.json"
printf 'ha-replication-drill: dry-run replication drill plan passed for %s\n' "$INVENTORY"
