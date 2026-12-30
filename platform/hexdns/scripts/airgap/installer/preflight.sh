#!/usr/bin/env bash
set -euo pipefail

bundle="."
mode="compose-lab"
install_dir="${HEXDNS_INSTALL_DIR:-/opt/hexdns}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --bundle) bundle="$2"; shift 2 ;;
    --mode) mode="$2"; shift 2 ;;
    --install-dir) install_dir="$2"; shift 2 ;;
    *) printf 'preflight: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

failures=0
warn() { printf 'preflight: WARNING: %s\n' "$*"; }
fail() { printf 'preflight: FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }

if ! command -v python3 >/dev/null 2>&1; then
  fail "python3 is required for bundle custody checks"
else
  if ! python3 - "$bundle" <<'PY'
import stat
import sys
from pathlib import Path

bundle = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"preflight: FAIL: {message}", file=sys.stderr)
    sys.exit(1)

def require_directory_path(path: Path, label: str) -> None:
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
            reject(f"{label} missing: {path}")

def require_directory(path: Path, label: str) -> None:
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
PY
  then
    failures=$((failures + 1))
  fi
fi

case "$mode" in
  compose-lab|single-node-dev) ;;
  *) fail "unsupported install mode: $mode" ;;
esac

for tool in sh tar gzip python3; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool missing: $tool"
done

if [ "$failures" -gt 0 ]; then
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  warn "docker not found; compose-lab install cannot run until Docker is installed"
fi
if ! docker compose version >/dev/null 2>&1; then
  warn "docker compose not available; compose-lab install cannot run until Compose is installed"
fi

free_kb="$(df -Pk "$(dirname "$install_dir")" 2>/dev/null | awk 'NR==2 {print $4}')"
if [ -n "${free_kb:-}" ] && [ "$free_kb" -lt 1048576 ]; then
  warn "less than 1 GiB free near install directory"
fi

if [ "$failures" -gt 0 ]; then
  exit 1
fi
printf 'preflight: PASS bundle=%s mode=%s install_dir=%s\n' "$bundle" "$mode" "$install_dir"
