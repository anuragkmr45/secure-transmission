#!/usr/bin/env bash
set -euo pipefail

install_dir="${HEXDNS_INSTALL_DIR:-/opt/hexdns}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --install-dir) install_dir="$2"; shift 2 ;;
    *) printf 'verify-install: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  printf 'verify-install: python3 is required for install custody checks\n' >&2
  exit 1
fi

python3 - "$install_dir" <<'PY'
import stat
import sys
from pathlib import Path

install_dir = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"verify-install: {message}", file=sys.stderr)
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

require_directory_path(install_dir, "install directory")
require_directory(install_dir / "bin", "install bin directory")
require_file(install_dir / "bin" / "hexdns-manager", "manager binary", executable=True)
require_file(install_dir / "bin" / "hexdns-agent", "agent binary", executable=True)
require_file(install_dir / "install-manifest.json", "install manifest")
PY
printf 'verify-install: acceptance command: %s/scripts/acceptance.sh --bundle %s\n' "$install_dir" "$install_dir"
printf 'verify-install: PASS %s\n' "$install_dir"
