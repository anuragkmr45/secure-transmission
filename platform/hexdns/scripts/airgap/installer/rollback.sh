#!/usr/bin/env bash
set -euo pipefail

install_dir="${HEXDNS_INSTALL_DIR:-/opt/hexdns}"
rollback_manifest=""
yes=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --install-dir) install_dir="$2"; shift 2 ;;
    --manifest) rollback_manifest="$2"; shift 2 ;;
    --yes) yes=true; shift ;;
    --dry-run) yes=false; shift ;;
    *) printf 'rollback: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

if [ -z "$rollback_manifest" ]; then
  printf 'rollback: --manifest is required\n' >&2
  exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf 'rollback: python3 is required for rollback custody checks\n' >&2
  exit 1
fi

python3 - "$rollback_manifest" <<'PY'
import stat
import sys
from pathlib import Path

manifest = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"rollback: {message}", file=sys.stderr)
    sys.exit(1)

def require_file_path(path: Path, label: str) -> None:
    target = path if path.is_absolute() else Path.cwd() / path
    current = Path(target.anchor) if target.anchor else Path(".")
    parts = target.parts[1:] if target.anchor else target.parts
    for index, part in enumerate(parts):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            reject(f"{label} missing: {path}")
        is_final = index == len(parts) - 1
        if not is_final:
            if stat.S_ISLNK(info.st_mode):
                if info.st_uid == 0 and not (info.st_mode & 0o022):
                    continue
                reject(f"{label} path is unsafe: {path}")
            if not stat.S_ISDIR(info.st_mode):
                reject(f"{label} path is unsafe: {path}")
            if info.st_mode & 0o022:
                reject(f"{label} path must not include group/world writable directories: {path}")
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            reject(f"{label} must be a regular non-symlink file: {path}")
        if info.st_nlink != 1:
            reject(f"{label} must not be hardlinked: {path}")
        if info.st_mode & 0o022:
            reject(f"{label} must not be group/world writable: {path}")

require_file_path(manifest, "rollback manifest")
PY

if [ "$yes" != true ]; then
  printf 'rollback: DRY-RUN would restore install metadata from %s into %s\n' "$rollback_manifest" "$install_dir"
  exit 0
fi

python3 - "$install_dir" <<'PY'
import stat
import sys
from pathlib import Path

install_dir = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"rollback: {message}", file=sys.stderr)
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

require_directory_path(install_dir, "install directory", existing=True)

manifest = install_dir / "install-manifest.json"
if manifest.exists() or manifest.is_symlink():
    manifest_info = manifest.lstat()
    if stat.S_ISLNK(manifest_info.st_mode) or not stat.S_ISREG(manifest_info.st_mode):
        reject(f"install manifest destination is unsafe: {manifest}")
    if manifest_info.st_nlink != 1:
        reject(f"install manifest destination must not be hardlinked: {manifest}")
    if manifest_info.st_mode & 0o022:
        reject(f"install manifest destination must not be group/world writable: {manifest}")
PY

cp "$rollback_manifest" "$install_dir/install-manifest.json"
printf 'rollback: PASS restored install manifest\n'
