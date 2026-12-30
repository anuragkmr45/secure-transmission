#!/usr/bin/env bash
set -euo pipefail

bundle="."
install_dir="${HEXDNS_INSTALL_DIR:-/opt/hexdns}"
yes=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --bundle) bundle="$2"; shift 2 ;;
    --install-dir) install_dir="$2"; shift 2 ;;
    --yes) yes=true; shift ;;
    --dry-run) yes=false; shift ;;
    *) printf 'upgrade: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  printf 'upgrade: python3 is required for bundle custody checks\n' >&2
  exit 1
fi

python3 - "$bundle" <<'PY'
import stat
import sys
from pathlib import Path

bundle = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"upgrade: {message}", file=sys.stderr)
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

def require_copy_tree(path: Path, label: str) -> None:
    require_directory(path, label)
    for entry in sorted(path.rglob("*")):
        try:
            info = entry.lstat()
        except FileNotFoundError:
            reject(f"{label} contains a missing entry: {entry}")
        rel = entry.relative_to(path)
        if stat.S_ISLNK(info.st_mode):
            reject(f"{label} contains unsafe link: {rel}")
        if stat.S_ISDIR(info.st_mode):
            if info.st_mode & 0o022:
                reject(f"{label} directory must not be group/world writable: {rel}")
            continue
        if not stat.S_ISREG(info.st_mode):
            reject(f"{label} contains non-regular entry: {rel}")
        if info.st_nlink != 1:
            reject(f"{label} file must not be hardlinked: {rel}")
        if info.st_mode & 0o022:
            reject(f"{label} file must not be group/world writable: {rel}")

require_directory_path(bundle, "bundle directory")
require_copy_tree(bundle / "scripts", "script directory")
require_file(bundle / "scripts" / "verify-bundle.sh", "bundle verifier", executable=True)
require_copy_tree(bundle / "bin", "bundle bin directory")
require_file(bundle / "manifest.json", "manifest")
PY

"$bundle/scripts/verify-bundle.sh" "$bundle"
backup_dir="$install_dir/backups/pre-upgrade-$(date +%Y%m%d%H%M%S)"

if [ "$yes" != true ]; then
  printf 'upgrade: DRY-RUN would create pre-upgrade backup at %s and copy new binaries\n' "$backup_dir"
  exit 0
fi

python3 - "$install_dir" <<'PY'
import stat
import sys
from pathlib import Path

install_dir = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"upgrade: {message}", file=sys.stderr)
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

backups = install_dir / "backups"
if backups.exists() or backups.is_symlink():
    backup_info = backups.lstat()
    if stat.S_ISLNK(backup_info.st_mode) or not stat.S_ISDIR(backup_info.st_mode):
        reject(f"backup directory is unsafe: {backups}")
    if backup_info.st_mode & 0o022:
        reject(f"backup directory must not be group/world writable: {backups}")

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
mkdir -p "$backup_dir"
[ -f "$install_dir/install-manifest.json" ] && cp "$install_dir/install-manifest.json" "$backup_dir/install-manifest.json"
cp -R "$bundle/bin/." "$install_dir/bin/"
cp "$bundle/manifest.json" "$install_dir/install-manifest.json"
printf 'upgrade: PASS upgraded %s\n' "$install_dir"
