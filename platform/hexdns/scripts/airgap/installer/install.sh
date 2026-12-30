#!/usr/bin/env bash
set -euo pipefail

bundle="."
mode="compose-lab"
install_dir="${HEXDNS_INSTALL_DIR:-/opt/hexdns}"
yes=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --bundle) bundle="$2"; shift 2 ;;
    --mode) mode="$2"; shift 2 ;;
    --install-dir) install_dir="$2"; shift 2 ;;
    --yes) yes=true; shift ;;
    --dry-run) yes=false; shift ;;
    *) printf 'install: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  printf 'install: python3 is required for bundle custody checks\n' >&2
  exit 1
fi

python3 - "$bundle" <<'PY'
import stat
import sys
from pathlib import Path

bundle = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"install: {message}", file=sys.stderr)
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
require_copy_tree(bundle / "bin", "bundle bin directory")
require_copy_tree(bundle / "deploy", "bundle deploy directory")
require_copy_tree(bundle / "scripts", "script directory")
require_copy_tree(bundle / "docs", "bundle docs directory")
require_file(bundle / "manifest.json", "manifest")
require_file(bundle / "scripts" / "verify-bundle.sh", "bundle verifier", executable=True)
require_file(bundle / "scripts" / "preflight.sh", "bundle preflight", executable=True)
PY

"$bundle/scripts/verify-bundle.sh" "$bundle"
"$bundle/scripts/preflight.sh" --bundle "$bundle" --mode "$mode" --install-dir "$install_dir"

if [ "$yes" != true ]; then
  printf 'install: DRY-RUN would install %s to %s in mode %s\n' "$bundle" "$install_dir" "$mode"
  printf 'install: DRY-RUN acceptance command: %s/scripts/acceptance.sh --bundle %s\n' "$bundle" "$bundle"
  exit 0
fi

python3 - "$install_dir" <<'PY'
import stat
import sys
from pathlib import Path

install_dir = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"install: {message}", file=sys.stderr)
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

require_directory_path(install_dir, "install directory", existing=False)
PY

if [ -e "$install_dir" ] && [ -n "$(find "$install_dir" -mindepth 1 -maxdepth 1 2>/dev/null)" ]; then
  printf 'install: install directory is not empty; run upgrade instead or choose another directory\n' >&2
  exit 1
fi

mkdir -p "$install_dir/bin" "$install_dir/deploy" "$install_dir/scripts" "$install_dir/docs"
cp -R "$bundle/bin/." "$install_dir/bin/"
cp -R "$bundle/deploy/." "$install_dir/deploy/"
cp -R "$bundle/scripts/." "$install_dir/scripts/"
cp -R "$bundle/docs/." "$install_dir/docs/"
cp "$bundle/manifest.json" "$install_dir/install-manifest.json"
printf 'install: PASS installed to %s\n' "$install_dir"
printf 'install: next run %s/scripts/acceptance.sh --bundle %s\n' "$install_dir" "$install_dir"
