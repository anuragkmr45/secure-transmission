#!/usr/bin/env bash
set -euo pipefail

bundle="${1:-.}"
rpm="$bundle/packages/package-list.rpm.txt"
deb="$bundle/packages/package-list.deb.txt"
packages_dir="$bundle/packages"

if [ ! -f "$rpm" ] || [ ! -f "$deb" ]; then
  printf 'verify-packages: package list files are missing under %s/packages\n' "$bundle" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf 'verify-packages: python3 is required for package custody checks\n' >&2
  exit 1
fi

validate_package_custody() {
  python3 - "$bundle" "$packages_dir" "$rpm" "$deb" <<'PY'
import stat
import sys
from pathlib import Path

bundle = Path(sys.argv[1])
packages_dir = Path(sys.argv[2])
package_lists = [Path(path) for path in sys.argv[3:]]

def reject(message: str) -> None:
    print(f"verify-packages: {message}", file=sys.stderr)
    sys.exit(1)

try:
    bundle_info = bundle.lstat()
except FileNotFoundError:
    reject(f"missing bundle directory: {bundle}")
if stat.S_ISLNK(bundle_info.st_mode) or not stat.S_ISDIR(bundle_info.st_mode):
    reject(f"bundle directory is unsafe: {bundle}")
if bundle_info.st_mode & 0o022:
    reject(f"bundle directory must not be group/world writable: {bundle}")

try:
    packages_info = packages_dir.lstat()
except FileNotFoundError:
    reject(f"missing package directory: {packages_dir}")
if stat.S_ISLNK(packages_info.st_mode) or not stat.S_ISDIR(packages_info.st_mode):
    reject(f"package directory is unsafe: {packages_dir}")
if packages_info.st_mode & 0o022:
    reject(f"package directory must not be group/world writable: {packages_dir}")

for path in package_lists:
    try:
        info = path.lstat()
    except FileNotFoundError:
        reject(f"missing package list: {path}")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        reject(f"package list must be a regular non-symlink file: {path}")
    if info.st_nlink != 1:
        reject(f"package list must not be hardlinked: {path}")
    if info.st_mode & 0o022:
        reject(f"package list must not be group/world writable: {path}")
PY
}

validate_package_custody

for path in "$rpm" "$deb"; do
  if ! grep -qx 'Network fetch allowed: no' "$path" \
    || ! grep -qx 'Package list completeness: bounded placeholder' "$path" \
    || ! grep -qx 'Package archives included: no' "$path" \
    || ! grep -qx 'Production release gate: approved offline package mirror required' "$path"; then
    printf 'verify-packages: package list placeholder metadata is incomplete: %s\n' "$path" >&2
    exit 1
  fi
  if grep -Eqx 'Package list completeness: complete|Package archives included: yes|Production release gate: complete' "$path"; then
    printf 'verify-packages: package list placeholder must not claim completeness: %s\n' "$path" >&2
    exit 1
  fi
done

printf 'verify-packages: PASS package mirror placeholders present; production RPM/DEB mirroring is future work\n'
