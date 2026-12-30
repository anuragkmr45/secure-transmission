#!/usr/bin/env bash
set -euo pipefail

bundle="."
dry_run=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --bundle) bundle="$2"; shift 2 ;;
    --dry-run) dry_run=true; shift ;;
    *) printf 'load-images: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

archive_dir="$bundle/images/image-archives"
if [ ! -d "$archive_dir" ]; then
  printf 'load-images: missing image archive directory: %s\n' "$archive_dir" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf 'load-images: python3 is required for archive custody checks\n' >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  printf 'load-images: docker is required\n' >&2
  exit 1
fi

validate_archive_dir() {
  python3 - "$1" <<'PY'
import stat
import sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    mode = path.lstat().st_mode
except FileNotFoundError:
    print(f"load-images: missing image archive directory: {path}", file=sys.stderr)
    sys.exit(1)
if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
    print(f"load-images: image archive directory is unsafe: {path}", file=sys.stderr)
    sys.exit(1)
if mode & 0o022:
    print(
        f"load-images: image archive directory must not be group/world writable: {path}",
        file=sys.stderr,
    )
    sys.exit(1)
PY
}

validate_archive_file() {
  python3 - "$1" <<'PY'
import stat
import sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    mode = path.lstat().st_mode
except FileNotFoundError:
    print(f"load-images: missing image archive: {path}", file=sys.stderr)
    sys.exit(1)
if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
    print(
        f"load-images: image archive must be a regular non-symlink file: {path}",
        file=sys.stderr,
    )
    sys.exit(1)
info = path.stat()
if info.st_nlink != 1:
    print(f"load-images: image archive must not be hardlinked: {path}", file=sys.stderr)
    sys.exit(1)
if info.st_mode & 0o022:
    print(
        f"load-images: image archive must not be group/world writable: {path}",
        file=sys.stderr,
    )
    sys.exit(1)
PY
}

validate_archive_dir "$archive_dir"
found=false
for archive in "$archive_dir"/*.tar; do
  [ -e "$archive" ] || continue
  validate_archive_file "$archive"
  found=true
  if [ "$dry_run" = true ]; then
    printf 'load-images: dry-run would load %s\n' "$archive"
  else
    docker load -i "$archive"
  fi
done

if [ "$found" = false ]; then
  printf 'load-images: no image archives present; dry-run foundation is valid but production bundle must include archives\n'
fi
printf 'load-images: PASS\n'
