#!/usr/bin/env bash
set -euo pipefail

bundle="${1:-.}"
images_file="$bundle/images/images.txt"
archive_dir="$bundle/images/image-archives"

if [ ! -f "$images_file" ]; then
  printf 'verify-images: missing image list: %s\n' "$images_file" >&2
  exit 1
fi
if [ ! -d "$archive_dir" ]; then
  printf 'verify-images: missing image archive directory: %s\n' "$archive_dir" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf 'verify-images: python3 is required for archive custody checks\n' >&2
  exit 1
fi

validate_image_artifacts() {
  python3 - "$images_file" "$archive_dir" <<'PY'
import stat
import sys
from pathlib import Path

images_file = Path(sys.argv[1])
archive_dir = Path(sys.argv[2])
try:
    images_file_info = images_file.lstat()
except FileNotFoundError:
    print(f"verify-images: missing image list: {images_file}", file=sys.stderr)
    sys.exit(1)
if stat.S_ISLNK(images_file_info.st_mode) or not stat.S_ISREG(images_file_info.st_mode):
    print(
        f"verify-images: image list must be a regular non-symlink file: {images_file}",
        file=sys.stderr,
    )
    sys.exit(1)
if images_file_info.st_nlink != 1:
    print(f"verify-images: image list must not be hardlinked: {images_file}", file=sys.stderr)
    sys.exit(1)
if images_file_info.st_mode & 0o022:
    print(
        f"verify-images: image list must not be group/world writable: {images_file}",
        file=sys.stderr,
    )
    sys.exit(1)

try:
    archive_dir_info = archive_dir.lstat()
except FileNotFoundError:
    print(f"verify-images: missing image archive directory: {archive_dir}", file=sys.stderr)
    sys.exit(1)
if stat.S_ISLNK(archive_dir_info.st_mode) or not stat.S_ISDIR(archive_dir_info.st_mode):
    print(f"verify-images: image archive directory is unsafe: {archive_dir}", file=sys.stderr)
    sys.exit(1)
if archive_dir_info.st_mode & 0o022:
    print(
        f"verify-images: image archive directory must not be group/world writable: {archive_dir}",
        file=sys.stderr,
    )
    sys.exit(1)

for archive in sorted(archive_dir.glob("*.tar")):
    info = archive.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        print(
            f"verify-images: image archive must be a regular non-symlink file: {archive}",
            file=sys.stderr,
        )
        sys.exit(1)
    if info.st_nlink != 1:
        print(f"verify-images: image archive must not be hardlinked: {archive}", file=sys.stderr)
        sys.exit(1)
    if info.st_mode & 0o022:
        print(
            f"verify-images: image archive must not be group/world writable: {archive}",
            file=sys.stderr,
        )
        sys.exit(1)
PY
}

validate_image_artifacts

count="$(grep -vE '^\s*(#|$)' "$images_file" | wc -l | xargs)"
printf 'verify-images: PASS image list has %s runtime entries; archives are optional in Slice 11\n' "$count"
