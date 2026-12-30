#!/usr/bin/env bash
set -euo pipefail

bundle="."
dry_run=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --bundle) bundle="$2"; shift 2 ;;
    --dry-run) dry_run=true; shift ;;
    *) printf 'save-images: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

images_file="$bundle/images/images.txt"
archive_dir="$bundle/images/image-archives"
if [ ! -f "$images_file" ]; then
  printf 'save-images: missing image list: %s\n' "$images_file" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf 'save-images: python3 is required for archive custody checks\n' >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  printf 'save-images: docker is required\n' >&2
  exit 1
fi

validate_image_inputs() {
  python3 - "$images_file" "$archive_dir" <<'PY'
import stat
import sys
from pathlib import Path

images_file = Path(sys.argv[1])
archive_dir = Path(sys.argv[2])
images_dir = images_file.parent

try:
    images_dir_info = images_dir.lstat()
except FileNotFoundError:
    print(f"save-images: missing image directory: {images_dir}", file=sys.stderr)
    sys.exit(1)
if stat.S_ISLNK(images_dir_info.st_mode) or not stat.S_ISDIR(images_dir_info.st_mode):
    print(f"save-images: image directory is unsafe: {images_dir}", file=sys.stderr)
    sys.exit(1)
if images_dir_info.st_mode & 0o022:
    print(
        f"save-images: image directory must not be group/world writable: {images_dir}",
        file=sys.stderr,
    )
    sys.exit(1)

try:
    images_file_info = images_file.lstat()
except FileNotFoundError:
    print(f"save-images: missing image list: {images_file}", file=sys.stderr)
    sys.exit(1)
if stat.S_ISLNK(images_file_info.st_mode) or not stat.S_ISREG(images_file_info.st_mode):
    print(
        f"save-images: image list must be a regular non-symlink file: {images_file}",
        file=sys.stderr,
    )
    sys.exit(1)
if images_file_info.st_nlink != 1:
    print(f"save-images: image list must not be hardlinked: {images_file}", file=sys.stderr)
    sys.exit(1)
if images_file_info.st_mode & 0o022:
    print(
        f"save-images: image list must not be group/world writable: {images_file}",
        file=sys.stderr,
    )
    sys.exit(1)

if archive_dir.exists() or archive_dir.is_symlink():
    archive_dir_info = archive_dir.lstat()
    if stat.S_ISLNK(archive_dir_info.st_mode) or not stat.S_ISDIR(archive_dir_info.st_mode):
        print(f"save-images: image archive directory is unsafe: {archive_dir}", file=sys.stderr)
        sys.exit(1)
    if archive_dir_info.st_mode & 0o022:
        print(
            f"save-images: image archive directory must not be group/world writable: {archive_dir}",
            file=sys.stderr,
        )
        sys.exit(1)
PY
}

validate_archive_output() {
  python3 - "$1" <<'PY'
import stat
import sys
from pathlib import Path

path = Path(sys.argv[1])
if path.exists() or path.is_symlink():
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        print(f"save-images: archive output path is unsafe: {path}", file=sys.stderr)
        sys.exit(1)
    if info.st_nlink != 1:
        print(f"save-images: archive output must not be hardlinked: {path}", file=sys.stderr)
        sys.exit(1)
    if info.st_mode & 0o022:
        print(
            f"save-images: archive output must not be group/world writable: {path}",
            file=sys.stderr,
        )
        sys.exit(1)
PY
}

validate_image_inputs
mkdir -p "$archive_dir"
while IFS= read -r image; do
  image="${image%%#*}"
  image="$(printf '%s' "$image" | xargs)"
  [ -n "$image" ] || continue
  archive="$archive_dir/$(printf '%s' "$image" | tr '/:' '__').tar"
  validate_archive_output "$archive"
  if [ "$dry_run" = true ]; then
    printf 'save-images: dry-run would save %s -> %s\n' "$image" "$archive"
  else
    docker image inspect "$image" >/dev/null
    docker save "$image" -o "$archive"
    printf 'save-images: saved %s -> %s\n' "$image" "$archive"
  fi
done < "$images_file"

printf 'save-images: PASS\n'
