#!/usr/bin/env bash
set -euo pipefail

manifest_path="${1:-}"
bundle_dir="${2:-}"

if [ -z "$manifest_path" ]; then
  printf 'usage: %s <manifest-path> [bundle-dir]\n' "$0" >&2
  exit 2
fi
if [ ! -f "$manifest_path" ]; then
  printf 'verify-artifact-manifest: manifest does not exist: %s\n' "$manifest_path" >&2
  exit 1
fi
if [ -z "$bundle_dir" ]; then
  bundle_dir="$(dirname "$manifest_path")"
fi

python3 - "$manifest_path" "$bundle_dir" <<'PY'
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

manifest_input = Path(sys.argv[1])
bundle_input = Path(sys.argv[2])

failures = []

try:
    if bundle_input.is_symlink() or not bundle_input.is_dir():
        raise ValueError
    bundle_root = bundle_input.resolve(strict=True)
except (OSError, ValueError):
    print("verify-artifact-manifest: bundle directory is unsafe", file=sys.stderr)
    raise SystemExit(1)

try:
    manifest_resolved = manifest_input.resolve(strict=False)
    manifest_resolved.relative_to(bundle_root)
    if (
        manifest_input.is_symlink()
        or not manifest_input.is_file()
        or manifest_input.stat().st_nlink != 1
        or stat.S_IMODE(manifest_input.stat().st_mode) & 0o022
    ):
        raise ValueError
except (OSError, ValueError):
    print("verify-artifact-manifest: manifest control file is unsafe", file=sys.stderr)
    raise SystemExit(1)

with open(manifest_resolved, "r", encoding="utf-8") as handle:
    manifest = json.load(handle)

for artifact in manifest.get("artifacts", []):
    rel = artifact.get("path") or artifact.get("name")
    if not rel:
        failures.append("artifact missing path")
        continue
    if (
        not isinstance(rel, str)
        or rel.startswith("/")
        or rel == "."
        or rel.startswith("../")
        or "/../" in rel
        or rel.endswith("/..")
    ):
        failures.append(f"{rel}: path escapes bundle")
        continue
    full = bundle_root / rel
    try:
        resolved = full.resolve(strict=False)
        resolved.relative_to(bundle_root)
        observed = full.stat()
    except OSError:
        failures.append(f"{rel}: missing")
        continue
    except ValueError:
        failures.append(f"{rel}: path escapes bundle")
        continue
    if full.is_symlink() or not full.is_file() or observed.st_nlink != 1:
        failures.append(f"{rel}: artifact must be a regular non-symlink file")
        continue
    if stat.S_IMODE(observed.st_mode) & 0o022:
        failures.append(f"{rel}: artifact file is writable by group or other")
        continue
    with open(full, "rb") as handle:
        actual = hashlib.sha256(handle.read()).hexdigest()
    expected = artifact.get("checksumSha256")
    if actual != expected:
        failures.append(f"{rel}: checksum mismatch")

if failures:
    for failure in failures:
        print(f"verify-artifact-manifest: {failure}", file=sys.stderr)
    sys.exit(1)

print(f"verify-artifact-manifest: PASS {len(manifest.get('artifacts', []))} artifacts")
PY
