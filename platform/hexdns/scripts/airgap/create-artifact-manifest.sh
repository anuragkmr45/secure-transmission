#!/usr/bin/env bash
set -euo pipefail

bundle_dir="${1:-}"
manifest_path="${2:-}"

if [ -z "$bundle_dir" ]; then
  printf 'usage: %s <bundle-dir> [manifest-path]\n' "$0" >&2
  exit 2
fi
if [ ! -d "$bundle_dir" ]; then
  printf 'create-artifact-manifest: bundle directory does not exist: %s\n' "$bundle_dir" >&2
  exit 1
fi
if [ -z "$manifest_path" ]; then
  manifest_path="$bundle_dir/artifact-manifest.json"
fi

python3 - "$bundle_dir" "$manifest_path" <<'PY'
import datetime
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

bundle_input = Path(sys.argv[1])
manifest_input = Path(sys.argv[2])

try:
    if bundle_input.is_symlink() or not bundle_input.is_dir():
        raise ValueError
    bundle_root = bundle_input.resolve(strict=True)
except (OSError, ValueError):
    print("create-artifact-manifest: bundle directory is unsafe", file=sys.stderr)
    raise SystemExit(1)

try:
    manifest_resolved = manifest_input.resolve(strict=False)
    if manifest_resolved == bundle_root:
        raise ValueError
    manifest_resolved.relative_to(bundle_root)

    current = Path(os.path.abspath(manifest_input))
    while current != current.parent:
        if current.resolve(strict=False) == bundle_root:
            break
        if current.is_symlink():
            raise ValueError
        current = current.parent
    else:
        raise ValueError

    if manifest_input.exists() or manifest_input.is_symlink():
        observed = manifest_input.stat()
        if (
            manifest_input.is_symlink()
            or not manifest_input.is_file()
            or observed.st_nlink != 1
            or stat.S_IMODE(observed.st_mode) & 0o022
        ):
            raise ValueError
except (OSError, ValueError):
    print("create-artifact-manifest: manifest output path is unsafe", file=sys.stderr)
    raise SystemExit(1)

bundle_dir = str(bundle_root)
manifest_path = str(manifest_resolved)
manifest_rel = os.path.relpath(manifest_path, bundle_dir)

def kind_for(path: str) -> str:
    first = path.split("/", 1)[0]
    return {
        "bin": "binary",
        "docs": "documentation",
        "migrations": "migration",
        "openapi": "contract",
        "deploy": "deployment",
        "scripts": "script",
        "licenses": "license",
        "metadata": "metadata",
    }.get(first, "artifact")

artifacts = []
for root, _, files in os.walk(bundle_dir):
    for filename in files:
        full = os.path.join(root, filename)
        rel = os.path.relpath(full, bundle_dir).replace(os.sep, "/")
        if rel == manifest_rel.replace(os.sep, "/") or rel == ".DS_Store":
            continue
        with open(full, "rb") as handle:
            body = handle.read()
        artifacts.append({
            "name": rel,
            "path": rel,
            "kind": kind_for(rel),
            "sizeBytes": len(body),
            "checksumSha256": hashlib.sha256(body).hexdigest(),
        })

artifacts.sort(key=lambda item: item["path"])
manifest = {
    "manifestVersion": "hexdns.offline/v1",
    "bundleName": os.path.basename(bundle_dir.rstrip(os.sep)),
    "createdAt": datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z"),
    "artifacts": artifacts,
    "signature": "",
    "metadata": {
        "installerImplemented": False,
        "signingImplemented": False,
        "notes": "Slice 10 dev offline artifact foundation; production installer/signing/image mirroring are future work.",
    },
}
os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
with open(manifest_path, "w", encoding="utf-8") as handle:
    json.dump(manifest, handle, indent=2)
    handle.write("\n")
print(manifest_path)
PY
