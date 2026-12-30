#!/usr/bin/env bash
set -euo pipefail

bundle="${1:-.}"
if [ ! -d "$bundle" ]; then
  printf 'verify-bundle: bundle directory does not exist\n' >&2
  exit 1
fi

manifest="$bundle/manifest.json"
script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
artifact_verifier="${HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER:-}"
if [ -z "$artifact_verifier" ]; then
  printf 'verify-bundle: HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER is required\n' >&2
  exit 1
fi
artifact_verifier="$(python3 - "$bundle" "$artifact_verifier" <<'PY'
import pathlib
import stat
import sys

try:
    bundle = pathlib.Path(sys.argv[1]).resolve(strict=True)
    supplied = pathlib.Path(sys.argv[2])
    target = supplied if supplied.is_absolute() else pathlib.Path.cwd() / supplied
    current = pathlib.Path(target.anchor) if target.anchor else pathlib.Path(".")
    parts = target.parts[1:-1] if target.anchor else target.parts[:-1]
    for part in parts:
        current = current / part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid == 0 and not (info.st_mode & 0o022):
                continue
            raise ValueError("path")
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("regular")
        if info.st_mode & 0o022:
            raise ValueError("directory")
    if target.is_symlink() or not target.is_file():
        raise ValueError("regular")
    verifier = target.resolve(strict=True)
    if verifier.stat().st_nlink != 1:
        raise ValueError("hardlink")
    if verifier.stat().st_mode & 0o022:
        raise ValueError("mode")
    if verifier.parent.stat().st_mode & 0o022:
        raise ValueError("directory")
    try:
        verifier.relative_to(bundle)
    except ValueError:
        pass
    else:
        raise ValueError("inside")
except OSError:
    print("verify-bundle: trusted verifier must be a regular file outside the bundle", file=sys.stderr)
    raise SystemExit(1)
except ValueError as exc:
    if str(exc) == "path":
        print("verify-bundle: trusted verifier path is unsafe", file=sys.stderr)
        raise SystemExit(1)
    if str(exc) == "mode":
        print("verify-bundle: trusted verifier must not be group or world writable", file=sys.stderr)
        raise SystemExit(1)
    if str(exc) == "hardlink":
        print("verify-bundle: trusted verifier must be a file with one link", file=sys.stderr)
        raise SystemExit(1)
    if str(exc) == "directory":
        print("verify-bundle: trusted verifier custody directory must not be group or world writable", file=sys.stderr)
        raise SystemExit(1)
    print("verify-bundle: trusted verifier must be a regular file outside the bundle", file=sys.stderr)
    raise SystemExit(1)
print(verifier)
PY
)"

read_bool_env() {
  local name="$1"
  local default="$2"
  local value="${!name:-$default}"
  case "$value" in
    true|false) printf '%s\n' "$value" ;;
    *)
      printf 'verify-bundle: %s must be true or false\n' "$name" >&2
      exit 1
      ;;
  esac
}

bundle_signing_required="$(read_bool_env HEXDNS_BUNDLE_SIGNING_REQUIRED false)"

# Validate the complete metadata/checksum/file inventory before executing any
# candidate binary. The same trusted helper repeats this check before probing.
python3 "$artifact_verifier" bundle-metadata --bundle "$bundle"

python3 - "$bundle" <<'PY'
import os
import re
import stat
import sys

bundle = os.path.abspath(sys.argv[1])
literal_markers = [
    "hexdns-" + "lab-admin-change-me",
    "lab-" + "api-key",
    "hexdns-" + "lab-only",
    "pdns-" + "lab-only",
]
secret_patterns = [
    re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
    re.compile(r"\bhexdns_(?:sess|tok|node|enroll)_[0-9a-f]{64}\b", re.IGNORECASE),
]
failures = []
for root, dirs, files in os.walk(bundle, followlinks=False):
    for name in [*dirs, *files]:
        full = os.path.join(root, name)
        mode = os.lstat(full).st_mode
        if stat.S_ISLNK(mode):
            failures.append("bundle contains a symlink")
    for name in files:
        full = os.path.join(root, name)
        rel = os.path.relpath(full, bundle)
        try:
            data = open(full, "rb").read()
        except OSError:
            failures.append(f"{rel}: unreadable artifact")
            continue
        text = data.decode("utf-8", errors="ignore")
        # Compiled binaries legitimately contain defensive redaction-marker
        # constants. Literal lab markers are therefore a text-artifact rule;
        # credential-shaped tokens and private-key material remain forbidden in
        # both text and NUL-containing artifacts.
        if b"\x00" not in data and any(marker in text for marker in literal_markers):
            failures.append(f"{rel}: forbidden development secret marker")
            continue
        if any(pattern.search(text) for pattern in secret_patterns):
            failures.append(f"{rel}: forbidden secret pattern")
for failure in failures:
    print(f"verify-bundle: {failure}", file=sys.stderr)
if failures:
    sys.exit(1)
print("verify-bundle: secret scan PASS")
PY

signature_enabled="$(python3 - "$manifest" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        manifest = json.load(handle)
    enabled = manifest.get("signature", {}).get("enabled")
    if not isinstance(enabled, bool):
        raise ValueError
except (OSError, UnicodeError, json.JSONDecodeError, ValueError, TypeError):
    print("verify-bundle: invalid signature metadata", file=sys.stderr)
    raise SystemExit(1)
print("true" if enabled else "false")
PY
)"
if [ "$signature_enabled" = "true" ]; then
  public_key="${HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE:-}"
  if [ -z "$public_key" ] || [ -L "$public_key" ] || [ ! -f "$public_key" ]; then
    printf 'verify-bundle: signature public key must be a regular non-symlink file\n' >&2
    exit 1
  fi
  if [ ! -r "$public_key" ]; then
    printf 'verify-bundle: signature enabled but the public key file is missing\n' >&2
    exit 1
  fi
  public_key="$(python3 - "$bundle" "$public_key" <<'PY'
from pathlib import Path
import stat
import sys

bundle = Path(sys.argv[1]).resolve(strict=True)
key = Path(sys.argv[2])
try:
    target = key if key.is_absolute() else Path.cwd() / key
    current = Path(target.anchor) if target.anchor else Path(".")
    parts = target.parts[1:-1] if target.anchor else target.parts[:-1]
    for part in parts:
        current = current / part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid == 0 and not (info.st_mode & 0o022):
                continue
            raise ValueError("path")
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("regular")
        if info.st_mode & 0o022:
            raise ValueError("directory")
    if target.is_symlink() or not target.is_file():
        raise ValueError("regular")
    resolved = target.resolve(strict=True)
    if resolved.stat().st_nlink != 1:
        raise ValueError("hardlink")
    if resolved.stat().st_mode & 0o022:
        raise ValueError("mode")
    if resolved.parent.stat().st_mode & 0o022:
        raise ValueError("directory")
    try:
        resolved.relative_to(bundle)
    except ValueError:
        pass
    else:
        raise ValueError("inside")
except OSError:
    raise SystemExit("verify-bundle: signature public key must be a regular non-symlink file")
except ValueError as exc:
    if str(exc) == "path":
        raise SystemExit("verify-bundle: signature public key path is unsafe")
    if str(exc) == "inside":
        raise SystemExit("verify-bundle: signature public key must be outside the bundle")
    if str(exc) == "hardlink":
        raise SystemExit("verify-bundle: signature public key must be a file with one link")
    if str(exc) == "mode":
        raise SystemExit("verify-bundle: signature public key must not be group or world writable")
    if str(exc) == "directory":
        raise SystemExit("verify-bundle: signature public key custody directory must not be group or world writable")
    raise SystemExit("verify-bundle: signature public key must be a regular non-symlink file")
print(resolved)
PY
)"
  python3 - "$manifest" "$public_key" <<'PY'
import hashlib
import json
import sys

manifest_path, public_key_path = sys.argv[1], sys.argv[2]
try:
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    advertised_key_id = manifest["signature"]["keyId"]
    with open(public_key_path, "rb") as handle:
        expected_key_id = hashlib.sha256(handle.read()).hexdigest()[:16]
except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError):
    print("verify-bundle: invalid signature metadata", file=sys.stderr)
    raise SystemExit(1)
if advertised_key_id != expected_key_id:
    print("verify-bundle: signature keyId does not match trusted public key", file=sys.stderr)
    raise SystemExit(1)
PY
  if ! command -v openssl >/dev/null 2>&1; then
    printf 'verify-bundle: openssl is required for signature verification\n' >&2
    exit 1
  fi
  openssl pkeyutl -verify -rawin -pubin -inkey "$public_key" -sigfile "$bundle/manifest.sig" -in "$bundle/manifest.sha256" >/dev/null
  printf 'verify-bundle: signature validation PASS\n'
else
  if [ "$bundle_signing_required" = "true" ]; then
    printf 'verify-bundle: bundle signing is required but the manifest is unsigned\n' >&2
    exit 1
  fi
  printf 'verify-bundle: signature disabled; authenticity NOT VERIFIED\n'
fi

python3 "$artifact_verifier" \
  --docker "${DOCKER:-docker}" \
  --timeout-seconds "${HEXDNS_ARTIFACT_VERIFY_TIMEOUT_SECONDS:-20}" \
  bundle \
  --bundle "$bundle" \
  --runtime-image "${HEXDNS_ARTIFACT_RUNTIME_IMAGE:-golang:1.22-alpine}"

printf 'verify-bundle: SELF-CONSISTENCY PASS %s\n' "$bundle"
