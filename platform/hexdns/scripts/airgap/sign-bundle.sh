#!/usr/bin/env bash
set -euo pipefail

bundle="${1:-}"
if [ -z "$bundle" ] || [ ! -d "$bundle" ]; then
  printf 'usage: %s <bundle-dir>\n' "$0" >&2
  exit 2
fi

read_bool_env() {
  local name="$1"
  local default="$2"
  local value="${!name:-$default}"
  case "$value" in
    true|false) printf '%s\n' "$value" ;;
    *)
      printf 'sign-bundle: %s must be true or false\n' "$name" >&2
      exit 1
      ;;
  esac
}

preflight_bundle_control_file() {
  local path="$1"
  local label="$2"
  python3 - "$path" "$label" <<'PY'
from pathlib import Path
import stat
import sys

path = Path(sys.argv[1])
label = sys.argv[2]
try:
    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError
    if stat.S_IMODE(parent.stat().st_mode) & 0o022:
        raise ValueError
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file():
            raise ValueError
        observed = path.stat()
        if observed.st_nlink != 1 or stat.S_IMODE(observed.st_mode) & 0o022:
            raise ValueError
except OSError:
    raise SystemExit(f"sign-bundle: bundle {label} control file is unsafe")
except ValueError:
    raise SystemExit(f"sign-bundle: bundle {label} control file is unsafe")
PY
}

signing_enabled="$(read_bool_env HEXDNS_BUNDLE_SIGNING_ENABLED false)"
signing_required="$(read_bool_env HEXDNS_BUNDLE_SIGNING_REQUIRED false)"

if [ "$signing_required" = "true" ] && [ "$signing_enabled" != "true" ]; then
  printf 'sign-bundle: signing is required but HEXDNS_BUNDLE_SIGNING_ENABLED is not true\n' >&2
  exit 1
fi

if [ "$signing_enabled" != "true" ]; then
  preflight_bundle_control_file "$bundle/manifest.sig" "signature"
  printf 'SIGNING_DISABLED\n' > "$bundle/manifest.sig"
  printf 'sign-bundle: signing disabled; wrote placeholder signature\n'
  exit 0
fi

preflight_bundle_control_file "$bundle/manifest.json" "manifest"
preflight_bundle_control_file "$bundle/manifest.sha256" "checksum"
preflight_bundle_control_file "$bundle/manifest.sig" "signature"

if ! command -v openssl >/dev/null 2>&1; then
  printf 'sign-bundle: openssl is required for bundle signing\n' >&2
  exit 1
fi

private_key="${HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE:-}"
public_key="${HEXDNS_BUNDLE_SIGNING_PUBLIC_KEY_FILE:-}"

if [ -z "$private_key" ]; then
  printf 'sign-bundle: HEXDNS_BUNDLE_SIGNING_PRIVATE_KEY_FILE is required unless explicit dev auto-create is enabled\n' >&2
  exit 1
fi

if [ -L "$private_key" ]; then
  printf 'sign-bundle: signing private key must be a regular non-symlink file\n' >&2
  exit 1
fi
if [ ! -f "$private_key" ]; then
  dev_auto_create_signing_key="$(read_bool_env HEXDNS_BUNDLE_DEV_AUTO_CREATE_SIGNING_KEY false)"
  if [ "$dev_auto_create_signing_key" != "true" ]; then
    printf 'sign-bundle: signing private key does not exist and dev auto-create is disabled\n' >&2
    exit 1
  fi
private_key="$(python3 - "$bundle" "$private_key" <<'PY'
from pathlib import Path
import stat
import sys

try:
    bundle = Path(sys.argv[1]).resolve(strict=True)
    supplied = Path(sys.argv[2])
    target = supplied if supplied.is_absolute() else Path.cwd() / supplied
    current = Path(target.anchor) if target.anchor else Path(".")
    parts = target.parts[1:-1] if target.anchor else target.parts[:-1]
    for part in parts:
        current = current / part
        if current.exists() or current.is_symlink():
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode):
                if info.st_uid == 0 and not (info.st_mode & 0o022):
                    continue
                raise ValueError("path")
            if not stat.S_ISDIR(info.st_mode):
                raise OSError
            if info.st_mode & 0o022:
                raise PermissionError
        else:
            break
    key = target.resolve(strict=False)
    try:
        key.relative_to(bundle)
    except ValueError:
        pass
    else:
        raise ValueError
    parent = key.parent
    if parent.exists():
        if parent.is_symlink() or not parent.is_dir():
            raise OSError
        if parent.stat().st_mode & 0o022:
            raise PermissionError
except PermissionError:
    raise SystemExit("sign-bundle: signing private key custody directory must not be group or world writable")
except OSError:
    raise SystemExit("sign-bundle: signing private key must be a regular non-symlink file")
except ValueError as exc:
    if str(exc) == "path":
        raise SystemExit("sign-bundle: signing private key path is unsafe")
    raise SystemExit("sign-bundle: signing private key must be outside the bundle")
print(key)
PY
)"
  mkdir -p "$(dirname "$private_key")"
  openssl genpkey -algorithm ED25519 -out "$private_key" >/dev/null
  chmod 0600 "$private_key"
  printf 'sign-bundle: created dev Ed25519 signing key outside bundle\n'
fi
private_key="$(python3 - "$bundle" "$private_key" private <<'PY'
from pathlib import Path
import stat
import sys

bundle = Path(sys.argv[1]).resolve(strict=True)
key = Path(sys.argv[2])
label = sys.argv[3]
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
    if label == "private" and resolved.stat().st_mode & 0o077:
        raise ValueError("mode")
    if label == "private" and resolved.parent.stat().st_mode & 0o022:
        raise ValueError("directory")
    try:
        resolved.relative_to(bundle)
    except ValueError:
        pass
    else:
        raise ValueError("inside")
except OSError:
    raise SystemExit(f"sign-bundle: signing {label} key must be a regular non-symlink file")
except ValueError as exc:
    if str(exc) == "path":
        raise SystemExit(f"sign-bundle: signing {label} key path is unsafe")
    if str(exc) == "inside":
        raise SystemExit(f"sign-bundle: signing {label} key must be outside the bundle")
    if str(exc) == "hardlink":
        raise SystemExit(f"sign-bundle: signing {label} key must be a file with one link")
    if str(exc) == "mode":
        raise SystemExit("sign-bundle: signing private key must not be group or world accessible")
    if str(exc) == "directory":
        raise SystemExit("sign-bundle: signing private key custody directory must not be group or world writable")
    raise SystemExit(f"sign-bundle: signing {label} key must be a regular non-symlink file")
print(resolved)
PY
)"

if [ -z "$public_key" ]; then
  public_key="${private_key}.pub"
fi
if [ -L "$public_key" ]; then
  printf 'sign-bundle: signing public key must be a regular non-symlink file\n' >&2
  exit 1
fi
if [ ! -f "$public_key" ]; then
public_key="$(python3 - "$bundle" "$public_key" <<'PY'
from pathlib import Path
import stat
import sys

try:
    bundle = Path(sys.argv[1]).resolve(strict=True)
    supplied = Path(sys.argv[2])
    target = supplied if supplied.is_absolute() else Path.cwd() / supplied
    current = Path(target.anchor) if target.anchor else Path(".")
    parts = target.parts[1:-1] if target.anchor else target.parts[:-1]
    for part in parts:
        current = current / part
        if current.exists() or current.is_symlink():
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode):
                if info.st_uid == 0 and not (info.st_mode & 0o022):
                    continue
                raise ValueError("path")
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("regular")
            if info.st_mode & 0o022:
                raise ValueError("directory")
        else:
            break
    key = target.resolve(strict=False)
    try:
        key.relative_to(bundle)
    except ValueError:
        pass
    else:
        raise ValueError("inside")
    parent = key.parent
    if parent.exists():
        if parent.is_symlink() or not parent.is_dir():
            raise ValueError("regular")
        if parent.stat().st_mode & 0o022:
            raise ValueError("directory")
except OSError:
    raise SystemExit("sign-bundle: signing public key must be a regular non-symlink file")
except ValueError as exc:
    if str(exc) == "path":
        raise SystemExit("sign-bundle: signing public key path is unsafe")
    if str(exc) == "inside":
        raise SystemExit("sign-bundle: signing public key must be outside the bundle")
    if str(exc) == "directory":
        raise SystemExit("sign-bundle: signing public key custody directory must not be group or world writable")
    raise SystemExit("sign-bundle: signing public key must be a regular non-symlink file")
print(key)
PY
)"
  openssl pkey -in "$private_key" -pubout -out "$public_key" >/dev/null
fi
public_key="$(python3 - "$bundle" "$public_key" public <<'PY'
from pathlib import Path
import stat
import sys

bundle = Path(sys.argv[1]).resolve(strict=True)
key = Path(sys.argv[2])
label = sys.argv[3]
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
    raise SystemExit(f"sign-bundle: signing {label} key must be a regular non-symlink file")
except ValueError as exc:
    if str(exc) == "path":
        raise SystemExit(f"sign-bundle: signing {label} key path is unsafe")
    if str(exc) == "inside":
        raise SystemExit(f"sign-bundle: signing {label} key must be outside the bundle")
    if str(exc) == "hardlink":
        raise SystemExit(f"sign-bundle: signing {label} key must be a file with one link")
    if str(exc) == "mode":
        raise SystemExit(f"sign-bundle: signing {label} key must not be group or world writable")
    if str(exc) == "directory":
        raise SystemExit(f"sign-bundle: signing {label} key custody directory must not be group or world writable")
    raise SystemExit(f"sign-bundle: signing {label} key must be a regular non-symlink file")
print(resolved)
PY
)"

key_check_dir="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-bundle-keycheck.XXXXXX")"
key_check_message="$key_check_dir/message"
key_check_signature="$key_check_dir/signature"
printf 'hexdns-bundle-signing-key-pair-check\n' > "$key_check_message"
if ! openssl pkeyutl -sign -rawin -inkey "$private_key" -in "$key_check_message" -out "$key_check_signature" >/dev/null 2>&1 ||
   ! openssl pkeyutl -verify -rawin -pubin -inkey "$public_key" -sigfile "$key_check_signature" -in "$key_check_message" >/dev/null 2>&1; then
  rm -rf "$key_check_dir"
  printf 'sign-bundle: signing public key does not match private key\n' >&2
  exit 1
fi
rm -rf "$key_check_dir"

python3 - "$bundle/manifest.json" "$public_key" <<'PY'
import hashlib
import json
import os
import sys

manifest_path, public_key = sys.argv[1], sys.argv[2]
with open(manifest_path, "r", encoding="utf-8") as handle:
    manifest = json.load(handle)
with open(public_key, "rb") as handle:
    key_id = hashlib.sha256(handle.read()).hexdigest()[:16]
manifest["signature"] = {
    "enabled": True,
    "algorithm": "Ed25519",
    "keyId": key_id,
    "signatureFile": "manifest.sig",
    "publicKeyRequired": True,
}
with open(manifest_path, "w", encoding="utf-8") as handle:
    json.dump(manifest, handle, indent=2)
    handle.write("\n")
PY

manifest_hash="$(python3 - "$bundle/manifest.json" <<'PY'
import hashlib, sys
print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())
PY
)"
printf '%s  manifest.json\n' "$manifest_hash" > "$bundle/manifest.sha256"
openssl pkeyutl -sign -rawin -inkey "$private_key" -in "$bundle/manifest.sha256" -out "$bundle/manifest.sig" >/dev/null
printf 'sign-bundle: PASS %s\n' "$bundle"
