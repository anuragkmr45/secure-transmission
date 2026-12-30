#!/usr/bin/env bash
set -euo pipefail

target="${1:-${OFFLINE_BUNDLE_DIR:-.hexdns-airgap-bundles}}"
if [[ ! -e "$target" ]]; then
  printf 'FAIL secret scan target does not exist: %s\n' "$target" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf 'FAIL bundle secret scan requires python3 for custody validation\n' >&2
  exit 1
fi

python3 - "$target" <<'PY'
import os
import stat
import sys

target = sys.argv[1]


def fail(message: str) -> None:
    print(f"FAIL {message}", file=sys.stderr)
    raise SystemExit(1)


def display(path: str) -> str:
    if path == target:
        return path
    return os.path.relpath(path, target)


try:
    root_stat = os.lstat(target)
except OSError:
    fail(f"secret scan target does not exist: {target}")

if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
    fail("secret scan target must be a real non-symlink directory")
if root_stat.st_mode & 0o022:
    fail("secret scan target directory must not be group or world writable")

for root, dirs, files in os.walk(target, topdown=True, followlinks=False):
    try:
        root_entry = os.lstat(root)
    except OSError:
        fail(f"secret scan bundle entry is unsafe: {display(root)} (directory must be readable)")
    if stat.S_ISLNK(root_entry.st_mode) or not stat.S_ISDIR(root_entry.st_mode):
        fail(f"secret scan bundle entry is unsafe: {display(root)} (non-symlink directory required)")
    if root_entry.st_mode & 0o022:
        fail(f"secret scan bundle entry is unsafe: {display(root)} (directory must not be group or world writable)")

    for name in list(dirs):
        path = os.path.join(root, name)
        try:
            entry = os.lstat(path)
        except OSError:
            fail(f"secret scan bundle entry is unsafe: {display(path)} (directory must be readable)")
        if stat.S_ISLNK(entry.st_mode) or not stat.S_ISDIR(entry.st_mode):
            fail(f"secret scan bundle entry is unsafe: {display(path)} (non-symlink directory required)")
        if entry.st_mode & 0o022:
            fail(f"secret scan bundle entry is unsafe: {display(path)} (directory must not be group or world writable)")

    for name in files:
        path = os.path.join(root, name)
        try:
            entry = os.lstat(path)
        except OSError:
            fail(f"secret scan bundle entry is unsafe: {display(path)} (regular non-symlink file required)")
        if stat.S_ISLNK(entry.st_mode) or not stat.S_ISREG(entry.st_mode):
            fail(f"secret scan bundle entry is unsafe: {display(path)} (regular non-symlink file required)")
        if entry.st_nlink != 1:
            fail(f"secret scan bundle entry is unsafe: {display(path)} (file must have one link)")
        if entry.st_mode & 0o022:
            fail(f"secret scan bundle entry is unsafe: {display(path)} (file must not be group or world writable)")
PY

findings=0
allowed_finding() {
  local file="$1" line="$2"
  case "$file" in
    */services/manager-api/internal/observability/observability_test.go|*/scripts/dev/secret-scan.sh|*/scripts/airgap/scan-bundle-secrets.sh)
      return 0
      ;;
  esac
  case "$line" in
    *'HEXDNS_POWERDNS_API_KEY ?='*|*'HEXDNS_POWERDNS_API_KEY="$(HEXDNS_POWERDNS_API_KEY)"'*|*'HEXDNS_POWERDNS_API_KEY='*'<set from secret source>'*|*'HEXDNS_POWERDNS_API_KEY='*'<lab-only key from local secret source>'*|*'LAB_HA_POWERDNS_API_KEY='*'lab-api-key'*)
      return 0
      ;;
    *'API_KEY='*'placeholder'*|*'DB_PASSWORD='*'placeholder'*)
      return 0
      ;;
  esac
  return 1
}

while IFS= read -r -d '' file; do
  case "$file" in
    *.png|*.jpg|*.jpeg|*.gif|*.webp|*.ico|*.woff|*.woff2|*.ttf|*.tar|*.tgz|*.gz|*.zip)
      continue
      ;;
  esac
  while IFS=: read -r line_no line; do
    lower="$(printf '%s' "$line" | tr '[:upper:]' '[:lower:]')"
    kind=""
    case "$lower" in
      *"-----begin private key-----"*|*"-----begin rsa private key-----"*|*"-----begin ec private key-----"*) kind="private-key" ;;
      *"authorization: bearer "*"."*"."*) kind="bearer-token" ;;
      *"hexdns_node_credential="*) kind="node-credential" ;;
      *"hexdns_enrollment_token="*) kind="enrollment-token" ;;
      *"hexdns_tsig_secret="*) kind="tsig-secret" ;;
      *"db_password="*) kind="db-password" ;;
      *"api_key="*) kind="api-key" ;;
    esac
    if [[ -n "$kind" ]]; then
      if allowed_finding "$file" "$line"; then
        continue
      fi
      printf 'SECRET_SCAN_FINDING %s:%s %s\n' "$file" "$line_no" "$kind"
      findings=$((findings + 1))
    fi
  done < <(grep -nE -- 'BEGIN (RSA |EC )?PRIVATE KEY|Authorization: Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|HEXDNS_(NODE_CREDENTIAL|ENROLLMENT_TOKEN|TSIG_SECRET)=|DB_PASSWORD=|API_KEY=' "$file" 2>/dev/null || true)
done < <(find "$target" -type f -print0)

if [[ "$findings" -gt 0 ]]; then
  printf 'FAIL bundle secret scan found %s high-confidence finding(s)\n' "$findings" >&2
  exit 1
fi

printf 'PASS bundle secret scan found no high-confidence secrets in %s\n' "$target"
