#!/usr/bin/env bash
set -euo pipefail

topology=""
mode="production"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --topology) topology="$2"; shift 2 ;;
    --mode) mode="$2"; shift 2 ;;
    *) printf 'validate-topology: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

[ -n "$topology" ] || { printf 'validate-topology: --topology is required\n' >&2; exit 2; }
if ! command -v python3 >/dev/null 2>&1; then
  printf 'validate-topology: python3 is required for topology custody checks\n' >&2
  exit 1
fi

python3 - "$topology" <<'PY'
import stat
import sys
from pathlib import Path

topology = Path(sys.argv[1])

def reject(message: str) -> None:
    print(f"validate-topology: {message}", file=sys.stderr)
    sys.exit(1)

try:
    info = topology.lstat()
except FileNotFoundError:
    reject(f"topology file missing: {topology}")
if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
    reject(f"topology file must be a regular non-symlink file: {topology}")
if info.st_nlink != 1:
    reject(f"topology file must not be hardlinked: {topology}")
if info.st_mode & 0o022:
    reject(f"topology file must not be group/world writable: {topology}")
PY

failures=0
warnings=0
warn() { printf 'validate-topology: WARNING: %s\n' "$*"; warnings=$((warnings + 1)); }
fail() { printf 'validate-topology: FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }

grep -Eq 'auth-primary|hidden-primary' "$topology" || fail "topology must include a hidden/auth primary"
grep -Eq 'auth-secondary|secondary' "$topology" || warn "topology should include an authoritative secondary"
grep -Eq 'resolver' "$topology" || fail "topology must include resolver role/pool"
grep -Eq 'edge|dnsdist' "$topology" || warn "topology should include an edge/dnsdist role"
grep -Eq 'tsig' "$topology" || warn "topology should declare TSIG transfer policy"
grep -Eq 'secretsEncryption|file-key|custody' "$topology" || warn "topology should document TSIG key custody/encryption"

if grep -Eq '(^|[^0-9])53(/|:|$)' "$topology" && ! grep -q 'allowPrivilegedPort53: true' "$topology"; then
  warn "port 53 appears in topology; high ports are recommended for lab/dry-run validation"
fi

if [ "$mode" = "production" ] && ! grep -q 'production: true' "$topology"; then
  warn "production mode selected but topology does not mark production sites"
fi

if [ "$failures" -gt 0 ]; then
  exit 1
fi
printf 'validate-topology: PASS topology=%s warnings=%s\n' "$topology" "$warnings"
