#!/usr/bin/env bash
set -euo pipefail

install_dir="${HEXDNS_INSTALL_DIR:-/opt/hexdns}"
yes=false
confirm=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --install-dir) install_dir="$2"; shift 2 ;;
    --yes) yes=true; shift ;;
    --confirm) confirm="$2"; shift 2 ;;
    --dry-run) yes=false; shift ;;
    *) printf 'uninstall: unknown arg: %s\n' "$1" >&2; exit 2 ;;
  esac
done

if [ "$yes" != true ] || [ "$confirm" != "UNINSTALL" ]; then
  printf 'uninstall: DRY-RUN only. Mutating uninstall requires --yes --confirm UNINSTALL for %s\n' "$install_dir"
  exit 0
fi

printf 'uninstall: refusing to remove files in Slice 11 foundation; production uninstall policy is not finalized\n' >&2
exit 1
