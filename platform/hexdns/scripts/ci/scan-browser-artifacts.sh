#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
  printf '%s\n' 'scan-browser-artifacts: ERROR: at least one artifact directory is required' >&2
  exit 2
fi

if ! command -v rg >/dev/null 2>&1; then
  printf '%s\n' 'scan-browser-artifacts: ERROR: required scanner is unavailable' >&2
  exit 2
fi

for directory do
  if [ ! -e "$directory" ]; then
    continue
  fi
  if [ ! -d "$directory" ]; then
    printf '%s\n' 'scan-browser-artifacts: ERROR: artifact path is not a directory' >&2
    exit 2
  fi

  if rg -a -l -e \
    '-----BEGIN [A-Z ]*PRIVATE KEY-----|hexdns-lab-admin-change-me|Bearer[[:space:]]+[A-Za-z0-9._-]{20,}|hexdns_(sess|tok|node|enroll)_[0-9a-f]{64}|(hexdns[.]sessionToken|sessionToken|nodeToken|enrollmentToken|nodeCredential|nodeKey)"?[[:space:]:=]+"?[A-Za-z0-9._-]{16,}' \
    -- "$directory" >/dev/null 2>&1; then
    printf '%s\n' 'scan-browser-artifacts: ERROR: browser artifacts contain a sensitive-value pattern' >&2
    exit 1
  else
    scan_status=$?
    if [ "$scan_status" -ne 1 ]; then
      printf '%s\n' 'scan-browser-artifacts: ERROR: browser artifact scan could not be completed' >&2
      exit 2
    fi
  fi
done

printf '%s\n' 'scan-browser-artifacts: PASS'
