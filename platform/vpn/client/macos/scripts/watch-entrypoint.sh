#!/bin/bash
set -Eeuo pipefail
prefix='/Library/Application Support/SecureTransmission'
"$prefix/client/macos/scripts/enforce-baseline.sh"
exec "$prefix/runtime/node" "$prefix/client/portable/bin/secure-transmission.mjs" \
  --config /private/etc/secure-transmission/client.json watch
