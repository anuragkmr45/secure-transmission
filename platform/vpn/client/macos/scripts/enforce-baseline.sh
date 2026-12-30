#!/bin/bash
set -Eeuo pipefail
test "$EUID" -eq 0 || exit 77
rules=/private/etc/pf.anchors/secure-transmission
test -f "$rules" && test ! -L "$rules" || exit 65
test "$(stat -f '%u' "$rules")" = 0 || exit 65
test "$(stat -f '%Lp' "$rules")" = 600 || exit 65
first="$(/sbin/pfctl -sr 2>/dev/null | awk 'NF && $1 !~ /^#/ && $1 != "scrub" { print; exit }')"
case "$first" in 'anchor "secure-transmission" quick all'|'anchor "secure-transmission" quick') ;; *) echo 'The first PF filter must be the commissioned quick anchor.' >&2; exit 65 ;; esac
/sbin/pfctl -a secure-transmission -n -f "$rules"
if ! /sbin/pfctl -s info 2>/dev/null | grep -Eq 'Status:[[:space:]]+Enabled'; then /sbin/pfctl -E; fi
/sbin/pfctl -a secure-transmission -f "$rules"
