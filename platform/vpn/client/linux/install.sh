#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

source_root=""
bootstrap_plan=""
client_config=""
while (($#)); do
  case "$1" in
    --source-root) source_root="${2:?--source-root requires the authenticated source directory}"; shift 2 ;;
    --bootstrap-plan) bootstrap_plan="${2:?--bootstrap-plan requires a commissioned file}"; shift 2 ;;
    --config) client_config="${2:?--config requires the commissioned portable client configuration}"; shift 2 ;;
    -h|--help)
      echo 'Usage: sudo bash client/linux/install.sh --source-root /verified/release --bootstrap-plan /secure/linux-bootstrap.json --config /secure/client.json'
      echo 'This installer uses existing offline prerequisites; it does not install or download OS packages.'
      exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 64 ;;
  esac
done
test "$(uname -s)" = Linux && test "$(id -u)" -eq 0 || { echo 'Run as root on the intended isolated Linux endpoint.' >&2; exit 77; }
for dependency in node nft ip swanctl resolvectl openssl systemctl install cp find readlink stat; do
  command -v "$dependency" >/dev/null || { echo "Offline prerequisite missing: $dependency" >&2; exit 69; }
done
for executable in /usr/bin/node /usr/sbin/nft /usr/sbin/ip /usr/sbin/swanctl /usr/bin/resolvectl /usr/bin/openssl; do
  test -x "$executable" || { echo "This target layout requires $executable" >&2; exit 69; }
done
test -n "$source_root" && test -n "$bootstrap_plan" && test -n "$client_config" || { echo 'All three paths are required.' >&2; exit 64; }
source_root="$(readlink -f -- "$source_root")"
test -d "$source_root/client/portable" && test -d "$source_root/client/linux" && test -d "$source_root/shared" || { echo 'The authenticated release is incomplete.' >&2; exit 65; }
for configuration in "$bootstrap_plan" "$client_config"; do
  test -f "$configuration" && test ! -L "$configuration" || { echo 'Configuration must be a regular non-symlink file.' >&2; exit 65; }
  test "$(stat -c %u "$configuration")" -eq 0 || { echo 'Configuration must be root-owned.' >&2; exit 65; }
  mode="$(stat -c %a "$configuration")"
  (( (8#$mode & 8#077) == 0 )) || { echo 'Configuration must have mode 0600 or stricter.' >&2; exit 65; }
done
# Validate the strict JSON contracts and their shared device/network identity
# before creating, copying or activating any target path/service.
/usr/bin/node "$source_root/client/linux/bin/validate-install.mjs" "$client_config" "$bootstrap_plan" >/dev/null
# Read-only target capability/ownership and destination checks run before the
# first filesystem/service/network mutation. Unit names come from a fixed list.
ordering_units="$(/usr/bin/node "$source_root/client/linux/bin/preflight.mjs" "$client_config" "$bootstrap_plan" --ordering-units)"
destination=/opt/secure-transmission-client
test ! -e "$destination" && test ! -L "$destination" || { echo 'Target already exists; use the approved signed update/rollback procedure instead of overwriting it.' >&2; exit 73; }
for directory in "$source_root/client/portable" "$source_root/client/linux" "$source_root/shared"; do
  test -z "$(find "$directory" -mindepth 1 ! -type d ! -type f -print -quit)" || { echo 'Release contains a non-regular entry.' >&2; exit 65; }
done
install -d -m 0755 "$destination/client" "$destination/shared" /etc/secure-transmission
install -d -m 0700 /var/lib/secure-transmission/client /run/secure-transmission
cp -R -- "$source_root/client/portable" "$destination/client/portable"
cp -R -- "$source_root/client/linux" "$destination/client/linux"
cp -R -- "$source_root/shared/." "$destination/shared/"
find "$destination" -type d -exec chmod 0755 {} +
find "$destination" -type f -exec chmod 0644 {} +
install -m 0600 "$bootstrap_plan" /etc/secure-transmission/linux-bootstrap.json
install -m 0600 "$client_config" /etc/secure-transmission/client.json
install -m 0644 "$destination/client/linux/systemd/secure-transmission-client-baseline.service" /etc/systemd/system/secure-transmission-client-baseline.service
install -m 0644 "$destination/client/linux/systemd/secure-transmission-client.service" /etc/systemd/system/secure-transmission-client.service
while IFS= read -r ordering_unit; do
  case "$ordering_unit" in
    NetworkManager.service|systemd-networkd.service|strongswan.service|strongswan-swanctl.service|charon-systemd.service) ;;
    *) echo 'Unreviewed service ordering unit.' >&2; exit 65 ;;
  esac
  install -d -m 0755 "/etc/systemd/system/$ordering_unit.d"
  # Requires+After make baseline failure block ordinary network/IKE startup.
  # No existing service is disabled or restarted by this ordering addition.
  install -m 0644 "$destination/client/linux/systemd/90-secure-transmission-baseline.conf" "/etc/systemd/system/$ordering_unit.d/90-secure-transmission-baseline.conf"
done <<< "$ordering_units"
systemctl daemon-reload
# The baseline is deliberately activated first. It can interrupt connectivity;
# execute from the endpoint's console, with its exact control tuples commissioned.
systemctl enable --now secure-transmission-client-baseline.service
systemctl enable --now secure-transmission-client.service
echo 'Installed the Linux acceptance client. Default-drop protection remains active on disconnect.'
