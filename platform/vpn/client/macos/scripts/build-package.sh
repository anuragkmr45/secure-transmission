#!/usr/bin/env bash
set -Eeuo pipefail
test "$(uname -s)" = Darwin || { echo 'Packaging requires the approved macOS build host.' >&2; exit 69; }
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repository="$(cd "$here/../../.." && pwd -P)"
output="${1:?usage: build-package.sh OUTPUT_DIRECTORY}"
test -n "${INSTALLER_SIGN_IDENTITY:-}" || { echo 'INSTALLER_SIGN_IDENTITY is required.' >&2; exit 64; }
test -f "${NODE_BINARY:?Stage an approved native or universal NODE_BINARY}" || exit 66
test -f "$output/SecureTransmission.app/Contents/MacOS/SecureTransmissionMac" || { echo 'Run build-native.sh first.' >&2; exit 66; }
test -d "$repository/client/portable" || exit 66
version="${RELEASE_VERSION:-0.1.0}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 64
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$output/SecureTransmission.app/Contents/Info.plist")" = "$version" \
  || { echo 'The native app version must match RELEASE_VERSION.' >&2; exit 65; }
test ! -e "$output/package-root" || { echo 'Use a new staging directory.' >&2; exit 73; }
root="$output/package-root"
prefix="$root/Library/Application Support/SecureTransmission"
mkdir -p "$prefix/client" "$prefix/runtime" "$root/Library/LaunchDaemons"
cp -R "$repository/client/portable" "$prefix/client/portable"
cp -R "$repository/client/macos" "$prefix/client/macos"
cp -R "$repository/shared" "$prefix/shared"
cp -R "$output/SecureTransmission.app" "$prefix/SecureTransmission.app"
cp "$NODE_BINARY" "$prefix/runtime/node"
cp "$here/../launchd/com.hexmon.securetransmission.watch.plist" "$root/Library/LaunchDaemons/"
chmod 0755 "$prefix/runtime/node" "$prefix/client/macos/scripts/"*.sh
/usr/bin/pkgbuild --root "$root" --identifier com.hexmon.securetransmission.macos \
  --version "$version" --install-location / --scripts "$here/package-scripts" "$output/component.pkg"
/usr/bin/productbuild --package "$output/component.pkg" --sign "$INSTALLER_SIGN_IDENTITY" \
  "$output/SecureTransmission-$version.pkg"
/usr/sbin/pkgutil --check-signature "$output/SecureTransmission-$version.pkg"
printf 'Signed package: %s\n' "$output/SecureTransmission-$version.pkg"
printf 'Notarize and staple under the approved release process before air-gap transfer.\n'
