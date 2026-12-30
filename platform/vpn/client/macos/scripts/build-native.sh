#!/usr/bin/env bash
set -Eeuo pipefail
test "$(uname -s)" = Darwin || { echo 'Build the native client on macOS with approved Xcode tools.' >&2; exit 69; }
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
output="${1:?usage: build-native.sh OUTPUT_DIRECTORY}"
test -n "${CODE_SIGN_IDENTITY:-}" || { echo 'CODE_SIGN_IDENTITY is required; unsigned helpers are not a release.' >&2; exit 64; }
version="${RELEASE_VERSION:-0.1.0}"
build_number="${RELEASE_BUILD_NUMBER:-1}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$build_number" =~ ^[1-9][0-9]{0,8}$ ]] || exit 64
sdk_version="$(xcrun --sdk macosx --show-sdk-version)"
[[ "$sdk_version" =~ ^([0-9]+)(\.[0-9]+){0,2}$ ]] \
  || { echo 'The macOS SDK version must be reported by the approved Xcode toolchain.' >&2; exit 69; }
sdk_major="${BASH_REMATCH[1]}"
(( 10#$sdk_major >= 14 )) \
  || { echo 'The native client requires macOS SDK 14 or newer.' >&2; exit 69; }
test ! -e "$output/SecureTransmission.app" || { echo 'Use a new output directory.' >&2; exit 73; }
mkdir -p "$output/SecureTransmission.app/Contents/MacOS"
output="$(cd "$output" && pwd -P)"
application="$output/SecureTransmission.app"
sdk="$(xcrun --sdk macosx --show-sdk-path)"
for architecture in arm64 x86_64; do
  xcrun swiftc -parse-as-library -swift-version 5 -O \
    -sdk "$sdk" -target "$architecture-apple-macosx14.0" \
    -framework Security -framework NetworkExtension -framework CryptoKit \
    "$here/../native/Sources/SecureTransmissionMac/main.swift" \
    -o "$output/SecureTransmissionMac-$architecture"
done
xcrun lipo -create "$output/SecureTransmissionMac-arm64" "$output/SecureTransmissionMac-x86_64" \
  -output "$application/Contents/MacOS/SecureTransmissionMac"
cp "$here/../native/Info.plist" "$application/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $version" "$application/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $build_number" "$application/Contents/Info.plist"
if test -n "${PROVISIONING_PROFILE:-}"; then
  test -f "$PROVISIONING_PROFILE" || exit 66
  cp "$PROVISIONING_PROFILE" "$application/Contents/embedded.provisionprofile"
fi
entitlements="${ENTITLEMENTS_FILE:-$here/../native/Entitlements.plist}"
/usr/bin/codesign --force --options runtime --timestamp --sign "$CODE_SIGN_IDENTITY" \
  --entitlements "$entitlements" "$application"
/usr/bin/codesign --verify --deep --strict "$application"
/usr/bin/codesign --display --entitlements :- "$application"
printf 'Signed native app: %s\n' "$application"
