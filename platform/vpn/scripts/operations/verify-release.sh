#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

bundle_root="$ROOT_DIR"
trusted_public=""
marker=""

while (($#)); do
  case "$1" in
    --bundle-root)
      bundle_root="$(resolve_path "${2:?--bundle-root requires a path}")"
      shift 2
      ;;
    --trusted-public-key)
      trusted_public="$(resolve_path "${2:?--trusted-public-key requires a path}")"
      shift 2
      ;;
    --marker)
      marker="$(resolve_path "${2:?--marker requires a path}")"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 --trusted-public-key FILE [--bundle-root DIR] [--marker FILE]"
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

require_command jq
require_command find
require_command grep
require_command openssl
require_command sha256sum
require_command sort
require_command sed
require_command xargs

if [[ -z "$trusted_public" ]]; then
  trusted_public="$(resolve_path "$(env_required RELEASE_TRUSTED_PUBLIC_KEY_FILE)")"
fi
[[ -n "$marker" ]] || marker="$(release_verification_marker)"
[[ -f "$trusted_public" && ! -L "$trusted_public" ]] || die "Trusted release public key is missing or a symlink"

bundle_root="$(cd -- "$bundle_root" && pwd -P)"
marker="$(cd -- "$(dirname -- "$marker")" && pwd -P)/$(basename -- "$marker")"
unexpected_entry="$(find "$bundle_root" -mindepth 1 ! -type d ! -type f -print -quit)"
[[ -z "$unexpected_entry" ]] \
  || die "Release contains an unsupported non-regular entry: $unexpected_entry"
marker_relative=""
if [[ "$marker" == "$bundle_root"/* ]]; then
  marker_relative=".${marker#"$bundle_root"}"
fi
[[ -z "$marker_relative" || "$marker_relative" == './.release-verified' ]] \
  || die "A verification marker inside the release must be exactly .release-verified"

release_dir="${bundle_root}/deploy/release"
checksums="${release_dir}/checksums.sha256"
signature="${release_dir}/checksums.sig"
manifest="${release_dir}/manifest.json"
images="${release_dir}/images.tar"
bundled_public="${release_dir}/release-signing-public.pem"
for required in "$checksums" "$signature" "$manifest" "$images" "$bundled_public"; do
  [[ -f "$required" ]] || die "Release artifact missing: $required"
done

openssl pkey -pubin -in "$trusted_public" -noout -text 2>/dev/null | grep -qi ED25519 \
  || die "Trusted release public key is not Ed25519 SPKI PEM"
openssl pkeyutl -verify -rawin -pubin \
  -inkey "$trusted_public" \
  -in "$checksums" \
  -sigfile "$signature" >/dev/null 2>&1 \
  || die "Release signature verification failed"

tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "$tmp_dir"' EXIT
openssl pkey -pubin -in "$trusted_public" -outform DER >"${tmp_dir}/trusted.der"
openssl pkey -pubin -in "$bundled_public" -outform DER >"${tmp_dir}/bundled.der"
cmp -s "${tmp_dir}/trusted.der" "${tmp_dir}/bundled.der" \
  || die "Bundled signing key does not match the out-of-band trusted key"

if grep -Ev '^[a-f0-9]{64} [ *]\./[^[:cntrl:]]+$' "$checksums" >/dev/null; then
  die "Release checksum manifest has malformed entries"
fi
sed -E 's/^[a-f0-9]{64} [ *]//' "$checksums" >"${tmp_dir}/signed-files"
while IFS= read -r signed_path; do
  [[ "$signed_path" == ./* && "$signed_path" != *'/../'* && "$signed_path" != './deploy/release/checksums.sha256' \
    && "$signed_path" != './deploy/release/checksums.sig' && "$signed_path" != './.release-verified' \
    && ( -z "$marker_relative" || "$signed_path" != "$marker_relative" ) ]] \
    || die "Release checksum manifest contains an unsafe or reserved path: $signed_path"
done <"${tmp_dir}/signed-files"
[[ -z "$(LC_ALL=C sort "${tmp_dir}/signed-files" | uniq -d)" ]] \
  || die "Release checksum manifest contains duplicate paths"
(
  cd "$bundle_root"
  find . -type f \
    ! -path './deploy/release/checksums.sha256' \
    ! -path './deploy/release/checksums.sig' \
    ! -path './.release-verified' \
    -print \
    | awk -v marker="$marker_relative" 'marker == "" || $0 != marker' \
    | LC_ALL=C sort >"${tmp_dir}/actual-files"
)
LC_ALL=C sort "${tmp_dir}/signed-files" >"${tmp_dir}/expected-files"
cmp -s "${tmp_dir}/expected-files" "${tmp_dir}/actual-files" \
  || die "Release file allowlist differs from the signed checksum manifest"

(
  cd "$bundle_root"
  sha256sum --check "$checksums"
) || die "Release file checksum verification failed"

version="$(jq -er 'select(.format == 2 and .product == "secure-transmission") | .version | strings' "$manifest")" \
  || die "Release manifest format or version is invalid"
[[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "Unsafe release version in manifest"
jq -e '
  (.source_tree_sha256 | test("^[a-f0-9]{64}$")) and
  (.target_platform.os == "linux") and
  (.target_platform.architecture | type == "string" and length > 0) and
  (.supported_minimums.docker_compose | type == "string" and length > 0) and
  (.supported_minimums.memory_mb | type == "number" and . >= 1) and
  (.supported_minimums.free_disk_gb | type == "number" and . >= 1) and
  (.schema.latest_migration | test("^[0-9]+_[a-z0-9_-]+\\.sql$")) and
  (.schema.migration_set_sha256 | test("^[a-f0-9]{64}$")) and
  (.build_bases.node | test("@sha256:[a-f0-9]{64}$")) and
  (.build_bases.nginx | test("@sha256:[a-f0-9]{64}$")) and
  (.postgresql.major == 17) and
  (.images.api.id | test("^sha256:[a-f0-9]{64}$")) and
  (.images.web.id | test("^sha256:[a-f0-9]{64}$")) and
  (.images.postgres.id | test("^sha256:[a-f0-9]{64}$"))
' "$manifest" >/dev/null || die "Release manifest metadata is incomplete or unsafe"
calculated_source_digest="$(
  cd "$bundle_root"
  find . -type f ! -path './deploy/release/*' ! -path './.release-verified' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum \
    | sha256sum \
    | awk '{print $1}'
)"
[[ "$calculated_source_digest" == "$(jq -er '.source_tree_sha256' "$manifest")" ]] \
  || die "Release source-tree digest does not match the signed manifest"
calculated_schema_digest="$(
  cd "$bundle_root"
  find ./server/migrations -maxdepth 1 -type f -name '*.sql' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum \
    | sha256sum \
    | awk '{print $1}'
)"
[[ "$calculated_schema_digest" == "$(jq -er '.schema.migration_set_sha256' "$manifest")" ]] \
  || die "Release migration-set digest does not match the signed manifest"

tests_status="$(jq -er '.release_gates.tests' "$manifest")"
scan_status="$(jq -er '.release_gates.vulnerability_scan' "$manifest")"
[[ "$tests_status" == passed || "$tests_status" == skipped ]] || die "Release test-gate status is invalid"
[[ "$scan_status" == passed || "$scan_status" == skipped ]] || die "Release scan-gate status is invalid"
exception_id="$(jq -r '.release_gates.exception_id // empty' "$manifest")"
exception_file="${release_dir}/build-exception.json"
if [[ "$tests_status" == skipped || "$scan_status" == skipped ]]; then
  [[ "$exception_id" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$ && -f "$exception_file" ]] \
    || die "Skipped release gates lack named signed exception evidence"
  [[ "$(jq -er '.exception_id' "$exception_file")" == "$exception_id" ]] \
    || die "Build exception evidence does not match the release manifest"
  jq -e --arg now "$(timestamp)" '
    .format == 1 and
    (.change_id | type == "string" and length >= 3) and
    (.approved_by | type == "string" and length >= 3) and
    (.approved_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")) and
    (.expires_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")) and
    .approved_at <= $now and .expires_at > $now and .approved_at < .expires_at and
    (.skipped_checks | type == "array" and length > 0 and all(.[]; . == "tests" or . == "vulnerability_scan"))
  ' "$exception_file" >/dev/null || die "Build exception evidence is malformed"
  expected_test_evidence=false
  expected_scan_evidence=false
  if [[ "$tests_status" == skipped ]]; then expected_test_evidence=true; fi
  if [[ "$scan_status" == skipped ]]; then expected_scan_evidence=true; fi
  [[ "$(jq -r --arg check tests '.skipped_checks | index($check) != null' "$exception_file")" == "$expected_test_evidence" ]] \
    || die "Build exception test-gate evidence is inconsistent"
  [[ "$(jq -r --arg check vulnerability_scan '.skipped_checks | index($check) != null' "$exception_file")" == "$expected_scan_evidence" ]] \
    || die "Build exception scan-gate evidence is inconsistent"
else
  [[ -z "$exception_id" && ! -e "$exception_file" ]] \
    || die "Release contains unneeded or inconsistent build exception evidence"
fi
manifest_hash="$(sha256sum "$checksums" | awk '{print $1}')"
signature_hash="$(sha256sum "$signature" | awk '{print $1}')"
images_hash="$(sha256sum "$images" | awk '{print $1}')"
release_manifest_hash="$(sha256sum "$manifest" | awk '{print $1}')"
trusted_fingerprint="$(openssl pkey -pubin -in "$trusted_public" -outform DER | sha256sum | awk '{print $1}')"

marker_tmp="${marker}.tmp.$$"
umask 077
cat >"$marker_tmp" <<EOF
format=2
version=${version}
checksums_sha256=${manifest_hash}
signature_sha256=${signature_hash}
images_sha256=${images_hash}
manifest_sha256=${release_manifest_hash}
trusted_key_fingerprint_sha256=${trusted_fingerprint}
verified_at=$(timestamp)
EOF
chmod 0600 "$marker_tmp"
set_deployment_ownership "$marker_tmp"
mv -f -- "$marker_tmp" "$marker"
info "Release $version verified; exact-artifact marker written to $marker"
