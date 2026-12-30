#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

version=""
output_directory="${ROOT_DIR}/deploy/bundles"
signing_private=""
signing_key_id=""
skip_tests=false
skip_vulnerability_scan=false
exception_evidence=""

while (($#)); do
  case "$1" in
    --version)
      version="${2:?--version requires a value}"
      shift 2
      ;;
    --output-directory)
      output_directory="$(resolve_path "${2:?--output-directory requires a path}")"
      shift 2
      ;;
    --signing-private-key)
      signing_private="$(resolve_path "${2:?--signing-private-key requires a path}")"
      shift 2
      ;;
    --signing-key-id)
      signing_key_id="${2:?--signing-key-id requires a value}"
      shift 2
      ;;
    --skip-tests)
      skip_tests=true
      shift
      ;;
    --skip-vulnerability-scan)
      skip_vulnerability_scan=true
      shift
      ;;
    --exception-evidence)
      exception_evidence="$(resolve_path "${2:?--exception-evidence requires a path}")"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/operations/build-offline-bundle.sh --version VERSION \
  --signing-private-key FILE --signing-key-id ID [options]

Requires locally staged base/runtime images, Syft, and (unless explicitly
excepted) an offline Grype vulnerability database. --skip-tests or
--skip-vulnerability-scan requires a signed-release --exception-evidence JSON
record naming the approval. Base images must already exist locally by digest.
EOF
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "A safe --version is required"
[[ "$signing_key_id" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$ ]] || die "A stable --signing-key-id is required"
[[ -f "$signing_private" && ! -L "$signing_private" ]] || die "Release signing private key is missing or a symlink"
signing_mode="$(stat -c '%a' "$signing_private")"
(( (8#$signing_mode & 8#077) == 0 )) || die "Release signing private key must have mode 0600 or stricter"

require_command docker
require_command jq
require_command npm
require_command node
require_command openssl
require_command sha256sum
require_command syft
require_command tar
if [[ "$skip_vulnerability_scan" != true ]]; then require_command grype; fi

openssl pkey -in "$signing_private" -noout -text 2>/dev/null | grep -qi ED25519 \
  || die "Release signing key must be Ed25519 PKCS#8 PEM"

if [[ "$skip_tests" == true || "$skip_vulnerability_scan" == true ]]; then
  [[ -f "$exception_evidence" && ! -L "$exception_evidence" ]] \
    || die "Skipped release gates require --exception-evidence with a regular, non-symlink JSON file"
  jq -e --arg now "$(timestamp)" '
    .format == 1 and
    (.exception_id | type == "string" and test("^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$")) and
    (.change_id | type == "string" and length >= 3) and
    (.approved_by | type == "string" and length >= 3) and
    (.approved_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")) and
    (.expires_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")) and
    .approved_at <= $now and .expires_at > $now and .approved_at < .expires_at and
    (.skipped_checks | type == "array" and length > 0 and all(.[]; . == "tests" or . == "vulnerability_scan"))
  ' "$exception_evidence" >/dev/null \
    || die "Release exception evidence is malformed"
  exception_expiry="$(jq -er '.expires_at' "$exception_evidence")"
  [[ "$exception_expiry" > "$(timestamp)" ]] || die "Release exception evidence is expired"
  if [[ "$skip_tests" == true ]]; then
    jq -e '.skipped_checks | index("tests") != null' "$exception_evidence" >/dev/null \
      || die "Exception evidence does not approve skipping tests"
  else
    jq -e '.skipped_checks | index("tests") == null' "$exception_evidence" >/dev/null \
      || die "Exception evidence names a test skip that this build did not use"
  fi
  if [[ "$skip_vulnerability_scan" == true ]]; then
    jq -e '.skipped_checks | index("vulnerability_scan") != null' "$exception_evidence" >/dev/null \
      || die "Exception evidence does not approve skipping the vulnerability scan"
  else
    jq -e '.skipped_checks | index("vulnerability_scan") == null' "$exception_evidence" >/dev/null \
      || die "Exception evidence names a vulnerability-scan skip that this build did not use"
  fi
elif [[ -n "$exception_evidence" ]]; then
  die "--exception-evidence is accepted only when a release gate is explicitly skipped"
fi

if [[ "$skip_tests" != true ]]; then
  info "Running locked backend install, type checks, tests, and build"
  npm --prefix "$ROOT_DIR/server" ci --no-audit --no-fund
  npm --prefix "$ROOT_DIR/server" run typecheck
  npm --prefix "$ROOT_DIR/server" test
  npm --prefix "$ROOT_DIR/server" run build
  info "Running zero-dependency frontend tests"
  npm --prefix "$ROOT_DIR/web" test
  info "Running gateway authorization/policy-delivery tests"
  npm --prefix "$ROOT_DIR/gateway-agent" run check
  info "Running firewall snapshot/enforcement tests"
  npm --prefix "$ROOT_DIR/firewall-reconciler" run check
  info "Running portable endpoint and tester-tool contract tests"
  node --test "$ROOT_DIR/client/portable/test/"*.test.mjs \
    "$ROOT_DIR/client/linux/test/"*.test.mjs "$ROOT_DIR/client/macos/test/"*.test.mjs \
    "$ROOT_DIR/deploy/testing/"*.test.mjs
else
  warn "Release tests explicitly skipped; this bundle is not production-eligible without external evidence"
fi

api_image="secure-transmission-api:${version}"
web_image="secure-transmission-web:${version}"
postgres_image="postgres:17.10-alpine3.24"
node_base_image="node:22.23.1-alpine3.24"
nginx_base_image="nginx:1.30.4-alpine3.24"

local_digest_reference() {
  local image="$1" label="$2" digest
  docker image inspect "$image" >/dev/null 2>&1 \
    || die "$label image is not staged locally: $image"
  digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$image" 2>/dev/null || true)"
  [[ "$digest" == *@sha256:* ]] \
    || die "$label image has no repository digest; import the approved digest-pinned image before building"
  printf '%s\n' "$digest"
}

node_base_digest="$(local_digest_reference "$node_base_image" "Pinned Node base")"
nginx_base_digest="$(local_digest_reference "$nginx_base_image" "Pinned NGINX base")"
postgres_digest="$(local_digest_reference "$postgres_image" "Pinned PostgreSQL runtime")"

info "Building application images from locally staged digest-bound bases"
DOCKER_BUILDKIT=1 docker build --pull=false \
  --build-arg "NODE_BASE_IMAGE=${node_base_digest}" \
  --target api --tag "$api_image" "$ROOT_DIR"
DOCKER_BUILDKIT=1 docker build --pull=false \
  --build-arg "NGINX_BASE_IMAGE=${nginx_base_digest}" \
  --target web --tag "$web_image" "$ROOT_DIR"

ensure_private_directory "$output_directory"
final_directory="${output_directory}/secure-transmission-${version}"
[[ ! -e "$final_directory" ]] || die "Release output already exists: $final_directory"
staging="$(mktemp -d "${output_directory}/.bundle.XXXXXX")"
cleanup() { rm -rf -- "$staging"; }
trap cleanup EXIT

info "Copying source and deployment controls without runtime secrets"
source_inputs=(
  Dockerfile compose.yaml compose.build.yaml compose.demo-access.yaml compose.demo-split-app.yaml
  .dockerignore .gitignore README.md SECURITY.md CHANGELOG.md DEMO-RUNBOOK.md
  Docs deploy scripts server web gateway-agent firewall-reconciler shared
  support-assistant governance trackers client demo
)
for source_input in "${source_inputs[@]}"; do
  [[ -e "${ROOT_DIR}/${source_input}" ]] || die "Required release source is missing: $source_input"
done
tar -C "$ROOT_DIR" \
  --exclude=.git \
  --exclude=.agents \
  --exclude='.env*' \
  --exclude='*/.env*' \
  --exclude='*/node_modules' \
  --exclude='*/dist' \
  --exclude='*/coverage' \
  --exclude='*/.gradle' \
  --exclude='*/build' \
  --exclude='*/TestResults' \
  --exclude='client/windows/src/*/bin' \
  --exclude='client/windows/src/*/bin/**' \
  --exclude='client/windows/src/*/obj' \
  --exclude='client/windows/src/*/obj/**' \
  --exclude='client/windows/tests/*/bin' \
  --exclude='client/windows/tests/*/bin/**' \
  --exclude='client/windows/tests/*/obj' \
  --exclude='client/windows/tests/*/obj/**' \
  --exclude=deploy/runtime \
  --exclude=deploy/backups \
  --exclude=deploy/bundles \
  --exclude=deploy/release \
  --exclude=deploy/state \
  -cf - \
  "${source_inputs[@]}" \
  | tar -C "$staging" -xf -
tar -C "$ROOT_DIR" -cf - .env.example server/.env.example \
  | tar -C "$staging" -xf -

unexpected_entry="$(find "$staging" -mindepth 1 ! -type d ! -type f -print -quit)"
[[ -z "$unexpected_entry" ]] \
  || die "Release source contains an unsupported non-regular entry: $unexpected_entry"
unexpected_secret_file="$(find "$staging" -type f \( \
  -iname '*.pem' -o -iname '*.key' -o -iname '*.p12' -o -iname '*.pfx' \
  -o -iname '*.jks' -o -iname '*.keystore' -o -iname '*.der' -o -iname '*.age' \
  -o -iname '*.dump' -o -iname '*.sql.gz' -o -name 'id_rsa' -o -name 'id_ed25519' \
  \) -print -quit)"
[[ -z "$unexpected_secret_file" ]] \
  || die "Release source contains forbidden key, credential, or data material: $unexpected_secret_file"
node "${SCRIPT_DIR}/scan-release-source.mjs" "$staging"

mkdir -p "$staging/deploy/release" "$staging/deploy/runtime/secrets" \
  "$staging/deploy/runtime/tls" "$staging/deploy/runtime/trust"
chmod 0700 "$staging/deploy/runtime/secrets" "$staging/deploy/runtime/tls" "$staging/deploy/runtime/trust"
find "$staging/scripts" "$staging/deploy/kubernetes" \
  "$staging/gateway-agent" "$staging/firewall-reconciler" \
  -type f -name '*.sh' -exec chmod 0755 {} +
if [[ -n "$exception_evidence" ]]; then
  cp -- "$exception_evidence" "$staging/deploy/release/build-exception.json"
  chmod 0600 "$staging/deploy/release/build-exception.json"
fi

info "Exporting all runtime images for air-gapped loading"
docker save --output "$staging/deploy/release/images.tar" \
  "$api_image" "$web_image" "$postgres_image"

info "Generating SPDX SBOMs"
syft "$api_image" -o "spdx-json=$staging/deploy/release/sbom-api.spdx.json"
syft "$web_image" -o "spdx-json=$staging/deploy/release/sbom-web.spdx.json"
syft "$postgres_image" -o "spdx-json=$staging/deploy/release/sbom-postgres.spdx.json"
syft "dir:$staging/server" -o "spdx-json=$staging/deploy/release/sbom-source.spdx.json"
syft "dir:$staging/gateway-agent" \
  -o "spdx-json=$staging/deploy/release/sbom-gateway-agent-source.spdx.json"
syft "dir:$staging/firewall-reconciler" \
  -o "spdx-json=$staging/deploy/release/sbom-firewall-source.spdx.json"
syft "dir:$staging/client/windows" \
  -o "spdx-json=$staging/deploy/release/sbom-windows-client-source.spdx.json"

if [[ "$skip_vulnerability_scan" != true ]]; then
  info "Scanning images with the installed offline vulnerability database"
  export GRYPE_DB_AUTO_UPDATE=false
  for item in "api|$api_image" "web|$web_image" "postgres|$postgres_image"; do
    IFS='|' read -r label image <<<"$item"
    grype "$image" --fail-on high -o json >"$staging/deploy/release/vulnerabilities-${label}.json" \
      || die "High/critical vulnerabilities found in $image or the offline scan failed"
  done
else
  warn "Offline vulnerability scan explicitly skipped"
  printf '{"status":"skipped","reason":"explicit build flag"}\n' \
    >"$staging/deploy/release/vulnerabilities-SKIPPED.json"
fi

source_revision=unavailable
if git -C "$ROOT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  source_revision="$(git -C "$ROOT_DIR" rev-parse HEAD)"
fi
source_tree_digest="$(
  cd "$staging"
  find . -type f ! -path './deploy/release/*' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum \
    | sha256sum \
    | awk '{print $1}'
)"
schema_migration_set_digest="$(
  cd "$staging"
  find ./server/migrations -maxdepth 1 -type f -name '*.sql' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum \
    | sha256sum \
    | awk '{print $1}'
)"
latest_migration="$(find "$staging/server/migrations" -maxdepth 1 -type f -name '*.sql' -printf '%f\n' | LC_ALL=C sort | tail -n1)"
[[ -n "$latest_migration" ]] || die "Release contains no schema migration"
api_id="$(docker image inspect --format '{{.Id}}' "$api_image")"
web_id="$(docker image inspect --format '{{.Id}}' "$web_image")"
postgres_id="$(docker image inspect --format '{{.Id}}' "$postgres_image")"
target_os="$(docker image inspect --format '{{.Os}}' "$api_image")"
target_architecture="$(docker image inspect --format '{{.Architecture}}' "$api_image")"
for image in "$web_image" "$postgres_image"; do
  [[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")" == "${target_os}/${target_architecture}" ]] \
    || die "Runtime images do not target one common platform"
done
created_at="$(timestamp)"
tests_status=passed
scan_status=passed
if [[ "$skip_tests" == true ]]; then tests_status=skipped; fi
if [[ "$skip_vulnerability_scan" == true ]]; then scan_status=skipped; fi
exception_id_json=null
if [[ -n "$exception_evidence" ]]; then
  exception_id_json="$(jq -c '.exception_id' "$exception_evidence")"
fi

cat >"$staging/deploy/release/manifest.json" <<EOF
{
  "format": 2,
  "product": "secure-transmission",
  "version": "${version}",
  "created_at": "${created_at}",
  "source_revision": "${source_revision}",
  "source_tree_sha256": "${source_tree_digest}",
  "signing_key_id": "${signing_key_id}",
  "target_platform": {"os": "${target_os}", "architecture": "${target_architecture}"},
  "supported_minimums": {"host_os": "linux", "docker_compose": "2.20.0", "memory_mb": 4096, "free_disk_gb": 20},
  "schema": {"latest_migration": "${latest_migration}", "migration_set_sha256": "${schema_migration_set_digest}"},
  "build_bases": {"node": "${node_base_digest}", "nginx": "${nginx_base_digest}"},
  "postgresql": {"major": 17, "compatibility": "PostgreSQL 17.x", "runtime_reference": "${postgres_image}", "runtime_digest": "${postgres_digest}"},
  "release_gates": {"tests": "${tests_status}", "vulnerability_scan": "${scan_status}", "exception_id": ${exception_id_json}},
  "images": {
    "api": {"reference": "${api_image}", "id": "${api_id}"},
    "web": {"reference": "${web_image}", "id": "${web_id}"},
    "postgres": {"reference": "${postgres_image}", "id": "${postgres_id}"}
  },
  "single_host_limit": "Two API processes do not provide host-level HA"
}
EOF

cat >"$staging/deploy/release/release.env" <<EOF
RELEASE_VERSION=${version}
API_IMAGE=${api_image}
WEB_IMAGE=${web_image}
POSTGRES_IMAGE=${postgres_image}
EOF

openssl pkey -in "$signing_private" -pubout >"$staging/deploy/release/release-signing-public.pem"

(
  cd "$staging"
  find . -type f \
    ! -path './deploy/release/checksums.sha256' \
    ! -path './deploy/release/checksums.sig' \
    ! -path './.release-verified' \
    -print0 \
    | sort -z \
    | xargs -0 sha256sum >deploy/release/checksums.sha256
)

openssl pkeyutl -sign -rawin \
  -inkey "$signing_private" \
  -in "$staging/deploy/release/checksums.sha256" \
  -out "$staging/deploy/release/checksums.sig"

mv -- "$staging" "$final_directory"
trap - EXIT
outer_archive="${final_directory}.tar.gz"
tar -C "$output_directory" -czf "$outer_archive" "$(basename -- "$final_directory")"
(
  cd "$output_directory"
  sha256sum "$(basename -- "$outer_archive")" >"$(basename -- "$outer_archive").sha256"
)
openssl pkeyutl -sign -rawin \
  -inkey "$signing_private" \
  -in "${outer_archive}.sha256" \
  -out "${outer_archive}.sha256.sig"
info "Signed offline release created: $outer_archive"
info "Authenticate ${outer_archive}.sha256 before extracting the archive"
info "Transport the trusted release public key through a separate authenticated channel"
