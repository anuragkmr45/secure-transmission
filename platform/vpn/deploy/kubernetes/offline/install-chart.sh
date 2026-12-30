#!/usr/bin/env bash
set -euo pipefail

bundle="${1:?usage: install-chart.sh BUNDLE_DIR SITE_VALUES [ACCEPTANCE_MANIFEST_OR_PROOF_PACK] [EXTERNAL_ACCESS_CONTRACT]}"
site_values="${2:?usage: install-chart.sh BUNDLE_DIR SITE_VALUES [ACCEPTANCE_MANIFEST_OR_PROOF_PACK] [EXTERNAL_ACCESS_CONTRACT]}"
acceptance_manifest="${3:-${ACCEPTANCE_EVIDENCE_MANIFEST:-}}"
external_access_contract="${4:-${EXTERNAL_ACCESS_CONTRACT:-}}"
lock="${bundle}/artifacts.lock.tsv"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${here}/../../.." && pwd)"

"${here}/verify-bundle.sh" "${bundle}" "${lock}"
test -f "${site_values}" || { echo "site values not found: ${site_values}" >&2; exit 64; }
grep -q -F CHANGE_ME "${site_values}" && {
  echo "site values contain unresolved sentinels" >&2
  exit 65
}

yaml_top_value() {
  awk -v key="$1" '
    $0 ~ "^[[:space:]]*" key "[[:space:]]*:" {
      sub("^[[:space:]]*" key "[[:space:]]*:[[:space:]]*", "", $0)
      gsub(/^[\"'\'' ]+|[\"'\'' ]+$/, "", $0)
      print
      exit
    }
  ' "${site_values}"
}

yaml_section_value() {
  awk -v section="$1" -v key="$2" '
    $0 ~ "^[^[:space:]][^:]*:[[:space:]]*$" {
      current=$0
      sub(":.*$", "", current)
      in_section=(current == section)
      next
    }
    in_section && $0 ~ "^[[:space:]][[:space:]]" key "[[:space:]]*:" {
      sub("^[[:space:]][[:space:]]" key "[[:space:]]*:[[:space:]]*", "", $0)
      gsub(/^[\"'\'' ]+|[\"'\'' ]+$/, "", $0)
      print
      exit
    }
  ' "${site_values}"
}

yaml_section_list() {
  awk -v section="$1" -v list="$2" '
    $0 ~ "^[^[:space:]][^:]*:[[:space:]]*$" {
      current=$0
      sub(":.*$", "", current)
      if (in_list) exit
      in_section=(current == section)
      next
    }
    in_section && $0 ~ "^[[:space:]][[:space:]]" list ":[[:space:]]*$" {
      in_list=1
      next
    }
    in_list && $0 ~ "^[[:space:]][[:space:]][A-Za-z0-9_]+:" { exit }
    in_list && $0 ~ "^[[:space:]][[:space:]][[:space:]][[:space:]]-[[:space:]]*" {
      sub("^[[:space:]][[:space:]][[:space:]][[:space:]]-[[:space:]]*", "", $0)
      gsub(/^[\"'\'' ]+|[\"'\'' ]+$/, "", $0)
      print
    }
  ' "${site_values}"
}

require_positive_integer() {
  local name="$1"
  local value="$2"
  if ! printf '%s' "${value}" | grep -Eq '^[0-9]+$'; then
    echo "${name} must be a positive integer" >&2
    exit 65
  fi
}

require_item_in_list() {
  local needle="$1"
  shift
  local item
  for item in "$@"; do
    if test "${item}" = "${needle}"; then
      return 0
    fi
  done
  return 1
}

validate_production_site_invariants() {
  local required_prerequisites=(
    externalApiLoadBalancerReady
    cniNetworkPolicyEnforcementValidated
    postgresHAReady
    caHAReady
    idpMfaHAReady
    dnsNtpHAReady
    offlineRegistryReady
    noBypassRoutingValidated
  )
  local prerequisite
  for prerequisite in "${required_prerequisites[@]}"; do
    if test "$(yaml_section_value sitePrerequisites "${prerequisite}")" != "true"; then
      echo "production requires sitePrerequisites.${prerequisite}=true" >&2
      exit 65
    fi
  done

  mapfile -t gateway_ids < <(yaml_section_list tunnelBroker gatewayIds)
  mapfile -t gateway_pools < <(yaml_section_list tunnelBroker gatewayPools)
  mapfile -t gateway_endpoints < <(yaml_section_list tunnelBroker gatewayEndpoints)
  if test "${#gateway_ids[@]}" -lt 4; then
    echo "production requires at least four tunnelBroker.gatewayIds" >&2
    exit 65
  fi
  unique_gateway_ids="$(printf '%s\n' "${gateway_ids[@]}" | sort -u | wc -l | tr -d ' ')"
  if test "${unique_gateway_ids}" != "${#gateway_ids[@]}"; then
    echo "production requires unique tunnelBroker.gatewayIds" >&2
    exit 65
  fi
  if test "${#gateway_pools[@]}" -ne "${#gateway_ids[@]}" || test "${#gateway_endpoints[@]}" -ne "${#gateway_ids[@]}"; then
    echo "production requires gatewayIds, gatewayPools, and gatewayEndpoints to have matching counts" >&2
    exit 65
  fi
  mapfile -t gateway_pool_ids < <(printf '%s\n' "${gateway_pools[@]}" | awk -F= '{print $1}')
  mapfile -t gateway_endpoint_ids < <(printf '%s\n' "${gateway_endpoints[@]}" | awk -F= '{print $1}')
  local gateway_id
  for gateway_id in "${gateway_ids[@]}"; do
    if ! require_item_in_list "${gateway_id}" "${gateway_pool_ids[@]}"; then
      echo "production gateway pool missing binding for ${gateway_id}" >&2
      exit 65
    fi
    if ! require_item_in_list "${gateway_id}" "${gateway_endpoint_ids[@]}"; then
      echo "production gateway endpoint missing binding for ${gateway_id}" >&2
      exit 65
    fi
  done

  minimum_gateway_nodes="$(yaml_section_value capacity minimumGatewayNodes)"
  sessions_per_gateway_node="$(yaml_section_value capacity sessionsPerGatewayNode)"
  max_concurrent_authorizations_per_gateway="$(yaml_section_value capacity maxConcurrentAuthorizationsPerGateway)"
  acceptance_concurrent_sessions="$(yaml_section_value capacity acceptanceConcurrentSessions)"
  require_n_plus_one="$(yaml_section_value capacity requireNPlusOne)"
  require_positive_integer capacity.minimumGatewayNodes "${minimum_gateway_nodes}"
  require_positive_integer capacity.sessionsPerGatewayNode "${sessions_per_gateway_node}"
  require_positive_integer capacity.maxConcurrentAuthorizationsPerGateway "${max_concurrent_authorizations_per_gateway}"
  require_positive_integer capacity.acceptanceConcurrentSessions "${acceptance_concurrent_sessions}"
  if test "${require_n_plus_one}" != "true"; then
    echo "production requires capacity.requireNPlusOne=true" >&2
    exit 65
  fi
  if test "${minimum_gateway_nodes}" -lt 4 || test "${sessions_per_gateway_node}" -lt 100 || test "${acceptance_concurrent_sessions}" -lt 300; then
    echo "production gateway capacity values are below the 300-session acceptance floor" >&2
    exit 65
  fi
  surviving_capacity="$(((minimum_gateway_nodes - 1) * sessions_per_gateway_node))"
  if test "${surviving_capacity}" -lt "${acceptance_concurrent_sessions}"; then
    echo "production N+1 surviving gateway capacity is below acceptanceConcurrentSessions" >&2
    exit 65
  fi
  if test "${max_concurrent_authorizations_per_gateway}" -gt "${sessions_per_gateway_node}"; then
    echo "production capacity.maxConcurrentAuthorizationsPerGateway must not exceed capacity.sessionsPerGatewayNode" >&2
    exit 65
  fi
}

resolve_acceptance_manifest() {
  local candidate="${1}"
  test -n "${candidate}" || return 0
  if test -f "${candidate}"; then
    printf '%s\n' "${candidate}"
    return 0
  fi
  if test -d "${candidate}" && test -f "${candidate}/manifest.json"; then
    printf '%s\n' "${candidate}/manifest.json"
    return 0
  fi
  if test -d "${candidate}" && test -f "${candidate}/demo-evidence-manifest/manifest.json"; then
    command -v node >/dev/null 2>&1 || {
      echo "Node.js must be present to validate proof-pack summary.json before using a proof-pack directory" >&2
      return 69
    }
    test -f "${candidate}/summary.json" || {
      echo "proof-pack directory requires summary.json with result: success: ${candidate}" >&2
      return 65
    }
    node "${repo_root}/scripts/assurance/verify-local-proof-pack-summary.mjs" --summary "${candidate}/summary.json" >/dev/null || {
      echo "proof-pack directory summary.json must pass cross-platform proof-pack summary verification: ${candidate}" >&2
      return 65
    }
    printf '%s\n' "${candidate}/demo-evidence-manifest/manifest.json"
    return 0
  fi
  printf '%s\n' "${candidate}"
}

require_site_image_matches_lock() {
  local values_key="${1}"
  local lock_name="${2}"
  local site_image
  local runtime_reference
  local canonical_digest
  local site_digest

  site_image="$(yaml_section_value images "${values_key}")"
  test -n "${site_image}" || {
    echo "site values missing images.${values_key}" >&2
    exit 65
  }
  runtime_reference="$(awk -F '\t' -v name="${lock_name}" '$1=="image" && $2==name {print $5}' "${lock}")"
  canonical_digest="$(awk -F '\t' -v name="${lock_name}" '$1=="image" && $2==name {print $6}' "${lock}")"
  test -n "${runtime_reference}" -a -n "${canonical_digest}" || {
    echo "offline lock missing image row for ${lock_name}" >&2
    exit 65
  }
  if test "${site_image}" != "${runtime_reference}"; then
    echo "site values images.${values_key} must exactly match locked runtime reference for ${lock_name}" >&2
    echo "expected ${runtime_reference}, found ${site_image}" >&2
    exit 65
  fi
  case "${site_image}" in
    *@sha256:*) ;;
    *) echo "site values images.${values_key} must use an @sha256 digest reference" >&2; exit 65 ;;
  esac
  site_digest="sha256:${site_image##*@sha256:}"
  if test "${site_digest}" != "${canonical_digest}"; then
    echo "site values images.${values_key} digest must match locked canonical digest for ${lock_name}" >&2
    echo "expected ${canonical_digest}, found ${site_digest}" >&2
    exit 65
  fi
}

validate_external_access_contract() {
  local contract="${1}"
  command -v node >/dev/null 2>&1 || {
    echo "Node.js must be present to validate the completed external-access contract" >&2
    exit 69
  }
  test -f "${contract}" || {
    echo "external-access contract not found: ${contract}" >&2
    exit 64
  }
  local evidence
  evidence="$(mktemp)"
  node "${repo_root}/scripts/assurance/run-external-access-contract-guard.mjs" \
    --contract "${contract}" \
    --site-values "${site_values}" \
    --require-no-sentinels \
    --output "${evidence}"
  rm -f "${evidence}"
}

deployment_stage="$(yaml_top_value deploymentStage)"
acceptance_manifest_sha256="$(yaml_top_value acceptanceEvidenceManifestSha256)"
if ! printf '%s' "${acceptance_manifest_sha256}" | grep -Eq '^[a-f0-9]{64}$'; then
  echo "acceptanceEvidenceManifestSha256 must be a lowercase 64-character SHA-256" >&2
  exit 65
fi
if test "${deployment_stage}" = "production"; then
  validate_production_site_invariants
  test -n "${acceptance_manifest}" || {
    echo "production install requires ACCEPTANCE_EVIDENCE_MANIFEST or a third argument pointing to manifest.json or a proof-pack directory" >&2
    exit 65
  }
  test -n "${external_access_contract}" || {
    echo "production install requires EXTERNAL_ACCESS_CONTRACT or a fourth argument pointing to external-access-commissioning.site.json" >&2
    exit 65
  }
  acceptance_manifest="$(resolve_acceptance_manifest "${acceptance_manifest}")" || exit $?
  test -f "${acceptance_manifest}" || {
    echo "acceptance evidence manifest not found: ${acceptance_manifest}" >&2
    exit 64
  }
  actual_acceptance_manifest_sha256="$(sha256sum "${acceptance_manifest}" | awk '{print $1}')"
  if test "${acceptance_manifest_sha256}" != "${actual_acceptance_manifest_sha256}"; then
    echo "acceptanceEvidenceManifestSha256 does not match ${acceptance_manifest}" >&2
    echo "expected ${actual_acceptance_manifest_sha256}, found ${acceptance_manifest_sha256}" >&2
    exit 65
  fi
  validate_external_access_contract "${external_access_contract}"
fi

require_site_image_matches_lock api secure-transmission-api
require_site_image_matches_lock web secure-transmission-web
require_site_image_matches_lock firewall secure-transmission-firewall
require_site_image_matches_lock gateway secure-transmission-gateway
if test "$(yaml_section_value supportAssistant enabled)" = "true"; then
  require_site_image_matches_lock supportAssistant secure-transmission-support-assistant
fi

helm_archive="$(awk -F '\t' '$1=="tool" && $2=="helm" {print $3}' "${lock}")"
chart_archive="$(awk -F '\t' '$1=="chart" && $2=="secure-transmission-0.1.0" {print $3}' "${lock}")"
test -n "${helm_archive}" -a -n "${chart_archive}" || { echo "Helm/chart lock rows missing" >&2; exit 65; }

tools="$(mktemp -d)"
trap 'rm -rf "${tools}"' EXIT
tar -xzf "${bundle}/${helm_archive}" -C "${tools}"
helm_bin="${tools}/linux-amd64/helm"
test -x "${helm_bin}" || { echo "locked Helm archive layout is invalid" >&2; exit 65; }
rendered="${tools}/secure-transmission-rendered.yaml"

"${helm_bin}" lint "${bundle}/${chart_archive}" \
  --namespace secure-transmission-control \
  --kube-version 1.36.3 \
  --values "${site_values}" \
  --strict
"${helm_bin}" template secure-transmission "${bundle}/${chart_archive}" \
  --namespace secure-transmission-control \
  --kube-version 1.36.3 \
  --values "${site_values}" > "${rendered}"

if grep -nE '^[[:space:]]*externalIPs:' "${rendered}"; then
  echo "deprecated/bypass-prone Service externalIPs is forbidden" >&2
  exit 65
fi
if grep -nE '^[[:space:]]*image:[[:space:]]*[^[:space:]]+:(latest|[A-Za-z0-9._-]+)[[:space:]]*$' "${rendered}"; then
  echo "every workload image must use an immutable @sha256 digest" >&2
  exit 65
fi

"${helm_bin}" upgrade --install secure-transmission "${bundle}/${chart_archive}" \
  --namespace secure-transmission-control \
  --values "${site_values}" \
  --atomic \
  --wait \
  --wait-for-jobs \
  --timeout 15m

echo "chart installed from verified local files only"
