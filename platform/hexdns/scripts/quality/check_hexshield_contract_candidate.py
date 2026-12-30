#!/usr/bin/env python3
"""Validate the HexDNS-owned HexShield integration-candidate package."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CANDIDATE = ROOT / "evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json"
PACKAGE = ROOT / "contracts/hexdns-hexshield/v1"

EXPECTED_ROUTES = [
    "GET /api/v1/integrations/hexshield/capabilities",
    "POST /api/v1/integrations/hexshield/application-records",
    "GET /api/v1/integrations/hexshield/application-records/{changeId}",
    "GET /api/v1/integrations/hexshield/application-records/{changeId}/desired-state",
    "GET /api/v1/integrations/hexshield/application-records/{changeId}/observed-state",
    "GET /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification",
    "POST /api/v1/integrations/hexshield/application-record-removals",
    "GET /api/v1/integrations/hexshield/application-records/{changeId}/tombstone",
    "POST /api/v1/integrations/acme-dns01/present",
    "GET /api/v1/integrations/acme-dns01/status/{intentId}",
    "POST /api/v1/integrations/acme-dns01/cleanup",
    "POST /api/v1/integrations/acme-dns01/cleanup-stale",
    "POST /api/v1/integrations/acme-dns01/check",
]

REQUIRED_CAPABILITIES = {
    "GetCapabilities",
    "RequestApplicationRecord",
    "RequestApplicationRecordRemoval",
    "GetApplicationRecordTombstone",
    "GetApplicationRecordChange",
    "GetApplicationRecordDesiredState",
    "GetApplicationRecordObservedState",
    "GetAuthoritativeVerification",
    "RequestDNS01Present",
    "GetDNS01Status",
    "RequestDNS01Cleanup",
    "RequestDNS01CleanupStale",
    "CheckDNS01Propagation",
}
REQUIRED_INTEGRATION_CAPABILITIES = REQUIRED_CAPABILITIES | {
    "complete_rrset_application_records",
    "exact_txt_cleanup",
    "txt_sibling_preservation",
    "bounded_polling",
    "fenced_agent_publication",
    "independent_authoritative_observation",
}
EXPECTED_AUTHENTICATION_METHOD = "Bearer API token or authenticated Manager actor context"
EXPECTED_AUTHORIZATION_SCOPES = {
    "hexshield:read",
    "hexshield:application_records:write",
    "hexshield:zone:<zone-name>",
    "hexshield:environment:<environment>",
    "hexshield:site:<site>",
    "hexshield:application:<application-id>",
    "hexshield:fqdn:<fqdn>",
    "hexshield:record-type:<A|AAAA|CNAME>",
    "hexshield:gateway:<gateway-cluster-id>",
    "hexshield:gateway-value:<A|AAAA|CNAME>:<canonical-value>",
    "hexshield:max-ttl:<seconds>",
    "dns01:read",
    "dns01:present",
    "dns01:cleanup",
    "dns01:check",
    "dns01:zone:<zone-name>",
}
EXPECTED_REQUIRED_TLS_MODE = (
    "HTTPS for Manager API transport; deployment profiles may additionally require service-to-service mTLS"
)
EXPECTED_LIVE_EVIDENCE_LEVEL = "IMPLEMENTED_AND_RUNTIME_VERIFIED_BOUNDED_LOCAL_LAB"
EXPECTED_RELEASE_ELIGIBILITY = "not_production_ready_bounded_integration_candidate"
EXPECTED_TEST_COMMANDS = [
    "bash -n scripts/dev/lab-acme-dns01-agent-writer-smoke.sh",
    "make lab-hexshield-agent-ha-smoke",
    "make contract-check-strict",
    "make docs-check",
    "make tracker-check",
    "make fmt-check",
    "make secret-scan",
    "git diff --check",
]
EXPECTED_MACRO_SLICE_GATES = {
    "application_record_publication",
    "contract_tests",
    "dns01_agent_publication",
    "docker_integration",
    "independent_observation",
}
EXPECTED_LIMITATIONS = {
    "Removal and tombstone operations are locally regression-tested only. Retained runtime evidence covers the earlier publication workflow, not live removal or recovery.",
    "Candidate is bounded to local Docker/lab evidence, not a production deployment.",
    "Production VIP evidence remains open.",
    "Production independent observer evidence remains open.",
    "Production Postgres/PowerDNS deployment evidence remains open.",
    "Broad Dockerized browser UAT remains blocked by the clean-target frontend Docker qualification gap.",
    "The candidate does not mark HexDNS production-ready.",
}
EXPECTED_RUNTIME_EVIDENCE = {
    "artifact": ".hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json",
    "artifact_sha256": "8998ac984eb2e5c31d9e0550dcb788456fe83a784765a136888c4748e4732860",
    "authoritative_verification": "observed",
    "authoritative_verification_filter_mode": "retained-binding-no-query",
    "change_id": "f3ccff82-9034-4b6c-9e52-06e5601c51b5",
    "fqdn": "app.hexshield.test.",
    "observed_state_id": "d7d39331-9958-4712-992b-e42ac53b43ca",
    "retained_binding_readback": True,
    "rrset": ["10.20.60.81", "10.20.60.82"],
    "sources": [
        "hidden-primary",
        "secondary-1",
        "secondary-2",
        "site-a-authoritative-vip",
        "site-b-authoritative-vip",
    ],
    "writer_soa_serial": 2026072503,
    "zone": "hexshield.test.",
}
EXPECTED_CANDIDATE_IDENTITY = {
    "schema": "hexdns-hexshield-integration-candidate-v1",
    "integration_candidate": True,
    "generated_at": "2026-12-30T08:35:04Z",
    "product": "HexDNS",
    "product_version": "0.22.0-rc3",
    "manager_openapi_version": "0.22.0-rc3",
    "contract_semantic_version": "1.1.0",
    "api_version": "hexdns-hexshield-application-record-v1",
    "contract_package": "contracts/hexdns-hexshield/v1",
}
EXPECTED_REQUEST_RESPONSE_SCHEMA_HASHES = {
    "dns01_requests": {
        "path": "contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json",
        "sha256": "dd91368d851e8e546c4805e20283df52eab2468a78e647b4c1a699510c692609",
    },
    "dns01_results": {
        "path": "contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json",
        "sha256": "1c710d1778dea43fbd79b153a901f7ded1f0cf1806eaafd2cc077915c4bcf76a",
    },
    "hexshield_application_record_request": {
        "path": "contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-request.schema.json",
        "sha256": "4d4d9a0aeccf24502aa6db64dd6a9351041e0b042eeb1ec10f8d8d33b48c3a82",
    },
    "hexshield_application_record_result": {
        "path": "contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json",
        "sha256": "08ef2becde3cd5cc57e2a934858f0a310781276bb8abb0fd359fc28f1673a7d1",
    },
}
EXPECTED_ERROR_CODE_LIST = {
    "path": "contracts/hexdns-hexshield/v1/error-codes.json",
    "sha256": "ef819c0310da8cd54b48483dbd877198744e7acc722bc895877f2bc7ce8384e8",
}
EXPECTED_CONTRACT_FILE_HASHES = [
    {
        "path": "contracts/hexdns-hexshield/v1/README.md",
        "sha256": "7816d4c782cea80eb4f4c295de93dd34c52db94d8e796398de84af1d5174a3ce",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/openapi.yaml",
        "sha256": "47bfe183cb7b20f67108af87dd1de49f5f6b6aa746ae7d9e92c224343bd79d59",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/error-codes.json",
        "sha256": "ef819c0310da8cd54b48483dbd877198744e7acc722bc895877f2bc7ce8384e8",
    },
]
EXPECTED_FIXTURE_HASHES = [
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/application-record-authoritative-verification-observed.json",
        "sha256": "48a5601605724057b7a69b6dc0af7ce08316d45032c14d5a13e57e054de1eff5",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/application-record-change-response-observed.json",
        "sha256": "674dc3215ea9c037baa47dfbe771129aef762ca0d4730c8c9c748ff011063833",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/application-record-desired-state-response.json",
        "sha256": "337425215f87add1d6989d966eafc799407cc33f73d8cfb5465faf0a25bcd47c",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/application-record-request.json",
        "sha256": "ee869c8df5cc733f8787ebacbf1e25352c571d4c7567d83ef2014de32ee30a54",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/application-record-response-accepted.json",
        "sha256": "317678ac0b68e725a0cb14429a0424c2d57d5480cbf6b4ab93f22b36d41d064b",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-check-request.json",
        "sha256": "2a8771c37095db317dfab5135249dd211b7f2007e21e2d9cfe798f7cb2496b11",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-observed.json",
        "sha256": "9905062d22b2587515176db24537a1773b0c57bac39bddaf99b6dd6fca369891",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-missing-agent-intent.json",
        "sha256": "28e4b42d5861ae1058889a75590e48c5d1b073838a159ade819a08eed80ae1bf",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-pending.json",
        "sha256": "7b0b24f67a5b4b8dea776b72694a7fe3db8816677fd1b40508f76f761f9eca5f",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-request.json",
        "sha256": "45df2c593048959e9a4b6776ce4c602a69e6d8f0d33c3293072bd04a864acd1d",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-response-intent-recorded.json",
        "sha256": "0458f64fd9ad99818e301e895659ec56366d804ebabf223b8f02d7d17a570749",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-response-cleaned.json",
        "sha256": "4875ffe026c7cbaced79a122b16067c6ab39bff9d23fb9878d5fdcc5958fafce",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-request.json",
        "sha256": "328135b89c2d577446247880739ec5829a9d9a61888e65226bb93fa03e60a900",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-intent-recorded.json",
        "sha256": "3845f2417dee0c6ffcdadb67e8be5f5c82a9a93e3a20409bfc334b41a469ab39",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-no-stale-intents.json",
        "sha256": "762c7ab3f872e83ec14b2a231ebf4d7e5a4f2917c460f93e91ffe46893e3ec0d",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-present-request.json",
        "sha256": "d24b2bc6441a24e9da4ee37bded3384db27c35ccd142b1bf8d470afb467da72a",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-present-response-intent-recorded.json",
        "sha256": "fbe5ccad0c70370197bc7ec50e667d10589f0c7341d7245e4ba2ce3364373db8",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-cleaned.json",
        "sha256": "59a5b585e9a5ccc465dc7c9da9ad17839b086632cb540d26278b047b6f895594",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-cleanup-pending.json",
        "sha256": "fe07dc7e57cd576f4a0fbc1bc6915ede0257f444a00ea239b043edcb56cc5479",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-observation-pending.json",
        "sha256": "cb96fe6b10649d628bf3a6ab4024b0611dd98f6f82d7e7c8d8dc6a667e10aee0",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-observed.json",
        "sha256": "1a80b8acda18b473fb709b144389daddcb6a606b7eca0f940ce064754e54a94a",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-pending-agent.json",
        "sha256": "fec4ea27d8923daf7442d38e1576e2d1789a94b4bf85978ae88a10dfaedf354d",
    },
    {
        "path": "contracts/hexdns-hexshield/v1/fixtures/hexshield-capabilities-response.json",
        "sha256": "3ecd112c9839f55fe61ca5144e810377490f60a25a91bc9e597302b572db0334",
    },
]
EXPECTED_FIXTURES_HASH = "fc5db2af131c3443afb4a3859132a339ebda175f3bcace2f42ed6de9cf641aba"

DNS01_OPERATION_ROUTES = {
    "RequestDNS01Present",
    "GetDNS01Status",
    "RequestDNS01Cleanup",
    "RequestDNS01CleanupStale",
    "CheckDNS01Propagation",
}

EXPECTED_DNS01_ROUTES = {
    "RequestDNS01Present": "/api/v1/integrations/acme-dns01/present",
    "GetDNS01Status": "/api/v1/integrations/acme-dns01/status/{intentId}",
    "RequestDNS01Cleanup": "/api/v1/integrations/acme-dns01/cleanup",
    "RequestDNS01CleanupStale": "/api/v1/integrations/acme-dns01/cleanup-stale",
    "CheckDNS01Propagation": "/api/v1/integrations/acme-dns01/check",
}

DNS01_PERMISSIONS = {"dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"}
DNS01_ACCEPTED_INTENT_DOES_NOT_MEAN = {
    "agent_applied",
    "authoritative_dns_live",
    "dns01_propagated",
}
DNS01_SUCCESS_REQUIRES = {"fenced_agent_publication", "authoritative_txt_observation"}
HEXSHIELD_APPLICATION_RECORD_TYPES = {"A", "AAAA", "CNAME"}
HEXSHIELD_FORBIDDEN_RECORD_TYPES = {
    "NS",
    "SOA",
    "DNSKEY",
    "DS",
    "TXT",
    "MX",
    "SRV",
    "PTR",
    "CAA",
}
HEXSHIELD_AUTHORIZATION_PERMISSIONS = {
    "hexshield:read",
    "hexshield:application_records:write",
}
HEXSHIELD_AUTHORIZATION_SCOPE_PREFIXES = {
    "hexshield:zone:",
    "hexshield:environment:",
    "hexshield:site:",
    "hexshield:application:",
    "hexshield:fqdn:",
    "hexshield:record-type:",
    "hexshield:gateway:",
    "hexshield:gateway-value:",
    "hexshield:max-ttl:",
}
HEXSHIELD_AUTHORITATIVE_SUCCESS_REQUIRES = {
    "agent_delivery",
    "PowerDNS_readback",
    "secondary_convergence",
    "dnsdist_vip_answer",
    "independent_observer_evidence",
    "no_prohibited_drift",
}
HEXSHIELD_REQUEST_ACCEPTED_DOES_NOT_MEAN = {
    "agent_applied",
    "authoritative_dns_live",
    "converged",
}
HEXSHIELD_EXACT_TEXT_PATTERN = "^[^\\s\\x00-\\x1F\\x7F-\\x9F\\uFFFD](?:[^\\x00-\\x1F\\x7F-\\x9F\\uFFFD]*[^\\s\\x00-\\x1F\\x7F-\\x9F\\uFFFD])?$"
HEXSHIELD_RECORD_VALUE_MAX_LENGTH = 253
DNS01_RECORD_PROVIDER_STATUSES = {"intent_recorded", "cleanup_intent_recorded", "cleanup_observed"}
DNS01_INTENT_PROVIDER_STATUSES = {
    "intent_recorded",
    "agent_applied",
    "authoritative_observed",
    "cleanup_intent_recorded",
    "cleanup_agent_applied",
    "cleanup_observed",
    "failed",
    "expired",
    "ambiguous",
    "unknown",
}
DNS01_AGENT_STATUSES = {
    "pending_agent_delivery",
    "agent_applied",
    "observed",
    "pending_agent_cleanup",
    "cleanup_agent_applied",
    "cleaned",
    "failed",
    "expired",
    "ambiguous",
    "unknown",
}
DNS01_CLEANUP_STALE_PROVIDER_STATUSES = {"cleanup_intent_recorded", "no_stale_intents"}
MANAGER_ACME_DNS01_RECORD_INTENT_STATUSES = {
    "requested",
    "desired",
    "queued",
    "delivered",
    "agent_acknowledged",
    "cleanup_requested",
    "cleanup_desired",
    "cleaned",
}
MANAGER_ACME_DNS01_STATUS_INTENT_STATUSES = {
    "requested",
    "desired",
    "queued",
    "delivered",
    "agent_acknowledged",
    "observation_pending",
    "observed",
    "cleanup_requested",
    "cleanup_desired",
    "cleanup_delivered",
    "cleaned",
    "failed",
    "expired",
    "ambiguous",
}
MANAGER_ACME_DNS01_RECORD_PROVIDER_STATUSES = {
    "synced",
    "intent_recorded",
    "cleanup_intent_recorded",
    "cleanup_observed",
}
MANAGER_ACME_DNS01_RECORD_PROPAGATION_STATES = {
    "pending_check",
    "awaiting_agent_publication",
    "awaiting_agent_cleanup",
    "cleaned",
}
MANAGER_ACME_DNS01_STATUS_PROVIDER_STATUSES = DNS01_INTENT_PROVIDER_STATUSES
MANAGER_ACME_DNS01_STATUS_AGENT_STATUSES = DNS01_AGENT_STATUSES
MANAGER_ACME_DNS01_STATUS_PROPAGATION_STATES = {
    "awaiting_agent_publication",
    "awaiting_authoritative_observation",
    "observed",
    "awaiting_agent_cleanup",
    "awaiting_cleanup_observation",
    "cleaned",
    "failed",
    "expired",
    "ambiguous",
    "unknown",
}
MANAGER_ACME_DNS01_CLEANUP_STALE_PROVIDER_STATUSES = DNS01_CLEANUP_STALE_PROVIDER_STATUSES
MANAGER_ACME_DNS01_CLEANUP_STALE_PROPAGATION_STATES = {"awaiting_agent_cleanup", "no_stale_intents"}
MANAGER_ACME_DNS01_MUTATION_EVIDENCE_SOURCES = {
    "manager-store-and-provider-readback",
    "manager-dns-provider-readback-and-authoritative-query",
    "manager-store",
    "manager-durable-intent",
    "manager-durable-cleanup-intent",
}
MANAGER_ACME_DNS01_MUTATION_EVIDENCE_MODES = {
    "manager-provider-compatibility",
    "manager-retained-state",
    "fenced-agent-intent",
    "fenced-agent-status",
    "fenced-agent-cleanup-observation",
}
MANAGER_ACME_DNS01_CHECK_EVIDENCE_SOURCES = {
    "manager-dns-provider-export",
    "manager-dns-provider-export-and-authoritative-query",
    "manager-runtime-configuration",
}
MANAGER_ACME_DNS01_CHECK_EVIDENCE_MODES = {
    "provider-export-only",
    "provider-export-plus-authoritative-query",
    "authoritative-query-required-unconfigured",
    "authoritative-query-invalid-configuration",
}
MANAGER_ACME_DNS01_EVIDENCE_FRESHNESS = {"request-time"}
MANAGER_ACME_DNS01_CERTIFICATE_ROLES = {"acme-dns01-txt-proof-only"}
MANAGER_ACME_DNS01_CERTIFICATE_LIFECYCLE_OWNERS = {"hexshield-or-site-pki"}
MANAGER_ACME_DNS01_CAPABILITIES_INTEGRATIONS = {"acme-dns01"}
MANAGER_ACME_DNS01_CAPABILITIES_STATUSES = {
    "ready_with_adapter",
    "ready_with_agent_publication",
    "configuration_required",
    "agent_delivery_required",
    "zone_change_set_required",
}
MANAGER_ACME_DNS01_CAPABILITIES_PERMISSIONS = {
    "dns01:read",
    "dns01:present",
    "dns01:cleanup",
    "dns01:check",
}
MANAGER_ACME_DNS01_CAPABILITIES_ZONE_SCOPE_PATTERNS = {"dns01:zone:<zone-name>"}
MANAGER_ACME_DNS01_CAPABILITIES_RECORD_TYPES = {"TXT"}
MANAGER_ACME_DNS01_CAPABILITIES_NAME_PREFIXES = {"_acme-challenge"}
MANAGER_ACME_DNS01_CAPABILITIES_PROVIDER_EXPORT_REQUIREMENTS = {"required"}
MANAGER_ACME_DNS01_CAPABILITIES_MUTATION_PATHS = {
    "manager-provider-compatibility",
    "fenced-agent-required",
    "fenced-agent-publication",
    "zone-change-set-required",
}
MANAGER_ACME_DNS01_CAPABILITIES_BLOCKING_REQUIREMENTS = {
    "authoritative_dns_query_configuration",
    "fenced_agent_dns01_publication",
    "agent_zone_record_sets_configuration",
    "signed_expiring_desired_state",
    "encrypted_challenge_value_custody",
    "zone_change_set_mutation_lane",
}
MANAGER_ACME_DNS01_AGENT_PUBLICATION_STATUSES = {"not_required", "blocked", "ready"}
MANAGER_ACME_DNS01_AGENT_PUBLICATION_BLOCKING_REQUIREMENTS = {
    "fenced_agent_dns01_publication",
    "agent_zone_record_sets_configuration",
    "signed_expiring_desired_state",
    "encrypted_challenge_value_custody",
}
MANAGER_ACME_DNS01_CAPABILITIES_EVIDENCE_SOURCES = {
    "manager-runtime-configuration-and-store"
}
HEXSHIELD_APPLICATION_APPROVAL_STATES = {"preapproved_by_policy"}
HEXSHIELD_APPLICATION_DELIVERY_STATUSES = {"desired_state_recorded"}
HEXSHIELD_APPLICATION_AGENT_STATUSES = {"pending_agent_delivery", "agent_state_not_proven_by_observer"}
HEXSHIELD_APPLICATION_APPLIED_STATUSES = {"not_applied", "independently_observed"}
HEXSHIELD_AUTHORITATIVE_VERIFICATION_STATUSES = {"not_observed", "observed", "mismatch"}
HEXSHIELD_CONVERGENCE_STATES = {
    "not_observed",
    "CONVERGED",
    "MATCHED",
    "RRSET_CONVERGED",
    "RRSET_CONVERGED_SERIAL_DIVERGED",
    "RRSET_DIVERGED",
    "RRSET_OBSERVATION_INCOMPLETE",
    "RRSET_OBSERVED_NO_EXPECTATION",
    "RRSET_ABSENT",
    "converged",
    "matched",
}
HEXSHIELD_DRIFT_STATES = {
    "unknown",
    "NONE",
    "NO_DRIFT",
    "SOA_SERIAL_DIVERGED",
    "SOA_SERIAL_UNKNOWN",
    "RRSET_DRIFT",
    "in_sync",
    "no_drift",
}
HEXSHIELD_OBSERVATION_SOURCES = {"independent-authoritative-observer"}
HEXSHIELD_DNSDIST_VIP_RESULTS = {
    "MATCH",
    "MATCHED",
    "MATCHED_RRSET_SERIAL_DIVERGED",
    "DNSDIST_VIP_OK",
}
HEXSHIELD_SECONDARY_TRANSFER_STATES = {"CONVERGED", "SECONDARIES_CONVERGED"}

PUBLIC_ERROR_CODE_SOURCES = [
    ROOT / "services/manager-api/internal/api/hexshield_removal.go",
    ROOT / "services/manager-api/internal/api/hexshield.go",
    ROOT / "services/manager-api/internal/api/acme_dns01.go",
    ROOT / "services/manager-api/internal/store/acme_dns01_intent.go",
    ROOT / "services/manager-api/internal/store/acme_dns01_intent_postgres.go",
]

CANDIDATE_MATERIAL_PATHS = [
    "contracts/hexdns-hexshield/v1",
    "services/manager-api/openapi/openapi.yaml",
    "services/manager-api/internal/api/acme_dns01.go",
    "services/manager-api/internal/api/hexshield.go",
    "services/manager-api/internal/api/hexshield_removal.go",
    "services/manager-api/internal/store/removal_owner.go",
    "services/manager-api/internal/store/secure_transmission_projection.go",
    "services/manager-api/internal/store/zone_change_set.go",
    "services/manager-api/internal/store/zone_change_set_postgres.go",
    "services/manager-api/internal/store/acme_dns01_intent.go",
    "services/manager-api/internal/store/acme_dns01_intent_postgres.go",
]

SCHEMA_FIXTURES = [
    (
        "contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-request.schema.json",
        "",
        ["contracts/hexdns-hexshield/v1/fixtures/application-record-request.json"],
    ),
    (
        "contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json",
        "",
        [
            "contracts/hexdns-hexshield/v1/fixtures/application-record-response-accepted.json",
            "contracts/hexdns-hexshield/v1/fixtures/application-record-change-response-observed.json",
        ],
    ),
    (
        "contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json",
        "present",
        ["contracts/hexdns-hexshield/v1/fixtures/dns01-present-request.json"],
    ),
    (
        "contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json",
        "cleanup",
        ["contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-request.json"],
    ),
    (
        "contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json",
        "cleanupStale",
        ["contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-request.json"],
    ),
    (
        "contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json",
        "check",
        ["contracts/hexdns-hexshield/v1/fixtures/dns01-check-request.json"],
    ),
    (
        "contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json",
        "recordResult",
        [
            "contracts/hexdns-hexshield/v1/fixtures/dns01-present-response-intent-recorded.json",
            "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-response-intent-recorded.json",
            "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-response-cleaned.json",
        ],
    ),
    (
        "contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json",
        "intentStatus",
        [
            "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-pending-agent.json",
            "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-observation-pending.json",
            "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-observed.json",
            "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-cleanup-pending.json",
            "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-cleaned.json",
        ],
    ),
    (
        "contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json",
        "cleanupStaleResult",
        [
            "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-intent-recorded.json",
            "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-no-stale-intents.json",
        ],
    ),
    (
        "contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json",
        "checkResult",
        [
            "contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-observed.json",
            "contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-missing-agent-intent.json",
            "contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-pending.json",
        ],
    ),
]

SEMANTIC_FIXTURES = {
    "contracts/hexdns-hexshield/v1/fixtures/application-record-authoritative-verification-observed.json",
    "contracts/hexdns-hexshield/v1/fixtures/application-record-desired-state-response.json",
    "contracts/hexdns-hexshield/v1/fixtures/hexshield-capabilities-response.json",
}


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def git_output(args: list[str]) -> str:
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=ROOT,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip() or exc.stdout.strip()
        fail(f"git {' '.join(args)} failed: {detail}")
    return result.stdout


def require_candidate_source_pin(candidate: dict) -> None:
    commit = candidate.get("hexdns_commit_sha")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        fail("candidate hexdns_commit_sha must be a full lowercase Git SHA")
    git_output(["cat-file", "-e", f"{commit}^{{commit}}"])
    drift = [
        line
        for line in git_output(
            ["diff", "--name-only", commit, "--", *CANDIDATE_MATERIAL_PATHS]
        ).splitlines()
        if line.strip()
    ]
    if drift:
        fail(
            "candidate hexdns_commit_sha is stale for candidate material paths: "
            + ", ".join(sorted(drift)[:12])
        )


def path_hash_index(entries: object, label: str) -> dict[str, str]:
    if not isinstance(entries, list):
        fail(f"candidate {label} must be a list")
    indexed: dict[str, str] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            fail(f"candidate {label}[{index}] must be an object")
        if set(entry) != {"path", "sha256"}:
            fail(f"candidate {label}[{index}] must contain only path and sha256")
        path_text = entry.get("path")
        digest = entry.get("sha256")
        if not isinstance(path_text, str) or not path_text:
            fail(f"candidate {label}[{index}].path must be a non-empty string")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            fail(f"candidate {label}[{index}].sha256 must be a lowercase SHA-256 digest")
        if path_text in indexed:
            fail(f"candidate {label} contains duplicate path: {path_text}")
        indexed[path_text] = digest
    return indexed


def expected_path_hash_index(entries: list[dict[str, str]]) -> dict[str, str]:
    return {entry["path"]: entry["sha256"] for entry in entries}


def require_exact_path_hash_index(entries: object, expected_entries: list[dict[str, str]], label: str) -> None:
    actual = path_hash_index(entries, label)
    expected = expected_path_hash_index(expected_entries)
    if actual != expected:
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        changed = sorted(path for path in set(actual) & set(expected) if actual[path] != expected[path])
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        if changed:
            parts.append(f"changed {', '.join(changed)}")
        fail(f"candidate {label} must match reviewed package index: {'; '.join(parts)}")


def require_candidate_package_metadata(candidate: dict) -> None:
    for field, expected in EXPECTED_CANDIDATE_IDENTITY.items():
        if candidate.get(field) != expected:
            fail(f"candidate {field} must match reviewed HexShield integration-candidate identity")
    if candidate.get("route_list") != EXPECTED_ROUTES:
        fail("candidate route_list must match reviewed HexShield v1 contract routes")
    if candidate.get("request_response_schema_hashes") != EXPECTED_REQUEST_RESPONSE_SCHEMA_HASHES:
        fail("candidate request_response_schema_hashes must match reviewed schema hash index")
    if candidate.get("error_code_list") != EXPECTED_ERROR_CODE_LIST:
        fail("candidate error_code_list must match reviewed error-code package identity")
    require_exact_path_hash_index(
        candidate.get("contract_file_hashes"),
        EXPECTED_CONTRACT_FILE_HASHES,
        "contract_file_hashes",
    )
    require_exact_path_hash_index(
        candidate.get("fixture_hashes"),
        EXPECTED_FIXTURE_HASHES,
        "fixture_hashes",
    )
    if candidate.get("fixtures_hash") != EXPECTED_FIXTURES_HASH:
        fail("candidate fixtures_hash must match reviewed fixture bundle hash")


def require_candidate_metadata(candidate: dict) -> None:
    capabilities = candidate.get("capability_list")
    if not isinstance(capabilities, list):
        fail("candidate capability_list must be a list")
    capability_set = set(capabilities)
    if len(capability_set) != len(capabilities):
        fail("candidate capability_list must not contain duplicates")
    if capability_set != REQUIRED_INTEGRATION_CAPABILITIES:
        missing = sorted(REQUIRED_INTEGRATION_CAPABILITIES - capability_set)
        extra = sorted(capability_set - REQUIRED_INTEGRATION_CAPABILITIES)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        fail(f"candidate capability_list must match reviewed HexShield capabilities: {'; '.join(parts)}")

    if candidate.get("authentication_method") != EXPECTED_AUTHENTICATION_METHOD:
        fail("candidate authentication_method must remain the reviewed Bearer API token or Manager actor context")
    scopes = candidate.get("authorization_scopes")
    if not isinstance(scopes, list):
        fail("candidate authorization_scopes must be a list")
    scope_set = set(scopes)
    if len(scope_set) != len(scopes):
        fail("candidate authorization_scopes must not contain duplicates")
    if scope_set != EXPECTED_AUTHORIZATION_SCOPES:
        missing = sorted(EXPECTED_AUTHORIZATION_SCOPES - scope_set)
        extra = sorted(scope_set - EXPECTED_AUTHORIZATION_SCOPES)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        fail(f"candidate authorization_scopes must match reviewed scopes: {'; '.join(parts)}")

    if candidate.get("required_tls_mode") != EXPECTED_REQUIRED_TLS_MODE:
        fail("candidate required_tls_mode must remain HTTPS plus deployment-profile mTLS")
    if candidate.get("live_evidence_level") != EXPECTED_LIVE_EVIDENCE_LEVEL:
        fail("candidate live_evidence_level must remain bounded local lab runtime evidence")
    if candidate.get("release_eligibility") != EXPECTED_RELEASE_ELIGIBILITY:
        fail("candidate release_eligibility must remain not production ready")


def require_candidate_runtime_metadata(candidate: dict) -> None:
    if candidate.get("test_command") != EXPECTED_TEST_COMMANDS:
        fail("candidate test_command must remain the reviewed HexShield gate command list")
    if candidate.get("test_result") != "pass":
        fail("candidate test_result must be pass")

    gates = candidate.get("macro_slice_gates")
    if not isinstance(gates, dict):
        fail("candidate macro_slice_gates must be an object")
    gate_names = set(gates)
    if gate_names != EXPECTED_MACRO_SLICE_GATES:
        missing = sorted(EXPECTED_MACRO_SLICE_GATES - gate_names)
        extra = sorted(gate_names - EXPECTED_MACRO_SLICE_GATES)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        fail(f"candidate macro_slice_gates must match reviewed gates: {'; '.join(parts)}")
    not_true = sorted(name for name in EXPECTED_MACRO_SLICE_GATES if gates.get(name) is not True)
    if not_true:
        fail(f"candidate macro_slice_gates must remain true for: {', '.join(not_true)}")

    limitations = candidate.get("limitations")
    if not isinstance(limitations, list):
        fail("candidate limitations must be a list")
    limitation_set = set(limitations)
    if len(limitation_set) != len(limitations):
        fail("candidate limitations must not contain duplicates")
    if limitation_set != EXPECTED_LIMITATIONS:
        missing = sorted(EXPECTED_LIMITATIONS - limitation_set)
        extra = sorted(limitation_set - EXPECTED_LIMITATIONS)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        fail(f"candidate limitations must match reviewed non-production boundaries: {'; '.join(parts)}")

    evidence = candidate.get("runtime_evidence")
    if not isinstance(evidence, dict):
        fail("candidate runtime_evidence must be an object")
    for key, expected in EXPECTED_RUNTIME_EVIDENCE.items():
        if evidence.get(key) != expected:
            fail(f"candidate runtime_evidence.{key} must match reviewed bounded lab evidence")
    extra_evidence_keys = sorted(set(evidence) - set(EXPECTED_RUNTIME_EVIDENCE))
    if extra_evidence_keys:
        fail(f"candidate runtime_evidence has unreviewed fields: {', '.join(extra_evidence_keys)}")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_hash(path_text: str, expected: str) -> None:
    path = ROOT / path_text
    if not path.is_file():
        fail(f"missing hashed file: {path_text}")
    actual = sha256(path)
    if actual != expected:
        fail(f"hash mismatch for {path_text}: expected {expected}, got {actual}")


def schema_hash_by_path(schema_hashes: dict, path_text: str) -> str:
    for item in schema_hashes.values():
        if item.get("path") == path_text:
            return item.get("sha256", "")
    fail(f"schema-covered fixture references an unpinned schema: {path_text}")


def schema_fragment(schema: dict, definition: str) -> dict:
    if not definition:
        return schema
    fragment = schema.get("$defs", {}).get(definition)
    if not isinstance(fragment, dict):
        fail(f"missing schema definition {definition}")
    return fragment


def validate_schema_value(schema_root: dict, schema: dict, value: object, label: str) -> None:
    if "$ref" in schema:
        ref = schema["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/$defs/"):
            fail(f"{label} uses unsupported schema reference {ref!r}")
        validate_schema_value(schema_root, schema_fragment(schema_root, ref.removeprefix("#/$defs/")), value, label)
        return

    if "const" in schema and value != schema["const"]:
        fail(f"{label} must equal {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        fail(f"{label} must be one of {', '.join(map(str, schema['enum']))}")

    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(value, dict):
            fail(f"{label} must be an object")
        required = schema.get("required", [])
        for field in required:
            if field not in value:
                fail(f"{label} is missing required field {field}")
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties")
        if additional is False:
            extra = sorted(set(value) - set(properties))
            if extra:
                fail(f"{label} has unexpected field(s): {', '.join(extra)}")
        for field, field_schema in properties.items():
            if field in value:
                validate_schema_value(schema_root, field_schema, value[field], f"{label}.{field}")
        if isinstance(additional, dict):
            for field in sorted(set(value) - set(properties)):
                validate_schema_value(schema_root, additional, value[field], f"{label}.{field}")
    elif expected_type == "array":
        if not isinstance(value, list):
            fail(f"{label} must be an array")
        minimum = schema.get("minItems")
        if isinstance(minimum, int) and len(value) < minimum:
            fail(f"{label} must contain at least {minimum} item(s)")
        if schema.get("uniqueItems") is True:
            encoded = [json.dumps(item, sort_keys=True, separators=(",", ":")) for item in value]
            if len(encoded) != len(set(encoded)):
                fail(f"{label} must contain unique items")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(value):
                validate_schema_value(schema_root, item_schema, item, f"{label}[{index}]")
    elif expected_type == "string":
        if not isinstance(value, str):
            fail(f"{label} must be a string")
        minimum = schema.get("minLength")
        maximum = schema.get("maxLength")
        if isinstance(minimum, int) and len(value) < minimum:
            fail(f"{label} must contain at least {minimum} character(s)")
        if isinstance(maximum, int) and len(value) > maximum:
            fail(f"{label} must contain at most {maximum} character(s)")
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and re.fullmatch(pattern, value) is None:
            fail(f"{label} must match pattern {pattern!r}")
        if schema.get("format") == "date-time":
            normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
            try:
                parsed = datetime.fromisoformat(normalized)
            except ValueError:
                fail(f"{label} must be a valid RFC3339 date-time")
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                fail(f"{label} must include a date-time offset")
    elif expected_type == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            fail(f"{label} must be an integer")
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if isinstance(minimum, int) and value < minimum:
            fail(f"{label} must be at least {minimum}")
        if isinstance(maximum, int) and value > maximum:
            fail(f"{label} must be at most {maximum}")
    elif expected_type == "boolean":
        if not isinstance(value, bool):
            fail(f"{label} must be a boolean")


def require_fixture_schema(schema_path_text: str, definition: str, fixture_path_text: str) -> None:
    schema_path = ROOT / schema_path_text
    fixture_path = ROOT / fixture_path_text
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    validate_schema_value(schema, schema_fragment(schema, definition), fixture, fixture_path_text)


def schema_covered_fixture_paths() -> set[str]:
    covered: set[str] = set()
    for _, _, fixtures in SCHEMA_FIXTURES:
        covered.update(fixtures)
    return covered


def require_fixture_validation_coverage(fixture_paths: set[str]) -> None:
    covered = schema_covered_fixture_paths() | SEMANTIC_FIXTURES
    unvalidated = sorted(fixture_paths - covered)
    if unvalidated:
        fail("candidate fixture set contains unvalidated fixture(s): " + ", ".join(unvalidated))
    missing_semantic = sorted(SEMANTIC_FIXTURES - fixture_paths)
    if missing_semantic:
        fail("candidate fixture set is missing semantic fixture(s): " + ", ".join(missing_semantic))


def require_dns01_status_fixture_semantics() -> None:
    expected = {
        "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-pending-agent.json": {
            "agent_status": "pending_agent_delivery",
            "provider_status": "intent_recorded",
            "retryable": True,
            "source": "manager-durable-intent",
            "forbidden_evidence": {"authoritativeObservation", "independentAuthoritativeQuery", "providerAbsenceProof"},
        },
        "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-observed.json": {
            "agent_status": "observed",
            "provider_status": "authoritative_observed",
            "retryable": False,
            "source": "manager-durable-intent",
            "forbidden_evidence": {"challengeValue", "expectedValue", "rawTXTValue", "txtValue"},
        },
        "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-observation-pending.json": {
            "agent_status": "agent_applied",
            "provider_status": "agent_applied",
            "retryable": True,
            "source": "manager-durable-intent",
            "forbidden_evidence": {"authoritativeObservation", "independentAuthoritativeQuery", "providerReadback"},
        },
        "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-cleaned.json": {
            "agent_status": "cleaned",
            "provider_status": "cleanup_observed",
            "retryable": False,
            "source": "manager-durable-cleanup-intent",
            "forbidden_evidence": {"authoritativeObservation", "independentAuthoritativeQuery", "providerReadback"},
        },
        "contracts/hexdns-hexshield/v1/fixtures/dns01-status-response-cleanup-pending.json": {
            "agent_status": "cleanup_agent_applied",
            "provider_status": "cleanup_agent_applied",
            "retryable": True,
            "source": "manager-durable-cleanup-intent",
            "forbidden_evidence": {"authoritativeObservation", "independentAuthoritativeQuery", "providerReadback"},
        },
    }
    for path_text, requirements in expected.items():
        fixture = json.loads((ROOT / path_text).read_text(encoding="utf-8"))
        validate_dns01_status_fixture(fixture, path_text, requirements)


def validate_dns01_status_fixture(fixture: dict, label: str, requirements: dict) -> None:
    agent_status = requirements["agent_status"]
    provider_status = requirements["provider_status"]
    retryable = requirements["retryable"]
    if fixture.get("agentStatus") != agent_status:
        fail(f"{label} agentStatus must be {agent_status}")
    if fixture.get("providerStatus") != provider_status:
        fail(f"{label} providerStatus must be {provider_status}")
    if fixture.get("retryable") is not retryable:
        fail(f"{label} retryable must be {str(retryable).lower()}")
    intent_id = fixture.get("intentId")
    if not isinstance(intent_id, str) or not intent_id:
        fail(f"{label} intentId must be present")
    audit_reference = fixture.get("auditEvidenceReference")
    if audit_reference != f"acme_dns01_intent:{intent_id}":
        fail(f"{label} auditEvidenceReference must match the durable DNS-01 intent")
    evidence = fixture.get("evidence")
    if not isinstance(evidence, dict):
        fail(f"{label} evidence must be an object")
    if evidence.get("rawTXTValueReturned") is not False:
        fail(f"{label} must prove raw TXT values are not returned")
    if evidence.get("source") != requirements["source"]:
        fail(f"{label} evidence.source must be {requirements['source']}")
    leaked = sorted(
        {"challengeValue", "expectedValue", "rawTXTValue", "txtValue"} & set(evidence)
    )
    if leaked:
        fail(f"{label} DNS-01 status evidence must not return raw TXT value field(s): {', '.join(leaked)}")
    overclaims = sorted(requirements["forbidden_evidence"] & set(evidence))
    if overclaims:
        fail(f"{label} DNS-01 status evidence must not include overclaim field(s): {', '.join(overclaims)}")


def require_dns01_record_result_fixture_semantics() -> None:
    expected = {
        "contracts/hexdns-hexshield/v1/fixtures/dns01-present-response-intent-recorded.json": {
            "provider_status": "intent_recorded",
            "retryable": True,
            "means": "Agent publication pending",
            "does_not_mean": {"agent_applied", "authoritative_dns_live", "dns01_propagated"},
            "evidence": {
                "authoritativeObservation": "pending",
                "mutationPath": "fenced-agent-publication",
                "source": "manager-durable-intent",
                "truth": "agent-publication-pending",
            },
        },
        "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-response-intent-recorded.json": {
            "provider_status": "cleanup_intent_recorded",
            "retryable": True,
            "means": "Agent cleanup publication pending",
            "does_not_mean": {"provider_cleanup_observed", "authoritative_absence_observed"},
            "evidence": {
                "exactTXTMatchRequired": True,
                "providerAbsenceProof": "pending",
                "siblingTXTPreservation": True,
                "source": "manager-durable-cleanup-intent",
            },
        },
        "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-response-cleaned.json": {
            "provider_status": "cleanup_observed",
            "retryable": False,
            "means": "Agent cleanup delivery and authoritative absence observed",
            "does_not_mean": {"certificate_issued", "certificate_validated"},
            "evidence": {
                "authoritativeAbsenceProof": "observed",
                "exactTXTMatchRequired": True,
                "providerAbsenceProof": "observed",
                "siblingTXTPreservation": True,
                "source": "manager-dns-provider-readback-and-authoritative-query",
            },
        },
    }
    for path_text, requirements in expected.items():
        fixture = json.loads((ROOT / path_text).read_text(encoding="utf-8"))
        validate_dns01_record_result_fixture(fixture, path_text, requirements)


def validate_dns01_record_result_fixture(fixture: dict, label: str, requirements: dict) -> None:
    provider_status = requirements["provider_status"]
    if fixture.get("providerStatus") != provider_status:
        fail(f"{label} providerStatus must be {provider_status}")
    if fixture.get("retryable") is not requirements["retryable"]:
        fail(f"{label} retryable must be {str(requirements['retryable']).lower()}")
    intent_id = fixture.get("intentId")
    if not isinstance(intent_id, str) or not intent_id:
        fail(f"{label} intentId must be present")
    audit_reference = fixture.get("auditEvidenceReference")
    if audit_reference != f"acme_dns01_intent:{intent_id}":
        fail(f"{label} auditEvidenceReference must match the durable DNS-01 intent")
    truth_model = fixture.get("truthModel")
    if not isinstance(truth_model, dict):
        fail(f"{label} truthModel must be an object")
    if truth_model.get("means") != requirements["means"]:
        fail(f"{label} truthModel.means must be {requirements['means']}")
    does_not_mean = set(truth_model.get("doesNotMean", []))
    missing = sorted(requirements["does_not_mean"] - does_not_mean)
    if missing:
        fail(f"{label} truthModel.doesNotMean missing: {', '.join(missing)}")
    evidence = fixture.get("evidence")
    if not isinstance(evidence, dict):
        fail(f"{label} evidence must be an object")
    for field, expected in requirements["evidence"].items():
        if evidence.get(field) != expected:
            fail(f"{label} evidence.{field} must be {expected}")
    forbidden_fields = {"challengeValue", "expectedValue", "rawTXTValue", "txtValue"}
    leaked = sorted(forbidden_fields & set(evidence))
    if leaked:
        fail(f"{label} DNS-01 intent evidence must not return raw TXT value field(s): {', '.join(leaked)}")


def require_dns01_cleanup_stale_fixture_semantics() -> None:
    expected = {
        "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-intent-recorded.json": {
            "provider_status": "cleanup_intent_recorded",
            "retryable": True,
            "cleaned_min": 1,
            "intents_required": True,
            "means": "Stale automation-owned cleanup intents recorded for Agent delivery",
            "evidence": {
                "exactTXTMatchRequired": True,
                "providerAbsenceProof": "pending",
                "siblingTXTPreservation": True,
                "source": "manager-durable-cleanup-intent",
            },
        },
        "contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-no-stale-intents.json": {
            "provider_status": "no_stale_intents",
            "retryable": False,
            "cleaned_min": 0,
            "intents_required": False,
            "means": "No stale automation-owned cleanup intents were present",
            "evidence": {"source": "manager-store"},
        },
    }
    for path_text, requirements in expected.items():
        fixture = json.loads((ROOT / path_text).read_text(encoding="utf-8"))
        validate_dns01_cleanup_stale_fixture(fixture, path_text, requirements)


def validate_dns01_cleanup_stale_fixture(fixture: dict, label: str, requirements: dict | None = None) -> None:
    if requirements is None:
        requirements = {
            "provider_status": "cleanup_intent_recorded",
            "retryable": True,
            "cleaned_min": 1,
            "intents_required": True,
            "means": "Stale automation-owned cleanup intents recorded for Agent delivery",
            "evidence": {
                "exactTXTMatchRequired": True,
                "providerAbsenceProof": "pending",
                "siblingTXTPreservation": True,
                "source": "manager-durable-cleanup-intent",
            },
        }
    provider_status = requirements["provider_status"]
    if fixture.get("providerStatus") != provider_status:
        fail(f"{label} providerStatus must be {provider_status}")
    retryable = requirements["retryable"]
    if fixture.get("retryable") is not retryable:
        fail(f"{label} retryable must be {str(retryable).lower()}")
    cleaned = fixture.get("cleaned")
    preserved = fixture.get("preserved")
    cleaned_min = requirements["cleaned_min"]
    if not isinstance(cleaned, int) or isinstance(cleaned, bool) or cleaned < cleaned_min:
        fail(f"{label} cleaned must be an integer >= {cleaned_min}")
    if not isinstance(preserved, int) or isinstance(preserved, bool) or preserved < 0:
        fail(f"{label} preserved must be a non-negative integer")
    intents = fixture.get("intents")
    if requirements["intents_required"]:
        if not isinstance(intents, list) or len(intents) != cleaned:
            fail(f"{label} intents must contain exactly one durable intent per cleaned stale value")
        if len(set(intents)) != len(intents):
            fail(f"{label} intents must be unique")
        for index, intent_id in enumerate(intents):
            if not isinstance(intent_id, str) or not intent_id:
                fail(f"{label} intents[{index}] must be a non-empty durable intent id")
    elif intents is not None:
        fail(f"{label} intents must be omitted when no stale intents are present")
    audit_reference = fixture.get("auditEvidenceReference")
    if not isinstance(audit_reference, str) or not audit_reference.startswith("acme_dns01_audit:acme_dns01.cleanup_stale."):
        fail(f"{label} auditEvidenceReference must reference cleanup-stale audit evidence")
    truth_model = fixture.get("truthModel")
    if not isinstance(truth_model, dict):
        fail(f"{label} truthModel must be an object")
    does_not_mean = set(truth_model.get("doesNotMean", []))
    missing = sorted({"provider_cleanup_observed", "authoritative_absence_observed"} - does_not_mean)
    if missing:
        fail(f"{label} truthModel.doesNotMean missing: {', '.join(missing)}")
    if truth_model.get("freshManualAndSiblingTXTValuesPreserved") is not True:
        fail(f"{label} truthModel must preserve fresh manual and sibling TXT values")
    if truth_model.get("means") != requirements["means"]:
        fail(f"{label} truthModel.means must be {requirements['means']}")
    evidence = fixture.get("evidence")
    if not isinstance(evidence, dict):
        fail(f"{label} evidence must be an object")
    for field, expected in requirements["evidence"].items():
        if evidence.get(field) != expected:
            fail(f"{label} evidence.{field} must be {expected}")
    extra_evidence_fields = sorted(set(evidence) - set(requirements["evidence"]))
    if extra_evidence_fields:
        fail(f"{label} cleanup-stale evidence has unreviewed field(s): {', '.join(extra_evidence_fields)}")
    forbidden_fields = {
        "authoritativeObservation",
        "challengeValue",
        "expectedValue",
        "independentAuthoritativeQuery",
        "providerAbsenceProof",
        "providerCleanupObserved",
        "providerReadback",
        "rawTXTValue",
        "txtValue",
    }
    leaked = sorted(forbidden_fields & set(fixture))
    if leaked:
        fail(f"{label} cleanup-stale fixture must not include overclaim or raw TXT field(s): {', '.join(leaked)}")
    evidence_forbidden_fields = forbidden_fields - {"providerAbsenceProof"}
    evidence_leaked = sorted(evidence_forbidden_fields & set(evidence))
    if evidence_leaked:
        fail(f"{label} cleanup-stale evidence must not include overclaim or raw TXT field(s): {', '.join(evidence_leaked)}")


def require_dns01_check_fixture_semantics() -> None:
    for path_text in (
        "contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-observed.json",
        "contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-missing-agent-intent.json",
        "contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-pending.json",
    ):
        fixture = json.loads((ROOT / path_text).read_text(encoding="utf-8"))
        validate_dns01_check_fixture(fixture, path_text)


def validate_dns01_check_fixture(fixture: dict, label: str) -> None:
    authoritative_observed = fixture.get("authoritativeObserved")
    propagated = fixture.get("propagated")
    evidence = fixture.get("evidence")
    audit_reference = fixture.get("auditEvidenceReference")
    if not isinstance(audit_reference, str) or not audit_reference.startswith("acme_dns01_audit:acme_dns01.check:"):
        fail(f"{label} auditEvidenceReference must reference DNS-01 check audit evidence")
    if propagated is True:
        if authoritative_observed is not True:
            fail(f"{label} propagated=true requires authoritativeObserved=true")
        if fixture.get("retryable") is not False:
            fail(f"{label} observed propagation must not be retryable")
        if "failureCode" in fixture:
            fail(f"{label} observed propagation must not include failureCode")
    elif authoritative_observed is True:
        if fixture.get("retryable") is not False:
            fail(f"{label} authoritative observation without propagation must be terminal")
        if fixture.get("failureCode") != "ACME_DNS01_INTENT_NOT_OBSERVED":
            fail(f"{label} authoritative observation without propagation must use ACME_DNS01_INTENT_NOT_OBSERVED")
    if authoritative_observed is True:
        if not isinstance(evidence, dict):
            fail(f"{label} authoritative observation requires evidence")
        if evidence.get("independentAuthoritativeQuery") != "observed":
            fail(f"{label} authoritative observation must include independentAuthoritativeQuery=observed")
        server = evidence.get("authoritativeServer")
        if not isinstance(server, str) or not server:
            fail(f"{label} authoritative observation must name the authoritative server")
        source = evidence.get("source")
        if source != "request-time-authoritative-observation":
            fail(f"{label} authoritative observation source must be request-time-authoritative-observation")
    else:
        if propagated is not False:
            fail(f"{label} non-observed propagation checks must set propagated=false")
        if not isinstance(evidence, dict):
            fail(f"{label} pending propagation requires evidence")
        if evidence.get("independentAuthoritativeQuery") != "not_observed":
            fail(f"{label} pending propagation must include independentAuthoritativeQuery=not_observed")
        if fixture.get("retryable") is not True:
            fail(f"{label} pending propagation must be retryable")
        if fixture.get("failureCode") != "ACME_DNS01_PROPAGATION_NOT_VERIFIED":
            fail(f"{label} pending propagation must use ACME_DNS01_PROPAGATION_NOT_VERIFIED")
    if isinstance(evidence, dict):
        forbidden_fields = {
            "challengeValue",
            "expectedValue",
            "rawTXTValue",
            "txtValue",
        }
        leaked = sorted(forbidden_fields & set(evidence))
        if leaked:
            fail(f"{label} DNS-01 check evidence must not return raw TXT value field(s): {', '.join(leaked)}")


def require_application_record_fixture_semantics() -> None:
    expected = {
        "contracts/hexdns-hexshield/v1/fixtures/application-record-response-accepted.json": (
            "pending_agent_delivery",
            "not_applied",
            True,
        ),
        "contracts/hexdns-hexshield/v1/fixtures/application-record-change-response-observed.json": (
            "agent_state_not_proven_by_observer",
            "independently_observed",
            False,
        ),
    }
    for path_text, (agent_status, applied_status, retryable) in expected.items():
        fixture = json.loads((ROOT / path_text).read_text(encoding="utf-8"))
        if fixture.get("agentStatus") != agent_status:
            fail(f"{path_text} agentStatus must be {agent_status}")
        if fixture.get("appliedStatus") != applied_status:
            fail(f"{path_text} appliedStatus must be {applied_status}")
        if fixture.get("retryable") is not retryable:
            fail(f"{path_text} retryable must be {str(retryable).lower()}")
        audit_reference = fixture.get("auditEvidenceReference")
        if not isinstance(audit_reference, str) or not audit_reference.startswith("zone_change_set:"):
            fail(f"{path_text} auditEvidenceReference must reference the durable zone change set")
        validate_hexshield_application_record_result_fixture(fixture, path_text)


def validate_hexshield_application_record_result_fixture(fixture: dict, label: str) -> None:
    verification = fixture.get("authoritativeVerification")
    if verification == "not_observed":
        observed_fields = sorted(
            field for field in ("observedGeneration", "observedDigest", "observedState") if field in fixture
        )
        if observed_fields:
            fail(f"{label} not_observed fixture must not include observed proof fields: {', '.join(observed_fields)}")
        return
    if verification != "observed":
        return

    if fixture.get("retryable") is not False:
        fail(f"{label} observed application-record fixture must not be retryable")
    if str(fixture.get("desiredGeneration")) != fixture.get("observedGeneration"):
        fail(f"{label} observedGeneration must match desiredGeneration")
    desired_digest = fixture.get("desiredDigest")
    observed_digest = fixture.get("observedDigest")
    if not isinstance(observed_digest, str) or re.fullmatch(r"[0-9a-f]{64}", observed_digest) is None:
        fail(f"{label} observedDigest must be a lowercase SHA-256 hex digest")
    if fixture.get("driftResult") == "NONE" and observed_digest != desired_digest:
        fail(f"{label} observedDigest must match desiredDigest when driftResult is NONE")

    desired_record_set = fixture.get("desiredRecordSet")
    observed_state = fixture.get("observedState")
    if not isinstance(desired_record_set, dict):
        fail(f"{label} observed application-record fixture must include desiredRecordSet")
    if not isinstance(observed_state, dict):
        fail(f"{label} observed application-record fixture must include observedState")

    expected_record = {
        "name": fixture.get("recordName"),
        "type": fixture.get("recordType"),
        "ttl": fixture.get("ttl"),
        "values": fixture.get("values"),
    }
    for field, expected in expected_record.items():
        if desired_record_set.get(field) != expected:
            fail(f"{label} desiredRecordSet.{field} must match top-level {field}")
    values = fixture.get("values")
    if not isinstance(values, list) or not values or not all(isinstance(value, str) for value in values):
        fail(f"{label} values must be a non-empty string array")
    if len(values) != len(set(values)):
        fail(f"{label} values must preserve a unique complete RRset")

    observed_expectations = {
        "fqdn": fixture.get("fqdn"),
        "recordType": fixture.get("recordType"),
        "rrsetDigest": observed_digest,
        "convergenceState": fixture.get("convergenceState"),
        "driftState": fixture.get("driftResult"),
        "values": values,
    }
    for field, expected in observed_expectations.items():
        if observed_state.get(field) != expected:
            fail(f"{label} observedState.{field} must match top-level {field}")
    if observed_state.get("observationSource") not in HEXSHIELD_OBSERVATION_SOURCES:
        fail(f"{label} observedState.observationSource has an unsupported value")


def require_hexshield_desired_state_fixture_semantics() -> None:
    path_text = "contracts/hexdns-hexshield/v1/fixtures/application-record-desired-state-response.json"
    fixture = json.loads((ROOT / path_text).read_text(encoding="utf-8"))
    validate_hexshield_desired_state_fixture(fixture, path_text)


def validate_hexshield_desired_state_fixture(fixture: dict, label: str) -> None:
    required = {
        "changeId",
        "contractVersion",
        "desiredGeneration",
        "desiredDigest",
        "zoneDesiredState",
        "applicationRecord",
    }
    missing = sorted(required - set(fixture))
    if missing:
        fail(f"{label} is missing required field(s): {', '.join(missing)}")
    if fixture.get("contractVersion") != "hexdns-hexshield-application-record-v1":
        fail(f"{label} contractVersion must be hexdns-hexshield-application-record-v1")
    if not isinstance(fixture.get("desiredGeneration"), int) or isinstance(fixture.get("desiredGeneration"), bool):
        fail(f"{label} desiredGeneration must be an integer")
    desired_digest = fixture.get("desiredDigest")
    if not isinstance(desired_digest, str) or re.fullmatch(r"[0-9a-f]{64}", desired_digest) is None:
        fail(f"{label} desiredDigest must be a lowercase SHA-256 hex digest")
    application_record = fixture.get("applicationRecord")
    if not isinstance(application_record, dict):
        fail(f"{label} applicationRecord must be an object")
    for field in ("name", "type", "ttl", "values"):
        if field not in application_record:
            fail(f"{label} applicationRecord is missing {field}")
    values = application_record.get("values")
    if not isinstance(values, list) or not values or not all(isinstance(value, str) for value in values):
        fail(f"{label} applicationRecord.values must be a non-empty string array")
    if len(values) != len(set(values)):
        fail(f"{label} applicationRecord.values must preserve a unique complete RRset")
    zone_desired_state = fixture.get("zoneDesiredState")
    record_sets = zone_desired_state.get("recordSets") if isinstance(zone_desired_state, dict) else None
    if not isinstance(record_sets, list) or not any(record_set == application_record for record_set in record_sets):
        fail(f"{label} zoneDesiredState.recordSets must include the applicationRecord RRset")


def require_hexshield_authoritative_verification_fixture_semantics() -> None:
    path_text = "contracts/hexdns-hexshield/v1/fixtures/application-record-authoritative-verification-observed.json"
    fixture = json.loads((ROOT / path_text).read_text(encoding="utf-8"))
    validate_hexshield_authoritative_verification_fixture(fixture, path_text)


def validate_hexshield_authoritative_verification_fixture(fixture: dict, label: str) -> None:
    required = {
        "changeId",
        "contractVersion",
        "authoritativeVerification",
        "convergenceState",
        "driftResult",
        "retryable",
        "auditEvidenceReference",
    }
    missing = sorted(required - set(fixture))
    if missing:
        fail(f"{label} is missing required field(s): {', '.join(missing)}")
    if fixture.get("contractVersion") != "hexdns-hexshield-application-record-v1":
        fail(f"{label} contractVersion must be hexdns-hexshield-application-record-v1")
    if fixture.get("authoritativeVerification") not in {"not_observed", "observed", "mismatch"}:
        fail(f"{label} authoritativeVerification has an unsupported value")
    if not isinstance(fixture.get("retryable"), bool):
        fail(f"{label} retryable must be a boolean")
    audit_reference = fixture.get("auditEvidenceReference")
    if not isinstance(audit_reference, str) or not audit_reference.startswith("zone_change_set:"):
        fail(f"{label} auditEvidenceReference must reference the durable zone change set")
    if fixture.get("authoritativeVerification") == "observed":
        if fixture.get("retryable") is not False:
            fail(f"{label} observed authoritative verification must not be retryable")
        observed_digest = fixture.get("observedDigest")
        if not isinstance(observed_digest, str) or re.fullmatch(r"[0-9a-f]{64}", observed_digest) is None:
            fail(f"{label} observedDigest must be a lowercase SHA-256 hex digest")
        evidence = fixture.get("independentObserverEvidence")
        if not isinstance(evidence, dict):
            fail(f"{label} observed authoritative verification must include independentObserverEvidence")
        if evidence.get("rrsetDigest") != observed_digest:
            fail(f"{label} independentObserverEvidence.rrsetDigest must match observedDigest")
        if evidence.get("convergenceState") != fixture.get("convergenceState"):
            fail(f"{label} independentObserverEvidence.convergenceState must match convergenceState")
        if evidence.get("driftState") != fixture.get("driftResult"):
            fail(f"{label} independentObserverEvidence.driftState must match driftResult")
        if evidence.get("observationSource") not in HEXSHIELD_OBSERVATION_SOURCES:
            fail(f"{label} independentObserverEvidence.observationSource has an unsupported value")
        if evidence.get("dnsdistVipResult") not in HEXSHIELD_DNSDIST_VIP_RESULTS:
            fail(f"{label} independentObserverEvidence.dnsdistVipResult has an unsupported value")
        if evidence.get("secondaryTransferState") not in HEXSHIELD_SECONDARY_TRANSFER_STATES:
            fail(f"{label} independentObserverEvidence.secondaryTransferState has an unsupported value")


def require_capabilities_fixture(capabilities: set[str]) -> None:
    path_text = "contracts/hexdns-hexshield/v1/fixtures/hexshield-capabilities-response.json"
    fixture = json.loads((ROOT / path_text).read_text(encoding="utf-8"))
    validate_capabilities_fixture(fixture, capabilities, path_text)


def validate_capabilities_fixture(fixture: dict, capabilities: set[str], label: str) -> None:
    if fixture.get("product") != "HexDNS":
        fail("HexShield capabilities fixture product must be HexDNS")
    if fixture.get("contractVersion") != "hexdns-hexshield-application-record-v1":
        fail("HexShield capabilities fixture has unexpected contractVersion")
    operations = set(fixture.get("operations", []))
    if operations != REQUIRED_CAPABILITIES:
        missing = sorted(REQUIRED_CAPABILITIES - operations)
        extra = sorted(operations - REQUIRED_CAPABILITIES)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        fail(f"HexShield capabilities fixture operations drift from required operations: {'; '.join(parts)}")
    if not operations.issubset(capabilities):
        missing = sorted(operations - capabilities)
        fail(f"candidate capability_list is missing capabilities fixture operations: {', '.join(missing)}")
    application_record = fixture.get("applicationRecord")
    if not isinstance(application_record, dict):
        fail(f"{label} must include applicationRecord capabilities")
    allowed_record_types = set(application_record.get("allowedRecordTypes", []))
    if allowed_record_types != HEXSHIELD_APPLICATION_RECORD_TYPES:
        fail(f"{label} applicationRecord.allowedRecordTypes must remain A, AAAA and CNAME")
    forbidden_record_types = set(application_record.get("forbiddenRecordTypes", []))
    if forbidden_record_types != HEXSHIELD_FORBIDDEN_RECORD_TYPES:
        fail(f"{label} applicationRecord.forbiddenRecordTypes drift from reviewed exclusions")
    authorization = fixture.get("authorization")
    if not isinstance(authorization, dict):
        fail(f"{label} must include authorization capabilities")
    authorization_permissions = set(authorization.get("permissions", []))
    if authorization_permissions != HEXSHIELD_AUTHORIZATION_PERMISSIONS:
        fail(f"{label} authorization.permissions drift from reviewed permissions")
    scope_prefixes = set(authorization.get("scopePrefixes", []))
    if scope_prefixes != HEXSHIELD_AUTHORIZATION_SCOPE_PREFIXES:
        fail(f"{label} authorization.scopePrefixes drift from reviewed prefixes")
    top_truth_model = fixture.get("truthModel")
    if not isinstance(top_truth_model, dict):
        fail(f"{label} must include top-level truthModel")
    authoritative_success = set(top_truth_model.get("authoritativeSuccessRequires", []))
    if authoritative_success != HEXSHIELD_AUTHORITATIVE_SUCCESS_REQUIRES:
        fail(f"{label} truthModel.authoritativeSuccessRequires must remain exact")
    request_does_not_mean = set(top_truth_model.get("requestAcceptedDoesNotMean", []))
    if request_does_not_mean != HEXSHIELD_REQUEST_ACCEPTED_DOES_NOT_MEAN:
        fail(f"{label} truthModel.requestAcceptedDoesNotMean must remain exact")
    if top_truth_model.get("requestAccepted") != "desired_state_recorded":
        fail(f"{label} truthModel.requestAccepted must remain desired_state_recorded")
    dns01 = fixture.get("dns01")
    if not isinstance(dns01, dict):
        fail(f"{label} must include dns01 capabilities")
    if dns01.get("integration") != "acme-dns01":
        fail(f"{label} dns01.integration must be acme-dns01")
    permissions = set(dns01.get("permissions", []))
    if permissions != DNS01_PERMISSIONS:
        missing = sorted(DNS01_PERMISSIONS - permissions)
        extra = sorted(permissions - DNS01_PERMISSIONS)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        fail(f"{label} DNS-01 permissions drift from required permissions: {'; '.join(parts)}")
    if dns01.get("zoneScopePattern") != "dns01:zone:<zone-name>":
        fail(f"{label} DNS-01 zone scope pattern must remain exact")
    routes = dns01.get("routes")
    if routes != EXPECTED_DNS01_ROUTES:
        route_keys = set(routes) if isinstance(routes, dict) else set()
        missing = sorted(DNS01_OPERATION_ROUTES - route_keys)
        extra = sorted(route_keys - DNS01_OPERATION_ROUTES)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        if isinstance(routes, dict):
            changed = sorted(
                operation
                for operation, expected_route in EXPECTED_DNS01_ROUTES.items()
                if routes.get(operation) != expected_route
            )
            if changed:
                parts.append(f"changed {', '.join(changed)}")
        fail(f"HexShield capabilities fixture DNS-01 routes drift from required operations: {'; '.join(parts)}")
    truth_model = dns01.get("truthModel")
    if not isinstance(truth_model, dict):
        fail(f"{label} DNS-01 truthModel must be an object")
    if truth_model.get("acceptedIntentStatus") != "intent_recorded":
        fail(f"{label} DNS-01 acceptedIntentStatus must remain intent_recorded")
    does_not_mean = set(truth_model.get("acceptedIntentDoesNotMean", []))
    if does_not_mean != DNS01_ACCEPTED_INTENT_DOES_NOT_MEAN:
        fail(f"{label} DNS-01 acceptedIntentDoesNotMean must remain exact")
    success_requires = set(truth_model.get("dns01SuccessRequires", []))
    if success_requires != DNS01_SUCCESS_REQUIRES:
        fail(f"{label} DNS-01 success requirements must remain fenced Agent publication plus authoritative TXT observation")
    for field in (
        "authoritativePollingIsBounded",
        "cleanupPreservesSiblingTXT",
        "cleanupRequiresExactTXTMatch",
    ):
        if truth_model.get(field) is not True:
            fail(f"{label} DNS-01 truthModel.{field} must remain true")
    if truth_model.get("rawTXTValueReturnedInStatus") is not False:
        fail(f"{label} DNS-01 status must continue to withhold raw TXT values")


def require_schema_enum(path_text: str, expected_codes: set[str], label: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    actual = set(schema.get("$defs", {}).get("failureCode", {}).get("enum", []))
    if actual != expected_codes:
        missing = sorted(expected_codes - actual)
        extra = sorted(actual - expected_codes)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        fail(f"{label} failureCode enum does not match error-codes.json: {'; '.join(parts)}")


def require_schema_definition_enums(path_text: str, expected_enums: dict[str, set[str]], label: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    definitions = schema.get("$defs", {})
    for definition, expected in sorted(expected_enums.items()):
        actual = set(definitions.get(definition, {}).get("enum", []))
        if actual != expected:
            missing = sorted(expected - actual)
            extra = sorted(actual - expected)
            parts = []
            if missing:
                parts.append(f"missing {', '.join(missing)}")
            if extra:
                parts.append(f"extra {', '.join(extra)}")
            fail(f"{label} {definition} enum must exactly match runtime status vocabulary: {'; '.join(parts)}")


def require_schema_failure_code_refs(path_text: str, expected_refs: dict[str, str], label: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    for definition, expected_ref in expected_refs.items():
        if definition == "$root":
            container = schema
        else:
            container = schema.get("$defs", {}).get(definition, {})
        actual = container.get("properties", {}).get("failureCode", {}).get("$ref")
        if actual != expected_ref:
            fail(f"{label} {definition} failureCode must reference {expected_ref}, got {actual or '<missing>'}")


def require_schema_required_fields(path_text: str, expected_fields: dict[str, set[str]], label: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    for definition, fields in expected_fields.items():
        container = schema if definition == "$root" else schema.get("$defs", {}).get(definition, {})
        required = set(container.get("required", []))
        missing = sorted(fields - required)
        if missing:
            fail(f"{label} {definition} required fields are missing: {', '.join(missing)}")


def require_schema_required_field_sets(path_text: str, expected_fields: dict[str, set[str]], label: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    for definition, expected in expected_fields.items():
        container = schema if definition == "$root" else schema.get("$defs", {}).get(definition, {})
        actual = set(container.get("required", []))
        if actual != expected:
            missing = sorted(expected - actual)
            extra = sorted(actual - expected)
            parts = []
            if missing:
                parts.append(f"missing {', '.join(missing)}")
            if extra:
                parts.append(f"extra {', '.join(extra)}")
            fail(f"{label} {definition} required fields must exactly match runtime: {'; '.join(parts)}")


def require_schema_closed_objects(path_text: str, definitions: set[str], label: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    for definition in sorted(definitions):
        container = schema if definition == "$root" else schema.get("$defs", {}).get(definition, {})
        if container.get("additionalProperties") is not False:
            fail(f"{label} {definition} must reject unknown members with additionalProperties=false")


def require_schema_property_refs(path_text: str, expected_refs: dict[tuple[str, str], str], label: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    for (definition, property_name), expected_ref in sorted(expected_refs.items()):
        container = schema if definition == "$root" else schema.get("$defs", {}).get(definition, {})
        actual_ref = container.get("properties", {}).get(property_name, {}).get("$ref")
        if actual_ref != expected_ref:
            fail(f"{label} {definition}.{property_name} must reference {expected_ref}")


def require_schema_array_item_refs(path_text: str, expected_refs: dict[tuple[str, str], str], label: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    for (definition, property_name), expected_ref in sorted(expected_refs.items()):
        container = schema if definition == "$root" else schema.get("$defs", {}).get(definition, {})
        actual_ref = container.get("properties", {}).get(property_name, {}).get("items", {}).get("$ref")
        if actual_ref != expected_ref:
            fail(f"{label} {definition}.{property_name} array items must reference {expected_ref}")


def require_hexshield_record_value_schema(path_text: str, expected_refs: dict[tuple[str, str], str], label: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    record_value = schema.get("$defs", {}).get("recordValue", {})
    if (
        record_value.get("type") != "string"
        or record_value.get("minLength") != 1
        or record_value.get("maxLength") != HEXSHIELD_RECORD_VALUE_MAX_LENGTH
        or record_value.get("pattern") != HEXSHIELD_EXACT_TEXT_PATTERN
    ):
        fail(f"{label} recordValue must reject empty, overlong, boundary-whitespace, and control-character RDATA")
    require_schema_array_item_refs(path_text, expected_refs, label)


def require_dns01_request_id_schema(path_text: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    request_id = schema.get("$defs", {}).get("requestId", {})
    if request_id.get("type") != "string" or request_id.get("minLength") != 8 or request_id.get("maxLength") != 512:
        fail("DNS-01 request schema requestId must use runtime 8..512 string bounds")
    pattern = request_id.get("pattern", "")
    for required_fragment in ("\\s", ",", "\\x00-\\x1F\\x7F"):
        if required_fragment not in pattern:
            fail("DNS-01 request schema requestId pattern must reject whitespace boundaries, commas, and control characters")
    for definition in ("present", "cleanup", "cleanupStale", "check"):
        container = schema.get("$defs", {}).get(definition, {})
        ref = container.get("properties", {}).get("request_id", {}).get("$ref")
        if ref != "#/$defs/requestId":
            fail(f"DNS-01 request schema {definition}.request_id must reference #/$defs/requestId")


def require_dns01_intent_id_schema(path_text: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    intent_id = schema.get("$defs", {}).get("intentId", {})
    if intent_id.get("type") != "string" or intent_id.get("minLength") != 1 or intent_id.get("maxLength") != 128:
        fail("DNS-01 result schema intentId must use runtime 1..128 string bounds")
    pattern = intent_id.get("pattern", "")
    for required_fragment in ("\\s", ",", "\\x00-\\x1F\\x7F"):
        if required_fragment not in pattern:
            fail("DNS-01 result schema intentId pattern must reject whitespace boundaries, commas, and control characters")
    for definition in ("recordResult", "intentStatus"):
        container = schema.get("$defs", {}).get(definition, {})
        ref = container.get("properties", {}).get("intentId", {}).get("$ref")
        if ref != "#/$defs/intentId":
            fail(f"DNS-01 result schema {definition}.intentId must reference #/$defs/intentId")
    intents_ref = (
        schema.get("$defs", {})
        .get("cleanupStaleResult", {})
        .get("properties", {})
        .get("intents", {})
        .get("items", {})
        .get("$ref")
    )
    if intents_ref != "#/$defs/intentId":
        fail("DNS-01 result schema cleanupStaleResult.intents items must reference #/$defs/intentId")


def require_dns01_challenge_value_schema(path_text: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    challenge_value = schema.get("$defs", {}).get("challengeValue", {})
    if challenge_value.get("type") != "string" or challenge_value.get("minLength") != 43 or challenge_value.get("maxLength") != 43:
        fail("DNS-01 request schema challengeValue must use runtime 43-character string bounds")
    if challenge_value.get("pattern") != "^[A-Za-z0-9_-]{43}$":
        fail("DNS-01 request schema challengeValue pattern must require unpadded base64url")
    expected_refs = {
        ("present", "value"),
        ("cleanup", "value"),
        ("check", "expected_value"),
    }
    for definition, field in sorted(expected_refs):
        container = schema.get("$defs", {}).get(definition, {})
        ref = container.get("properties", {}).get(field, {}).get("$ref")
        if ref != "#/$defs/challengeValue":
            fail(f"DNS-01 request schema {definition}.{field} must reference #/$defs/challengeValue")


def require_dns01_cleanup_stale_threshold_schema(path_text: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    older_than = (
        schema.get("$defs", {})
        .get("cleanupStale", {})
        .get("properties", {})
        .get("older_than_seconds", {})
    )
    if older_than.get("type") != "integer" or older_than.get("minimum") != 300 or older_than.get("maximum") != 2592000:
        fail("DNS-01 request schema cleanupStale.older_than_seconds must use runtime 300..2592000 integer bounds")


def require_hexshield_application_record_exact_text_schema(path_text: str) -> None:
    path = ROOT / path_text
    schema = json.loads(path.read_text(encoding="utf-8"))
    exact_text = schema.get("$defs", {}).get("exactText", {})
    if (
        exact_text.get("type") != "string"
        or exact_text.get("minLength") != 1
        or exact_text.get("maxLength") != 512
        or exact_text.get("pattern") != HEXSHIELD_EXACT_TEXT_PATTERN
    ):
        fail("HexShield application-record request schema exactText must reject empty, oversized, boundary-whitespace, and control-character metadata")
    fields = {
        "serviceIdentity",
        "applicationId",
        "applicationGeneration",
        "applicationOwner",
        "environment",
        "site",
        "namespace",
        "gatewayClusterId",
        "correlationId",
    }
    properties = schema.get("properties", {})
    for field in sorted(fields):
        if properties.get(field, {}).get("$ref") != "#/$defs/exactText":
            fail(f"HexShield application-record request schema {field} must reference #/$defs/exactText")
    approval = properties.get("approvalContext", {}).get("properties", {})
    for field in ("approvalId", "approvedBy", "reason"):
        if approval.get(field, {}).get("$ref") != "#/$defs/exactText":
            fail(f"HexShield application-record request schema approvalContext.{field} must reference #/$defs/exactText")


def openapi_component_enum(path: Path, component_name: str) -> set[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    component_header = f"    {component_name}:"
    for index, line in enumerate(lines):
        if line != component_header:
            continue
        values: set[str] = set()
        in_enum = False
        for nested in lines[index + 1 :]:
            if nested.startswith("    ") and not nested.startswith("      "):
                break
            if nested == "      enum:":
                in_enum = True
                continue
            if in_enum:
                if nested.startswith("        - "):
                    values.add(nested.removeprefix("        - ").strip())
                    continue
                if nested.strip():
                    break
        if not values:
            fail(f"OpenAPI component {component_name} has no enum values")
        return values
    fail(f"missing OpenAPI component: {component_name}")


def openapi_component_body(lines: list[str], component_name: str) -> list[str]:
    component_header = f"    {component_name}:"
    for index, line in enumerate(lines):
        if line != component_header:
            continue
        body: list[str] = []
        for nested in lines[index + 1 :]:
            if nested.startswith("    ") and not nested.startswith("      "):
                break
            body.append(nested)
        return body
    fail(f"missing OpenAPI component: {component_name}")


def require_openapi_component_enum(path_text: str, component_name: str, expected_codes: set[str]) -> None:
    actual = openapi_component_enum(ROOT / path_text, component_name)
    if actual != expected_codes:
        missing = sorted(expected_codes - actual)
        extra = sorted(actual - expected_codes)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"extra {', '.join(extra)}")
        fail(f"OpenAPI component {component_name} enum does not match error-codes.json: {'; '.join(parts)}")


def require_openapi_component_enums(path_text: str, expected_enums: dict[str, set[str]]) -> None:
    for component_name, expected in sorted(expected_enums.items()):
        actual = openapi_component_enum(ROOT / path_text, component_name)
        if actual != expected:
            missing = sorted(expected - actual)
            extra = sorted(actual - expected)
            parts = []
            if missing:
                parts.append(f"missing {', '.join(missing)}")
            if extra:
                parts.append(f"extra {', '.join(extra)}")
            fail(f"OpenAPI component {component_name} enum must exactly match runtime status vocabulary: {'; '.join(parts)}")


def require_openapi_hexshield_record_value_schema(path_text: str) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    body = openapi_component_body(lines, "HexShieldRecordValue")
    pattern_line = next((line for line in body if line.strip().startswith("pattern:")), "")
    pattern_fragments = ("\\s", "\\x00-\\x1F\\x7F-\\x9F", "\\uFFFD")
    missing_pattern = [
        fragment
        for fragment in pattern_fragments
        if fragment not in pattern_line and fragment.replace("\\", "\\\\") not in pattern_line
    ]
    if "      type: string" not in body or "      minLength: 1" not in body or f"      maxLength: {HEXSHIELD_RECORD_VALUE_MAX_LENGTH}" not in body or missing_pattern:
        fail("OpenAPI component HexShieldRecordValue must reject empty, overlong, boundary-whitespace, and control-character RDATA")


def require_openapi_failure_code_refs(path_text: str, expected_refs: dict[str, str]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for component_name, expected_ref in expected_refs.items():
        body = openapi_component_body(lines, component_name)
        for index, line in enumerate(body):
            if line != "        failureCode:":
                continue
            actual = ""
            for nested in body[index + 1 :]:
                if nested.startswith("          $ref: "):
                    actual = nested.removeprefix("          $ref: ").strip().strip('"')
                    break
                if nested.strip():
                    break
            if actual != expected_ref:
                fail(f"OpenAPI component {component_name} failureCode must reference {expected_ref}, got {actual or '<missing>'}")
            break
        else:
            fail(f"OpenAPI component {component_name} is missing failureCode")


def require_openapi_no_duplicate_properties(path_text: str, component_names: set[str]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for component_name in sorted(component_names):
        body = openapi_component_body(lines, component_name)
        in_properties = False
        seen: set[str] = set()
        duplicates: set[str] = set()
        for line in body:
            if line == "      properties:":
                in_properties = True
                continue
            if not in_properties:
                continue
            if line.startswith("      ") and not line.startswith("        "):
                break
            if not line.startswith("        ") or line.startswith("          "):
                continue
            field = line.strip().split(":", 1)[0]
            if not field:
                continue
            if field in seen:
                duplicates.add(field)
            seen.add(field)
        if duplicates:
            fail(f"OpenAPI component {component_name} has duplicate properties: {', '.join(sorted(duplicates))}")


def openapi_required_fields(body: list[str]) -> set[str]:
    for index, line in enumerate(body):
        stripped = line.strip()
        if stripped.startswith("required: [") and stripped.endswith("]"):
            return {item.strip() for item in stripped.removeprefix("required: [").removesuffix("]").split(",") if item.strip()}
        if stripped != "required:":
            continue
        required: set[str] = set()
        for nested in body[index + 1 :]:
            nested_stripped = nested.strip()
            if not nested_stripped:
                continue
            if nested.startswith("        - "):
                required.add(nested_stripped.removeprefix("- ").strip())
                continue
            break
        return required
    return set()


def require_openapi_required_fields(path_text: str, expected_fields: dict[str, set[str]]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for component_name, fields in expected_fields.items():
        body = openapi_component_body(lines, component_name)
        required = openapi_required_fields(body)
        missing = sorted(fields - required)
        if missing:
            fail(f"OpenAPI component {component_name} required fields are missing: {', '.join(missing)}")


def require_openapi_required_field_sets(path_text: str, expected_fields: dict[str, set[str]]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for component_name, expected in expected_fields.items():
        body = openapi_component_body(lines, component_name)
        actual = openapi_required_fields(body)
        if actual != expected:
            missing = sorted(expected - actual)
            extra = sorted(actual - expected)
            parts = []
            if missing:
                parts.append(f"missing {', '.join(missing)}")
            if extra:
                parts.append(f"extra {', '.join(extra)}")
            fail(f"OpenAPI component {component_name} required fields must exactly match runtime: {'; '.join(parts)}")


def require_openapi_closed_objects(path_text: str, component_names: set[str]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for component_name in sorted(component_names):
        body = openapi_component_body(lines, component_name)
        if "      additionalProperties: false" not in body:
            fail(f"OpenAPI component {component_name} must reject unknown members with additionalProperties=false")


def require_openapi_property_refs(path_text: str, expected_refs: dict[tuple[str, str], str]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for (component_name, property_name), expected_ref in sorted(expected_refs.items()):
        component = openapi_component_body(lines, component_name)
        actual_ref = ""
        for index, line in enumerate(component):
            inline_prefix = f"        {property_name}: {{ $ref: \""
            if line.startswith(inline_prefix) and line.endswith("\" }"):
                actual_ref = "$ref: \"" + line.removeprefix(inline_prefix).removesuffix("\" }") + "\""
                break
            if line != f"        {property_name}:":
                continue
            if index + 1 < len(component):
                actual_ref = component[index + 1].strip()
            break
        if actual_ref != f'$ref: "{expected_ref}"':
            fail(f"OpenAPI component {component_name}.{property_name} must reference {expected_ref}")


def require_openapi_property_description_fragments(path_text: str, expected_fragments: dict[tuple[str, str], tuple[str, ...]]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for (component_name, property_name), fragments in sorted(expected_fragments.items()):
        component = openapi_component_body(lines, component_name)
        description = ""
        for index, line in enumerate(component):
            inline_prefix = f"        {property_name}:"
            if not line.startswith(inline_prefix):
                continue
            if "description:" in line:
                description = line.split("description:", 1)[1].removesuffix("}").strip()
                break
            collected: list[str] = []
            for nested in component[index + 1 :]:
                if nested.startswith("        ") and not nested.startswith("          "):
                    break
                stripped = nested.strip()
                if stripped.startswith("description:"):
                    collected.append(stripped.removeprefix("description:").strip())
                    continue
                if collected and stripped:
                    collected.append(stripped)
            description = " ".join(collected)
            break
        if not description:
            fail(f"OpenAPI component {component_name}.{property_name} must include a description")
        missing = [fragment for fragment in fragments if fragment not in description]
        if missing:
            fail(
                f"OpenAPI component {component_name}.{property_name} description must preserve proof-chain wording: "
                + "; ".join(missing)
            )


def openapi_path_method_body(lines: list[str], path: str, method: str) -> list[str]:
    path_line = f"  {path}:"
    method_line = f"    {method}:"
    try:
        path_index = lines.index(path_line)
    except ValueError:
        fail(f"OpenAPI path {path} is missing")
    method_index = -1
    for index in range(path_index + 1, len(lines)):
        line = lines[index]
        if line.startswith("  /"):
            break
        if line == method_line:
            method_index = index
            break
    if method_index == -1:
        fail(f"OpenAPI path {path} is missing method {method}")
    body: list[str] = []
    for line in lines[method_index + 1 :]:
        if line.startswith("    ") and not line.startswith("      "):
            break
        if line.startswith("  /"):
            break
        body.append(line)
    return body


def require_openapi_path_response_refs(path_text: str, expected_refs: dict[tuple[str, str, str], str]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for (path, method, status), expected_ref in sorted(expected_refs.items()):
        body = openapi_path_method_body(lines, path, method)
        expected_line = f'        "{status}": {{ $ref: "{expected_ref}" }}'
        if expected_line not in body:
            fail(f"OpenAPI {method.upper()} {path} response {status} must reference {expected_ref}")


def require_openapi_path_request_body_refs(path_text: str, expected_refs: dict[tuple[str, str], str]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for (path, method), expected_ref in sorted(expected_refs.items()):
        body = openapi_path_method_body(lines, path, method)
        inline_ref = f'            schema: {{ $ref: "{expected_ref}" }}'
        multiline_ref = False
        for index, line in enumerate(body):
            if line == "            schema:" and index + 1 < len(body):
                multiline_ref = body[index + 1].strip() == f'$ref: "{expected_ref}"'
                if multiline_ref:
                    break
        if inline_ref not in body and not multiline_ref:
            fail(f"OpenAPI {method.upper()} {path} request body must reference {expected_ref}")


def require_openapi_path_parameter_refs(path_text: str, expected_refs: dict[tuple[str, str], set[str]]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for (path, method), refs in sorted(expected_refs.items()):
        body = openapi_path_method_body(lines, path, method)
        for expected_ref in sorted(refs):
            expected_line = f'        - $ref: "{expected_ref}"'
            if expected_line not in body:
                fail(f"OpenAPI {method.upper()} {path} parameters must reference {expected_ref}")


def require_openapi_global_bearer_auth(path_text: str) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    required_lines = {
        "security:",
        "  - BearerAuth: []",
        "  securitySchemes:",
        "    BearerAuth:",
        "      type: http",
        "      scheme: bearer",
    }
    missing = sorted(line for line in required_lines if line not in lines)
    if missing:
        fail(f"OpenAPI {path_text} must declare global BearerAuth http bearer security: {', '.join(missing)}")


def require_openapi_array_item_refs(path_text: str, expected_refs: dict[tuple[str, str], str]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    for (component_name, property_name), expected_ref in sorted(expected_refs.items()):
        component = openapi_component_body(lines, component_name)
        actual_ref = ""
        for index, line in enumerate(component):
            if line != f"        {property_name}:":
                continue
            property_body = component[index + 1 :]
            for nested_index, nested in enumerate(property_body):
                if nested.startswith("        ") and not nested.startswith("          "):
                    break
                if nested != "          items:":
                    continue
                if nested_index + 1 < len(property_body):
                    actual_ref = property_body[nested_index + 1].strip()
                break
            break
        if actual_ref != f'$ref: "{expected_ref}"':
            fail(f"OpenAPI component {component_name}.{property_name} array items must reference {expected_ref}")


def require_openapi_dns01_request_id_schema(path_text: str) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    body = openapi_component_body(lines, "DNS01RequestID")
    joined = "\n".join(body)
    for required_line in ("      type: string", "      minLength: 8", "      maxLength: 512"):
        if required_line not in body:
            fail(f"OpenAPI DNS01RequestID is missing {required_line.strip()}")
    for required_fragment in ("\\s", ",", "\\x00-\\x1F\\x7F"):
        if required_fragment not in joined:
            fail("OpenAPI DNS01RequestID pattern must reject whitespace boundaries, commas, and control characters")
    for component_name in ("DNS01PresentRequest", "DNS01CleanupRequest", "DNS01CleanupStaleRequest", "DNS01CheckRequest"):
        component = openapi_component_body(lines, component_name)
        for index, line in enumerate(component):
            if line != "        request_id:":
                continue
            ref = ""
            if index + 1 < len(component):
                ref = component[index + 1].strip()
            if ref != '$ref: "#/components/schemas/DNS01RequestID"':
                fail(f"OpenAPI component {component_name}.request_id must reference DNS01RequestID")
            break
        else:
            fail(f"OpenAPI component {component_name} is missing request_id")


def require_manager_openapi_dns01_request_id_schema(path_text: str) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    body = openapi_component_body(lines, "ACMEDNS01RequestID")
    joined = "\n".join(body)
    for required_line in ("      type: string", "      minLength: 8", "      maxLength: 512"):
        if required_line not in body:
            fail(f"Manager OpenAPI ACMEDNS01RequestID is missing {required_line.strip()}")
    for required_fragment in ("\\s", ",", "\\x00-\\x1F\\x7F"):
        if required_fragment not in joined:
            fail("Manager OpenAPI ACMEDNS01RequestID pattern must reject whitespace boundaries, commas, and control characters")
    for component_name in ("ACMEDNS01PresentRequest", "ACMEDNS01CleanupRequest", "ACMEDNS01CleanupStaleRequest", "ACMEDNS01CheckRequest"):
        component = openapi_component_body(lines, component_name)
        for index, line in enumerate(component):
            if line != "        request_id:":
                continue
            ref = ""
            if index + 1 < len(component):
                ref = component[index + 1].strip()
            if ref != '$ref: "#/components/schemas/ACMEDNS01RequestID"':
                fail(f"Manager OpenAPI component {component_name}.request_id must reference ACMEDNS01RequestID")
            break
        else:
            fail(f"Manager OpenAPI component {component_name} is missing request_id")


def require_manager_openapi_dns01_zone_scope_schema(path_text: str) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    body = openapi_component_body(lines, "ACMEDNS01ZoneScope")
    joined = "\n".join(body)
    for required_line in ("      type: string", "      minLength: 13"):
        if required_line not in body:
            fail(f"Manager OpenAPI ACMEDNS01ZoneScope is missing {required_line.strip()}")
    for required_fragment in ("^dns01:zone:", "[a-z0-9]", "\\.$"):
        if required_fragment not in joined:
            fail("Manager OpenAPI ACMEDNS01ZoneScope pattern must require canonical dns01:zone:<zone>. scopes")
    require_openapi_array_item_refs(
        path_text,
        {("ACMEDNS01Capabilities", "allowedZoneScopes"): "#/components/schemas/ACMEDNS01ZoneScope"},
    )


def require_openapi_dns01_intent_id_schema(path_text: str, schema_name: str, result_components: tuple[str, ...], path_ref: str) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    body = openapi_component_body(lines, schema_name)
    joined = "\n".join(body)
    for required_line in ("      type: string", "      minLength: 1", "      maxLength: 128"):
        if required_line not in body:
            fail(f"OpenAPI {schema_name} is missing {required_line.strip()}")
    for required_fragment in ("\\s", ",", "\\x00-\\x1F\\x7F"):
        if required_fragment not in joined:
            fail(f"OpenAPI {schema_name} pattern must reject whitespace boundaries, commas, and control characters")

    document = "\n".join(lines)
    path_parameter = (
        "        - name: intentId\n"
        "          in: path\n"
        "          required: true\n"
        "          schema:\n"
        f"            $ref: \"{path_ref}\""
    )
    if path_parameter not in document:
        fail(f"OpenAPI status path intentId parameter must reference {schema_name}")

    cleanup_array_fields = {
        "DNS01CleanupStaleResult": "intents",
        "ACMEDNS01CleanupStaleResult": "intentIds",
    }

    for component_name in result_components:
        if component_name in cleanup_array_fields:
            continue
        component = openapi_component_body(lines, component_name)
        for index, line in enumerate(component):
            if line != "        intentId:":
                continue
            ref = ""
            if index + 1 < len(component):
                ref = component[index + 1].strip()
            if ref != f'$ref: "{path_ref}"':
                fail(f"OpenAPI component {component_name}.intentId must reference {schema_name}")
            break
        else:
            fail(f"OpenAPI component {component_name} is missing intentId")

    for component_name, field_name in cleanup_array_fields.items():
        if component_name not in result_components:
            continue
        cleanup = openapi_component_body(lines, component_name)
        cleanup_joined = "\n".join(cleanup)
        expected = (
            f"        {field_name}:\n"
            "          type: array\n"
            "          items:\n"
            f"            $ref: \"{path_ref}\""
        )
        if expected not in cleanup_joined:
            fail(f"OpenAPI component {component_name}.{field_name} items must reference {schema_name}")


def require_openapi_dns01_challenge_value_schema(path_text: str, schema_name: str, expected_refs: dict[str, str]) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    body = openapi_component_body(lines, schema_name)
    for required_line in (
        "      type: string",
        "      minLength: 43",
        "      maxLength: 43",
        '      pattern: "^[A-Za-z0-9_-]{43}$"',
    ):
        if required_line not in body:
            fail(f"OpenAPI {schema_name} is missing {required_line.strip()}")
    for component_name, field in expected_refs.items():
        component = openapi_component_body(lines, component_name)
        for index, line in enumerate(component):
            if line != f"        {field}:":
                continue
            ref = ""
            if index + 1 < len(component):
                ref = component[index + 1].strip()
            if ref != f'$ref: "#/components/schemas/{schema_name}"':
                fail(f"OpenAPI component {component_name}.{field} must reference {schema_name}")
            break
        else:
            fail(f"OpenAPI component {component_name} is missing {field}")


def require_openapi_dns01_cleanup_stale_threshold_schema(path_text: str) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    body = openapi_component_body(lines, "DNS01CleanupStaleRequest")
    if "        older_than_seconds: { type: integer, minimum: 300, maximum: 2592000 }" not in body:
        fail("OpenAPI DNS01CleanupStaleRequest.older_than_seconds must use runtime 300..2592000 integer bounds")


def require_manager_openapi_dns01_cleanup_stale_threshold_schema(path_text: str) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    body = openapi_component_body(lines, "ACMEDNS01CleanupStaleRequest")
    joined = "\n".join(body)
    required = (
        "        older_than_seconds:\n"
        "          type: integer\n"
        "          minimum: 300\n"
        "          maximum: 2592000"
    )
    if required not in joined:
        fail("Manager OpenAPI ACMEDNS01CleanupStaleRequest.older_than_seconds must use runtime 300..2592000 integer bounds")


def require_openapi_hexshield_exact_text_schema(path_text: str, label: str) -> None:
    lines = (ROOT / path_text).read_text(encoding="utf-8").splitlines()
    exact_text = openapi_component_body(lines, "HexShieldExactText")
    expected_pattern = '      pattern: "^[^\\\\s\\\\x00-\\\\x1F\\\\x7F-\\\\x9F\\\\uFFFD](?:[^\\\\x00-\\\\x1F\\\\x7F-\\\\x9F\\\\uFFFD]*[^\\\\s\\\\x00-\\\\x1F\\\\x7F-\\\\x9F\\\\uFFFD])?$"'
    for required_line in ("      type: string", "      minLength: 1", "      maxLength: 512", expected_pattern):
        if required_line not in exact_text:
            fail(f"{label} HexShieldExactText is missing {required_line.strip()}")
    request = openapi_component_body(lines, "HexShieldApplicationRecordRequest")
    for field in (
        "serviceIdentity",
        "applicationId",
        "applicationGeneration",
        "applicationOwner",
        "environment",
        "site",
        "namespace",
        "gatewayClusterId",
        "correlationId",
    ):
        for index, line in enumerate(request):
            if line != f"        {field}:":
                continue
            ref = request[index + 1].strip() if index + 1 < len(request) else ""
            if ref != '$ref: "#/components/schemas/HexShieldExactText"':
                fail(f"{label} HexShieldApplicationRecordRequest.{field} must reference HexShieldExactText")
            break
        else:
            fail(f"{label} HexShieldApplicationRecordRequest is missing {field}")
    approval = openapi_component_body(lines, "HexShieldApprovalContext")
    for field in ("approvalId", "approvedBy", "reason"):
        for index, line in enumerate(approval):
            if line != f"        {field}:":
                continue
            ref = approval[index + 1].strip() if index + 1 < len(approval) else ""
            if ref != '$ref: "#/components/schemas/HexShieldExactText"':
                fail(f"{label} HexShieldApprovalContext.{field} must reference HexShieldExactText")
            break
        else:
            fail(f"{label} HexShieldApprovalContext is missing {field}")


def main() -> None:
    if not CANDIDATE.is_file():
        fail(f"missing candidate manifest: {CANDIDATE.relative_to(ROOT)}")
    if not PACKAGE.is_dir():
        fail(f"missing contract package: {PACKAGE.relative_to(ROOT)}")

    candidate = json.loads(CANDIDATE.read_text(encoding="utf-8"))
    require_candidate_package_metadata(candidate)
    require_candidate_source_pin(candidate)
    require_candidate_metadata(candidate)
    require_candidate_runtime_metadata(candidate)

    capabilities = set(candidate.get("capability_list", []))
    require_capabilities_fixture(capabilities)

    if candidate.get("integration_candidate") is True:
        missing_gates = [name for name in sorted(EXPECTED_MACRO_SLICE_GATES) if candidate["macro_slice_gates"].get(name) is not True]
        if missing_gates:
            fail(f"integration_candidate=true without passing gates: {', '.join(missing_gates)}")
    for entry in candidate.get("contract_file_hashes", []):
        require_hash(entry["path"], entry["sha256"])
    for item in candidate.get("request_response_schema_hashes", {}).values():
        require_hash(item["path"], item["sha256"])
    require_hash(candidate["error_code_list"]["path"], candidate["error_code_list"]["sha256"])
    error_codes_path = ROOT / candidate["error_code_list"]["path"]
    packaged_error_codes = {
        entry.get("code") for entry in json.loads(error_codes_path.read_text(encoding="utf-8")).get("error_codes", [])
    }
    source_public_codes: set[str] = set()
    for source in PUBLIC_ERROR_CODE_SOURCES:
        source_public_codes.update(
            re.findall(r'"((?:ACME_DNS01|HEXSHIELD_APP_RECORD)_[A-Z0-9_]+)"', source.read_text(encoding="utf-8"))
        )
    missing_public_codes = sorted(source_public_codes - packaged_error_codes)
    if missing_public_codes:
        fail(f"HexShield error-code package is missing public integration codes: {', '.join(missing_public_codes)}")
    acme_codes = {code for code in packaged_error_codes if str(code).startswith("ACME_DNS01_")}
    hexshield_codes = {code for code in packaged_error_codes if str(code).startswith("HEXSHIELD_APP_RECORD_")}
    schema_hashes = candidate.get("request_response_schema_hashes", {})
    require_schema_enum(schema_hashes["dns01_results"]["path"], acme_codes, "DNS-01 result schema")
    require_schema_definition_enums(
        schema_hashes["dns01_results"]["path"],
        {
            "recordProviderStatus": DNS01_RECORD_PROVIDER_STATUSES,
            "intentProviderStatus": DNS01_INTENT_PROVIDER_STATUSES,
            "agentStatus": DNS01_AGENT_STATUSES,
            "cleanupStaleProviderStatus": DNS01_CLEANUP_STALE_PROVIDER_STATUSES,
        },
        "DNS-01 result schema",
    )
    require_schema_failure_code_refs(
        schema_hashes["dns01_results"]["path"],
        {
            "recordResult": "#/$defs/failureCode",
            "intentStatus": "#/$defs/failureCode",
            "checkResult": "#/$defs/failureCode",
        },
        "DNS-01 result schema",
    )
    require_schema_required_field_sets(
        schema_hashes["dns01_requests"]["path"],
        {
            "present": {"zone", "challenge_fqdn", "value"},
            "cleanup": {"zone", "challenge_fqdn", "value"},
            "cleanupStale": {"zone", "older_than_seconds"},
            "check": {"zone", "challenge_fqdn", "expected_value"},
        },
        "DNS-01 request schema",
    )
    require_schema_closed_objects(
        schema_hashes["dns01_requests"]["path"],
        {"present", "cleanup", "cleanupStale", "check"},
        "DNS-01 request schema",
    )
    require_dns01_request_id_schema(schema_hashes["dns01_requests"]["path"])
    require_dns01_intent_id_schema(schema_hashes["dns01_results"]["path"])
    require_dns01_challenge_value_schema(schema_hashes["dns01_requests"]["path"])
    require_dns01_cleanup_stale_threshold_schema(schema_hashes["dns01_requests"]["path"])
    require_schema_required_fields(
        schema_hashes["dns01_results"]["path"],
        {
            "recordResult": {"providerStatus", "retryable", "auditEvidenceReference", "truthModel"},
            "intentStatus": {"intentId", "providerStatus", "agentStatus", "retryable", "auditEvidenceReference"},
            "cleanupStaleResult": {"providerStatus", "cleaned", "preserved", "retryable", "auditEvidenceReference", "evidence", "truthModel"},
            "checkResult": {"propagated", "authoritativeObserved", "retryable", "auditEvidenceReference", "evidence"},
        },
        "DNS-01 result schema",
    )
    require_schema_closed_objects(
        schema_hashes["dns01_results"]["path"],
        {"recordResult", "intentStatus", "cleanupStaleResult", "checkResult"},
        "DNS-01 result schema",
    )
    require_schema_closed_objects(
        schema_hashes["dns01_results"]["path"],
        {"mutationEvidence", "statusEvidence", "checkEvidence", "truthModel"},
        "DNS-01 nested result schema",
    )
    require_schema_property_refs(
        schema_hashes["dns01_results"]["path"],
        {
            ("recordResult", "providerStatus"): "#/$defs/recordProviderStatus",
            ("recordResult", "evidence"): "#/$defs/mutationEvidence",
            ("recordResult", "truthModel"): "#/$defs/truthModel",
            ("intentStatus", "providerStatus"): "#/$defs/intentProviderStatus",
            ("intentStatus", "agentStatus"): "#/$defs/agentStatus",
            ("intentStatus", "evidence"): "#/$defs/statusEvidence",
            ("cleanupStaleResult", "providerStatus"): "#/$defs/cleanupStaleProviderStatus",
            ("cleanupStaleResult", "evidence"): "#/$defs/mutationEvidence",
            ("cleanupStaleResult", "truthModel"): "#/$defs/truthModel",
            ("checkResult", "evidence"): "#/$defs/checkEvidence",
        },
        "DNS-01 result schema",
    )
    require_schema_required_fields(
        schema_hashes["hexshield_application_record_result"]["path"],
        {
            "$root": {
                "requestId",
                "changeId",
                "approvalState",
                "desiredGeneration",
                "desiredDigest",
                "deliveryStatus",
                "agentStatus",
                "appliedStatus",
                "authoritativeVerification",
                "convergenceState",
                "driftResult",
                "retryable",
                "auditEvidenceReference",
                "createdAt",
                "updatedAt",
            },
        },
        "HexShield application-record result schema",
    )
    require_hexshield_application_record_exact_text_schema(schema_hashes["hexshield_application_record_request"]["path"])
    require_hexshield_record_value_schema(
        schema_hashes["hexshield_application_record_request"]["path"],
        {
            ("$root", "approvedGatewayVIPs"): "#/$defs/recordValue",
            ("$root", "values"): "#/$defs/recordValue",
        },
        "HexShield application-record request schema",
    )
    require_schema_enum(
        schema_hashes["hexshield_application_record_result"]["path"],
        hexshield_codes,
        "HexShield application-record result schema",
    )
    require_schema_definition_enums(
        schema_hashes["hexshield_application_record_result"]["path"],
        {
            "approvalState": HEXSHIELD_APPLICATION_APPROVAL_STATES,
            "deliveryStatus": HEXSHIELD_APPLICATION_DELIVERY_STATUSES,
            "agentStatus": HEXSHIELD_APPLICATION_AGENT_STATUSES,
            "appliedStatus": HEXSHIELD_APPLICATION_APPLIED_STATUSES,
            "authoritativeVerification": HEXSHIELD_AUTHORITATIVE_VERIFICATION_STATUSES,
            "convergenceState": HEXSHIELD_CONVERGENCE_STATES,
            "driftState": HEXSHIELD_DRIFT_STATES,
        },
        "HexShield application-record result schema",
    )
    require_schema_failure_code_refs(
        schema_hashes["hexshield_application_record_result"]["path"],
        {"$root": "#/$defs/failureCode"},
        "HexShield application-record result schema",
    )
    require_schema_closed_objects(
        schema_hashes["hexshield_application_record_result"]["path"],
        {"$root", "recordSet", "observedState"},
        "HexShield application-record result schema",
    )
    require_schema_property_refs(
        schema_hashes["hexshield_application_record_result"]["path"],
        {
            ("$root", "approvalState"): "#/$defs/approvalState",
            ("$root", "deliveryStatus"): "#/$defs/deliveryStatus",
            ("$root", "agentStatus"): "#/$defs/agentStatus",
            ("$root", "appliedStatus"): "#/$defs/appliedStatus",
            ("$root", "authoritativeVerification"): "#/$defs/authoritativeVerification",
            ("$root", "convergenceState"): "#/$defs/convergenceState",
            ("$root", "driftResult"): "#/$defs/driftState",
            ("$root", "desiredRecordSet"): "#/$defs/recordSet",
            ("$root", "observedState"): "#/$defs/observedState",
            ("observedState", "convergenceState"): "#/$defs/convergenceState",
            ("observedState", "driftState"): "#/$defs/driftState",
        },
        "HexShield application-record result schema",
    )
    require_hexshield_record_value_schema(
        schema_hashes["hexshield_application_record_result"]["path"],
        {
            ("$root", "values"): "#/$defs/recordValue",
            ("observedState", "values"): "#/$defs/recordValue",
            ("recordSet", "values"): "#/$defs/recordValue",
        },
        "HexShield application-record result schema",
    )
    require_openapi_component_enum(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        "DNS01FailureCode",
        acme_codes,
    )
    require_openapi_component_enums(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            "HexShieldCapabilityOperation": REQUIRED_CAPABILITIES,
            "HexShieldApplicationRecordType": HEXSHIELD_APPLICATION_RECORD_TYPES,
            "HexShieldForbiddenRecordType": HEXSHIELD_FORBIDDEN_RECORD_TYPES,
            "HexShieldDNS01Permission": DNS01_PERMISSIONS,
            "HexShieldDNS01AcceptedIntentExclusion": DNS01_ACCEPTED_INTENT_DOES_NOT_MEAN,
            "HexShieldDNS01SuccessRequirement": DNS01_SUCCESS_REQUIRES,
            "HexShieldAuthorizationPermission": HEXSHIELD_AUTHORIZATION_PERMISSIONS,
            "HexShieldAuthorizationScopePrefix": HEXSHIELD_AUTHORIZATION_SCOPE_PREFIXES,
            "HexShieldAuthoritativeSuccessRequirement": HEXSHIELD_AUTHORITATIVE_SUCCESS_REQUIRES,
            "HexShieldRequestAcceptedExclusion": HEXSHIELD_REQUEST_ACCEPTED_DOES_NOT_MEAN,
            "DNS01RecordProviderStatus": DNS01_RECORD_PROVIDER_STATUSES,
            "DNS01IntentProviderStatus": DNS01_INTENT_PROVIDER_STATUSES,
            "DNS01AgentStatus": DNS01_AGENT_STATUSES,
            "DNS01CleanupStaleProviderStatus": DNS01_CLEANUP_STALE_PROVIDER_STATUSES,
        },
    )
    require_openapi_hexshield_record_value_schema("contracts/hexdns-hexshield/v1/openapi.yaml")
    require_openapi_component_enum(
        "services/manager-api/openapi/openapi.yaml",
        "ACMEDNS01FailureCode",
        acme_codes,
    )
    manager_acme_dns01_status_components = {
        "ACMEDNS01RecordIntentStatus": MANAGER_ACME_DNS01_RECORD_INTENT_STATUSES,
        "ACMEDNS01StatusIntentStatus": MANAGER_ACME_DNS01_STATUS_INTENT_STATUSES,
        "ACMEDNS01RecordProviderStatus": MANAGER_ACME_DNS01_RECORD_PROVIDER_STATUSES,
        "ACMEDNS01RecordPropagationState": MANAGER_ACME_DNS01_RECORD_PROPAGATION_STATES,
        "ACMEDNS01StatusProviderStatus": MANAGER_ACME_DNS01_STATUS_PROVIDER_STATUSES,
        "ACMEDNS01StatusAgentStatus": MANAGER_ACME_DNS01_STATUS_AGENT_STATUSES,
        "ACMEDNS01StatusPropagationState": MANAGER_ACME_DNS01_STATUS_PROPAGATION_STATES,
        "ACMEDNS01CleanupStaleProviderStatus": MANAGER_ACME_DNS01_CLEANUP_STALE_PROVIDER_STATUSES,
        "ACMEDNS01CleanupStalePropagationState": MANAGER_ACME_DNS01_CLEANUP_STALE_PROPAGATION_STATES,
        "ACMEDNS01MutationEvidenceSource": MANAGER_ACME_DNS01_MUTATION_EVIDENCE_SOURCES,
        "ACMEDNS01MutationEvidenceMode": MANAGER_ACME_DNS01_MUTATION_EVIDENCE_MODES,
        "ACMEDNS01CheckEvidenceSource": MANAGER_ACME_DNS01_CHECK_EVIDENCE_SOURCES,
        "ACMEDNS01CheckEvidenceMode": MANAGER_ACME_DNS01_CHECK_EVIDENCE_MODES,
        "ACMEDNS01EvidenceFreshness": MANAGER_ACME_DNS01_EVIDENCE_FRESHNESS,
        "ACMEDNS01CertificateRole": MANAGER_ACME_DNS01_CERTIFICATE_ROLES,
        "ACMEDNS01CertificateLifecycleOwner": MANAGER_ACME_DNS01_CERTIFICATE_LIFECYCLE_OWNERS,
        "ACMEDNS01CapabilitiesIntegration": MANAGER_ACME_DNS01_CAPABILITIES_INTEGRATIONS,
        "ACMEDNS01CapabilitiesStatus": MANAGER_ACME_DNS01_CAPABILITIES_STATUSES,
        "ACMEDNS01CapabilitiesPermission": MANAGER_ACME_DNS01_CAPABILITIES_PERMISSIONS,
        "ACMEDNS01CapabilitiesZoneScopePattern": MANAGER_ACME_DNS01_CAPABILITIES_ZONE_SCOPE_PATTERNS,
        "ACMEDNS01CapabilitiesRecordType": MANAGER_ACME_DNS01_CAPABILITIES_RECORD_TYPES,
        "ACMEDNS01CapabilitiesNamePrefix": MANAGER_ACME_DNS01_CAPABILITIES_NAME_PREFIXES,
        "ACMEDNS01CapabilitiesProviderExportRequirement": MANAGER_ACME_DNS01_CAPABILITIES_PROVIDER_EXPORT_REQUIREMENTS,
        "ACMEDNS01CapabilitiesMutationPath": MANAGER_ACME_DNS01_CAPABILITIES_MUTATION_PATHS,
        "ACMEDNS01CapabilitiesBlockingRequirement": MANAGER_ACME_DNS01_CAPABILITIES_BLOCKING_REQUIREMENTS,
        "ACMEDNS01AgentPublicationStatusValue": MANAGER_ACME_DNS01_AGENT_PUBLICATION_STATUSES,
        "ACMEDNS01AgentPublicationBlockingRequirement": MANAGER_ACME_DNS01_AGENT_PUBLICATION_BLOCKING_REQUIREMENTS,
        "ACMEDNS01CapabilitiesEvidenceSource": MANAGER_ACME_DNS01_CAPABILITIES_EVIDENCE_SOURCES,
    }
    require_openapi_component_enums(
        "services/manager-api/openapi/openapi.yaml",
        manager_acme_dns01_status_components,
    )
    require_openapi_component_enum(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        "HexShieldApplicationRecordFailureCode",
        hexshield_codes,
    )
    hexshield_application_status_components = {
        "HexShieldApplicationApprovalState": HEXSHIELD_APPLICATION_APPROVAL_STATES,
        "HexShieldApplicationDeliveryStatus": HEXSHIELD_APPLICATION_DELIVERY_STATUSES,
        "HexShieldApplicationAgentStatus": HEXSHIELD_APPLICATION_AGENT_STATUSES,
        "HexShieldApplicationAppliedStatus": HEXSHIELD_APPLICATION_APPLIED_STATUSES,
        "HexShieldAuthoritativeVerificationStatus": HEXSHIELD_AUTHORITATIVE_VERIFICATION_STATUSES,
        "HexShieldConvergenceState": HEXSHIELD_CONVERGENCE_STATES,
        "HexShieldDriftState": HEXSHIELD_DRIFT_STATES,
        "HexShieldObservationSource": HEXSHIELD_OBSERVATION_SOURCES,
        "HexShieldDNSDistVIPResult": HEXSHIELD_DNSDIST_VIP_RESULTS,
        "HexShieldSecondaryTransferState": HEXSHIELD_SECONDARY_TRANSFER_STATES,
    }
    require_openapi_component_enums(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        hexshield_application_status_components,
    )
    require_openapi_component_enums(
        "services/manager-api/openapi/openapi.yaml",
        hexshield_application_status_components,
    )
    require_openapi_failure_code_refs(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            "DNS01RecordResult": "#/components/schemas/DNS01FailureCode",
            "DNS01IntentStatus": "#/components/schemas/DNS01FailureCode",
            "DNS01CheckResult": "#/components/schemas/DNS01FailureCode",
            "HexShieldApplicationRecordResult": "#/components/schemas/HexShieldApplicationRecordFailureCode",
            "HexShieldAuthoritativeVerification": "#/components/schemas/HexShieldApplicationRecordFailureCode",
        },
    )
    require_openapi_closed_objects(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            "HexShieldCapabilities",
            "HexShieldCapabilitiesApplicationRecord",
            "HexShieldCapabilitiesAuthorization",
            "HexShieldCapabilitiesDNS01",
            "HexShieldCapabilitiesDNS01Routes",
            "HexShieldCapabilitiesDNS01TruthModel",
            "HexShieldCapabilitiesTTL",
            "HexShieldCapabilitiesTruthModel",
            "HexShieldApplicationRecordResult",
            "HexShieldApplicationRecordSet",
            "HexShieldApplicationObservedState",
            "HexShieldDesiredStateResponse",
            "HexShieldZoneDesiredState",
            "HexShieldAuthoritativeVerification",
            "HexShieldIndependentObserverEvidence",
        },
    )
    require_openapi_property_refs(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            ("HexShieldCapabilities", "applicationRecord"): "#/components/schemas/HexShieldCapabilitiesApplicationRecord",
            ("HexShieldCapabilities", "authorization"): "#/components/schemas/HexShieldCapabilitiesAuthorization",
            ("HexShieldCapabilities", "dns01"): "#/components/schemas/HexShieldCapabilitiesDNS01",
            ("HexShieldCapabilities", "truthModel"): "#/components/schemas/HexShieldCapabilitiesTruthModel",
            ("HexShieldCapabilitiesApplicationRecord", "ttl"): "#/components/schemas/HexShieldCapabilitiesTTL",
            ("HexShieldCapabilitiesDNS01", "routes"): "#/components/schemas/HexShieldCapabilitiesDNS01Routes",
            ("HexShieldCapabilitiesDNS01", "truthModel"): "#/components/schemas/HexShieldCapabilitiesDNS01TruthModel",
            ("HexShieldApplicationRecordResult", "approvalState"): "#/components/schemas/HexShieldApplicationApprovalState",
            ("HexShieldApplicationRecordResult", "deliveryStatus"): "#/components/schemas/HexShieldApplicationDeliveryStatus",
            ("HexShieldApplicationRecordResult", "agentStatus"): "#/components/schemas/HexShieldApplicationAgentStatus",
            ("HexShieldApplicationRecordResult", "appliedStatus"): "#/components/schemas/HexShieldApplicationAppliedStatus",
            ("HexShieldApplicationRecordResult", "authoritativeVerification"): "#/components/schemas/HexShieldAuthoritativeVerificationStatus",
            ("HexShieldApplicationRecordResult", "convergenceState"): "#/components/schemas/HexShieldConvergenceState",
            ("HexShieldApplicationRecordResult", "driftResult"): "#/components/schemas/HexShieldDriftState",
            ("HexShieldApplicationRecordResult", "failureCode"): "#/components/schemas/HexShieldApplicationRecordFailureCode",
            ("HexShieldApplicationRecordResult", "desiredRecordSet"): "#/components/schemas/HexShieldApplicationRecordSet",
            ("HexShieldApplicationRecordResult", "observedState"): "#/components/schemas/HexShieldApplicationObservedState",
            ("HexShieldApplicationObservedState", "convergenceState"): "#/components/schemas/HexShieldConvergenceState",
            ("HexShieldApplicationObservedState", "driftState"): "#/components/schemas/HexShieldDriftState",
            ("HexShieldApplicationObservedState", "observationSource"): "#/components/schemas/HexShieldObservationSource",
            ("HexShieldDesiredStateResponse", "zoneDesiredState"): "#/components/schemas/HexShieldZoneDesiredState",
            ("HexShieldDesiredStateResponse", "applicationRecord"): "#/components/schemas/HexShieldApplicationRecordSet",
            ("HexShieldAuthoritativeVerification", "authoritativeVerification"): "#/components/schemas/HexShieldAuthoritativeVerificationStatus",
            ("HexShieldAuthoritativeVerification", "convergenceState"): "#/components/schemas/HexShieldConvergenceState",
            ("HexShieldAuthoritativeVerification", "driftResult"): "#/components/schemas/HexShieldDriftState",
            ("HexShieldIndependentObserverEvidence", "convergenceState"): "#/components/schemas/HexShieldConvergenceState",
            ("HexShieldIndependentObserverEvidence", "driftState"): "#/components/schemas/HexShieldDriftState",
            ("HexShieldIndependentObserverEvidence", "dnsdistVipResult"): "#/components/schemas/HexShieldDNSDistVIPResult",
            ("HexShieldIndependentObserverEvidence", "observationSource"): "#/components/schemas/HexShieldObservationSource",
            ("HexShieldIndependentObserverEvidence", "secondaryTransferState"): "#/components/schemas/HexShieldSecondaryTransferState",
            ("HexShieldAuthoritativeVerification", "independentObserverEvidence"): "#/components/schemas/HexShieldIndependentObserverEvidence",
        },
    )
    require_openapi_array_item_refs(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            (
                "HexShieldApplicationRecordRequest",
                "approvedGatewayVIPs",
            ): "#/components/schemas/HexShieldRecordValue",
            (
                "HexShieldApplicationRecordRequest",
                "values",
            ): "#/components/schemas/HexShieldRecordValue",
            (
                "HexShieldApplicationRecordResult",
                "values",
            ): "#/components/schemas/HexShieldRecordValue",
            (
                "HexShieldApplicationRecordSet",
                "values",
            ): "#/components/schemas/HexShieldRecordValue",
            (
                "HexShieldApplicationObservedState",
                "values",
            ): "#/components/schemas/HexShieldRecordValue",
            (
                "HexShieldIndependentObserverEvidence",
                "values",
            ): "#/components/schemas/HexShieldRecordValue",
            ("HexShieldCapabilities", "operations"): "#/components/schemas/HexShieldCapabilityOperation",
            (
                "HexShieldCapabilitiesApplicationRecord",
                "allowedRecordTypes",
            ): "#/components/schemas/HexShieldApplicationRecordType",
            (
                "HexShieldCapabilitiesApplicationRecord",
                "forbiddenRecordTypes",
            ): "#/components/schemas/HexShieldForbiddenRecordType",
            ("HexShieldCapabilitiesDNS01", "permissions"): "#/components/schemas/HexShieldDNS01Permission",
            (
                "HexShieldCapabilitiesDNS01TruthModel",
                "acceptedIntentDoesNotMean",
            ): "#/components/schemas/HexShieldDNS01AcceptedIntentExclusion",
            (
                "HexShieldCapabilitiesDNS01TruthModel",
                "dns01SuccessRequires",
            ): "#/components/schemas/HexShieldDNS01SuccessRequirement",
            (
                "HexShieldCapabilitiesAuthorization",
                "permissions",
            ): "#/components/schemas/HexShieldAuthorizationPermission",
            (
                "HexShieldCapabilitiesAuthorization",
                "scopePrefixes",
            ): "#/components/schemas/HexShieldAuthorizationScopePrefix",
            (
                "HexShieldCapabilitiesTruthModel",
                "authoritativeSuccessRequires",
            ): "#/components/schemas/HexShieldAuthoritativeSuccessRequirement",
            (
                "HexShieldCapabilitiesTruthModel",
                "requestAcceptedDoesNotMean",
            ): "#/components/schemas/HexShieldRequestAcceptedExclusion",
        },
    )
    require_openapi_property_refs(
        "services/manager-api/openapi/openapi.yaml",
        {
            ("ACMEDNS01RecordResult", "intentStatus"): "#/components/schemas/ACMEDNS01RecordIntentStatus",
            ("ACMEDNS01RecordResult", "providerStatus"): "#/components/schemas/ACMEDNS01RecordProviderStatus",
            ("ACMEDNS01RecordResult", "propagationState"): "#/components/schemas/ACMEDNS01RecordPropagationState",
            ("ACMEDNS01StatusResult", "intentStatus"): "#/components/schemas/ACMEDNS01StatusIntentStatus",
            ("ACMEDNS01StatusResult", "providerStatus"): "#/components/schemas/ACMEDNS01StatusProviderStatus",
            ("ACMEDNS01StatusResult", "agentStatus"): "#/components/schemas/ACMEDNS01StatusAgentStatus",
            ("ACMEDNS01StatusResult", "propagationState"): "#/components/schemas/ACMEDNS01StatusPropagationState",
            (
                "ACMEDNS01CleanupStaleResult",
                "providerStatus",
            ): "#/components/schemas/ACMEDNS01CleanupStaleProviderStatus",
            (
                "ACMEDNS01CleanupStaleResult",
                "propagationState",
            ): "#/components/schemas/ACMEDNS01CleanupStalePropagationState",
            ("ACMEDNS01MutationEvidence", "source"): "#/components/schemas/ACMEDNS01MutationEvidenceSource",
            ("ACMEDNS01MutationEvidence", "mode"): "#/components/schemas/ACMEDNS01MutationEvidenceMode",
            ("ACMEDNS01MutationEvidence", "freshness"): "#/components/schemas/ACMEDNS01EvidenceFreshness",
            ("ACMEDNS01MutationEvidence", "hexDNSCertificateRole"): "#/components/schemas/ACMEDNS01CertificateRole",
            (
                "ACMEDNS01MutationEvidence",
                "certificateLifecycleOwner",
            ): "#/components/schemas/ACMEDNS01CertificateLifecycleOwner",
            ("ACMEDNS01CheckEvidence", "source"): "#/components/schemas/ACMEDNS01CheckEvidenceSource",
            ("ACMEDNS01CheckEvidence", "mode"): "#/components/schemas/ACMEDNS01CheckEvidenceMode",
            ("ACMEDNS01CheckEvidence", "freshness"): "#/components/schemas/ACMEDNS01EvidenceFreshness",
            ("ACMEDNS01Capabilities", "integration"): "#/components/schemas/ACMEDNS01CapabilitiesIntegration",
            ("ACMEDNS01Capabilities", "status"): "#/components/schemas/ACMEDNS01CapabilitiesStatus",
            ("ACMEDNS01Capabilities", "zoneScopePattern"): "#/components/schemas/ACMEDNS01CapabilitiesZoneScopePattern",
            ("ACMEDNS01Capabilities", "allowedRecordType"): "#/components/schemas/ACMEDNS01CapabilitiesRecordType",
            ("ACMEDNS01Capabilities", "allowedNamePrefix"): "#/components/schemas/ACMEDNS01CapabilitiesNamePrefix",
            ("ACMEDNS01Capabilities", "ttl"): "#/components/schemas/ACMEDNS01CapabilitiesTTL",
            ("ACMEDNS01Capabilities", "mutationPath"): "#/components/schemas/ACMEDNS01CapabilitiesMutationPath",
            ("ACMEDNS01PropagationVerification", "providerExport"): "#/components/schemas/ACMEDNS01CapabilitiesProviderExportRequirement",
            ("ACMEDNS01AgentPublicationStatus", "status"): "#/components/schemas/ACMEDNS01AgentPublicationStatusValue",
            ("ACMEDNS01AgentPublicationStatus", "hexDNSCertificateRole"): "#/components/schemas/ACMEDNS01CertificateRole",
            (
                "ACMEDNS01AgentPublicationStatus",
                "certificateLifecycleOwner",
            ): "#/components/schemas/ACMEDNS01CertificateLifecycleOwner",
            ("ACMEDNS01CapabilitiesEvidence", "source"): "#/components/schemas/ACMEDNS01CapabilitiesEvidenceSource",
            ("ACMEDNS01CapabilitiesEvidence", "status"): "#/components/schemas/ACMEDNS01CapabilitiesStatus",
            ("ACMEDNS01CapabilitiesEvidence", "mode"): "#/components/schemas/ACMEDNS01CapabilitiesMutationPath",
            ("ACMEDNS01CapabilitiesEvidence", "freshness"): "#/components/schemas/ACMEDNS01EvidenceFreshness",
            ("ACMEDNS01CapabilitiesEvidence", "hexDNSCertificateRole"): "#/components/schemas/ACMEDNS01CertificateRole",
            (
                "ACMEDNS01CapabilitiesEvidence",
                "certificateLifecycleOwner",
            ): "#/components/schemas/ACMEDNS01CertificateLifecycleOwner",
            ("HexShieldCapabilities", "applicationRecord"): "#/components/schemas/HexShieldCapabilitiesApplicationRecord",
            ("HexShieldCapabilities", "authorization"): "#/components/schemas/HexShieldCapabilitiesAuthorization",
            ("HexShieldCapabilities", "dns01"): "#/components/schemas/HexShieldCapabilitiesDNS01",
            ("HexShieldCapabilities", "truthModel"): "#/components/schemas/HexShieldCapabilitiesTruthModel",
            ("HexShieldCapabilitiesApplicationRecord", "ttl"): "#/components/schemas/HexShieldCapabilitiesTTL",
            ("HexShieldCapabilitiesDNS01", "routes"): "#/components/schemas/HexShieldCapabilitiesDNS01Routes",
            ("HexShieldCapabilitiesDNS01", "truthModel"): "#/components/schemas/HexShieldCapabilitiesDNS01TruthModel",
            ("HexShieldApplicationRecordResult", "approvalState"): "#/components/schemas/HexShieldApplicationApprovalState",
            ("HexShieldApplicationRecordResult", "deliveryStatus"): "#/components/schemas/HexShieldApplicationDeliveryStatus",
            ("HexShieldApplicationRecordResult", "agentStatus"): "#/components/schemas/HexShieldApplicationAgentStatus",
            ("HexShieldApplicationRecordResult", "appliedStatus"): "#/components/schemas/HexShieldApplicationAppliedStatus",
            ("HexShieldApplicationRecordResult", "authoritativeVerification"): "#/components/schemas/HexShieldAuthoritativeVerificationStatus",
            ("HexShieldApplicationRecordResult", "convergenceState"): "#/components/schemas/HexShieldConvergenceState",
            ("HexShieldApplicationRecordResult", "driftResult"): "#/components/schemas/HexShieldDriftState",
            ("HexShieldApplicationRecordResult", "desiredRecordSet"): "#/components/schemas/HexShieldApplicationRecordSet",
            ("HexShieldApplicationRecordResult", "observedState"): "#/components/schemas/HexShieldApplicationObservedState",
            ("HexShieldApplicationObservedState", "convergenceState"): "#/components/schemas/HexShieldConvergenceState",
            ("HexShieldApplicationObservedState", "driftState"): "#/components/schemas/HexShieldDriftState",
            ("HexShieldApplicationObservedState", "observationSource"): "#/components/schemas/HexShieldObservationSource",
            ("HexShieldDesiredStateResponse", "zoneDesiredState"): "#/components/schemas/HexShieldZoneDesiredState",
            ("HexShieldDesiredStateResponse", "applicationRecord"): "#/components/schemas/HexShieldApplicationRecordSet",
            ("HexShieldAuthoritativeVerification", "authoritativeVerification"): "#/components/schemas/HexShieldAuthoritativeVerificationStatus",
            ("HexShieldAuthoritativeVerification", "convergenceState"): "#/components/schemas/HexShieldConvergenceState",
            ("HexShieldAuthoritativeVerification", "driftResult"): "#/components/schemas/HexShieldDriftState",
            ("HexShieldAuthoritativeVerification", "failureCode"): "#/components/schemas/HexShieldApplicationRecordFailureCode",
            ("HexShieldAuthoritativeVerification", "independentObserverEvidence"): "#/components/schemas/HexShieldIndependentObserverEvidence",
            ("HexShieldIndependentObserverEvidence", "convergenceState"): "#/components/schemas/HexShieldConvergenceState",
            ("HexShieldIndependentObserverEvidence", "driftState"): "#/components/schemas/HexShieldDriftState",
            ("HexShieldIndependentObserverEvidence", "dnsdistVipResult"): "#/components/schemas/HexShieldDNSDistVIPResult",
            ("HexShieldIndependentObserverEvidence", "observationSource"): "#/components/schemas/HexShieldObservationSource",
            ("HexShieldIndependentObserverEvidence", "secondaryTransferState"): "#/components/schemas/HexShieldSecondaryTransferState",
        },
    )
    require_openapi_property_description_fragments(
        "services/manager-api/openapi/openapi.yaml",
        {
            ("ACMEDNS01StatusResult", "agentAcknowledged"): (
                "retained Agent acknowledgement proof",
                "positive desired generation",
                "valid delivery identity",
                "Agent ACK is not DNS convergence",
            ),
            ("ACMEDNS01StatusResult", "authoritativeObservationPending"): (
                "retained Agent publication proof",
                "Cleanup absence polling uses cleanupObservationPending",
            ),
            ("ACMEDNS01StatusResult", "authoritativeObserved"): (
                "retained Agent publication proof plus observedAt",
                "independent authoritative observation",
            ),
            ("ACMEDNS01StatusResult", "cleanupRequested"): (
                "after retained present-observation proof",
                "cleanup label alone is ambiguous",
            ),
            ("ACMEDNS01StatusResult", "cleanupDelivered"): (
                "retained cleanup delivery proof",
                "cleanup generation",
                "valid delivery identity",
            ),
            ("ACMEDNS01StatusResult", "cleanupObserved"): (
                "full cleanup absence proof chain",
                "distinct from challenge TXT present-observation proof",
            ),
            ("ACMEDNS01MutationEvidence", "cleanupAbsenceObserved"): (
                "True only when this result carries cleanup absence proof",
                "Use this field to distinguish cleanup absence from challenge TXT observation",
            ),
            ("ACMEDNS01MutationEvidence", "providerAbsenceObserved"): (
                "True only when this result carries provider proof that the exact cleanup value is absent",
                "Use this field to distinguish cleanup absence from ordinary provider readback",
            ),
            ("ACMEDNS01StatusResult", "retryable"): (
                "non-ambiguous proof chains",
                "failed, expired, ambiguous, and unknown states",
            ),
            ("ACMEDNS01CheckResult", "propagated"): (
                "independent authoritative DNS query",
                "retained Agent-published intent observation proof",
            ),
            ("ACMEDNS01CheckResult", "authoritativeObserved"): (
                "independent authoritative DNS query observed the expected TXT value",
                "does not by itself prove retained Agent intent observation",
            ),
            ("ACMEDNS01CheckResult", "failureCode"): (
                "ACME_DNS01_INTENT_NOT_OBSERVED",
                "authoritative TXT was observed but retained Agent intent proof was absent",
            ),
            ("ACMEDNS01CheckEvidence", "retainedAgentIntentObserved"): (
                "True only when a matching retained Agent-published intent observation proof was recorded",
                "Authoritative DNS query observation alone does not set this field",
            ),
        },
    )
    require_openapi_closed_objects(
        "services/manager-api/openapi/openapi.yaml",
        {
            "HexShieldCapabilities",
            "HexShieldCapabilitiesApplicationRecord",
            "HexShieldCapabilitiesAuthorization",
            "HexShieldCapabilitiesDNS01",
            "HexShieldCapabilitiesDNS01Routes",
            "HexShieldCapabilitiesDNS01TruthModel",
            "HexShieldCapabilitiesTTL",
            "HexShieldCapabilitiesTruthModel",
            "HexShieldApplicationRecordResult",
            "HexShieldApplicationRecordSet",
            "HexShieldApplicationObservedState",
            "HexShieldDesiredStateResponse",
            "HexShieldZoneDesiredState",
            "HexShieldAuthoritativeVerification",
            "HexShieldIndependentObserverEvidence",
        },
    )
    require_openapi_array_item_refs(
        "services/manager-api/openapi/openapi.yaml",
        {
            (
                "HexShieldApplicationRecordRequest",
                "approvedGatewayVIPs",
            ): "#/components/schemas/HexShieldRecordValue",
            (
                "HexShieldApplicationRecordRequest",
                "values",
            ): "#/components/schemas/HexShieldRecordValue",
        },
    )
    removal = "/api/v1/integrations/hexshield/application-record-removals"
    tombstone = "/api/v1/integrations/hexshield/application-records/{changeId}/tombstone"
    for spec in ("services/manager-api/openapi/openapi.yaml", "contracts/hexdns-hexshield/v1/openapi.yaml"):
        require_openapi_path_request_body_refs(spec, {
            (removal, "post"): "#/components/schemas/HexShieldApplicationRecordRemovalRequest",
        })
        require_openapi_path_response_refs(spec, {
            (removal, "post", "200"): "#/components/responses/HexShieldApplicationRecordRemovalResponse",
            (removal, "post", "202"): "#/components/responses/HexShieldApplicationRecordRemovalResponse",
            (tombstone, "get", "200"): "#/components/responses/HexShieldApplicationRecordTombstoneResponse",
        })
    require_openapi_path_response_refs(
        "services/manager-api/openapi/openapi.yaml",
        {
            (
                "/api/v1/integrations/acme-dns01/capabilities",
                "get",
                "200",
            ): "#/components/responses/ACMEDNS01CapabilitiesResponse",
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
                "200",
            ): "#/components/responses/ACMEDNS01CheckResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
                "200",
            ): "#/components/responses/ACMEDNS01RecordEnvelopeResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
                "200",
            ): "#/components/responses/ACMEDNS01CleanupStaleResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
                "202",
            ): "#/components/responses/ACMEDNS01CleanupStaleResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "200",
            ): "#/components/responses/ACMEDNS01RecordEnvelopeResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "201",
            ): "#/components/responses/ACMEDNS01RecordEnvelopeResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "202",
            ): "#/components/responses/ACMEDNS01RecordEnvelopeResponse",
            (
                "/api/v1/integrations/acme-dns01/status/{intentId}",
                "get",
                "200",
            ): "#/components/responses/ACMEDNS01StatusResponse",
            (
                "/api/v1/integrations/hexshield/capabilities",
                "get",
                "200",
            ): "#/components/responses/HexShieldCapabilitiesResponse",
            (
                "/api/v1/integrations/hexshield/application-records/{changeId}/desired-state",
                "get",
                "200",
            ): "#/components/responses/HexShieldDesiredStateEnvelopeResponse",
            (
                "/api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification",
                "get",
                "200",
            ): "#/components/responses/HexShieldAuthoritativeVerificationResponse",
        },
    )
    require_openapi_path_request_body_refs(
        "services/manager-api/openapi/openapi.yaml",
        {
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
            ): "#/components/schemas/ACMEDNS01CheckRequest",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
            ): "#/components/schemas/ACMEDNS01CleanupRequest",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
            ): "#/components/schemas/ACMEDNS01CleanupStaleRequest",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
            ): "#/components/schemas/ACMEDNS01PresentRequest",
            (
                "/api/v1/integrations/hexshield/application-records",
                "post",
            ): "#/components/schemas/HexShieldApplicationRecordRequest",
        },
    )
    require_openapi_path_response_refs(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
                "200",
            ): "#/components/responses/DNS01CheckResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
                "200",
            ): "#/components/responses/DNS01RecordResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
                "202",
            ): "#/components/responses/DNS01RecordResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
                "200",
            ): "#/components/responses/DNS01CleanupStaleResponse",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
                "202",
            ): "#/components/responses/DNS01CleanupStaleResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "200",
            ): "#/components/responses/DNS01RecordResponse",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
                "202",
            ): "#/components/responses/DNS01RecordResponse",
            (
                "/api/v1/integrations/acme-dns01/status/{intentId}",
                "get",
                "200",
            ): "#/components/responses/DNS01IntentStatusResponse",
        },
    )
    require_openapi_path_request_body_refs(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
            ): "#/components/schemas/DNS01CheckRequest",
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
            ): "#/components/schemas/DNS01CleanupRequest",
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
            ): "#/components/schemas/DNS01CleanupStaleRequest",
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
            ): "#/components/schemas/DNS01PresentRequest",
        },
    )
    require_openapi_path_parameter_refs(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            (
                "/api/v1/integrations/acme-dns01/check",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
            (
                "/api/v1/integrations/acme-dns01/cleanup",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
            (
                "/api/v1/integrations/acme-dns01/cleanup-stale",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
            (
                "/api/v1/integrations/acme-dns01/present",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
            (
                "/api/v1/integrations/hexshield/application-records",
                "post",
            ): {"#/components/parameters/IdempotencyKey"},
        },
    )
    require_openapi_global_bearer_auth("contracts/hexdns-hexshield/v1/openapi.yaml")
    require_openapi_array_item_refs(
        "services/manager-api/openapi/openapi.yaml",
        {
            ("ACMEDNS01Capabilities", "allowedZoneScopes"): "#/components/schemas/ACMEDNS01ZoneScope",
            ("ACMEDNS01Capabilities", "permissions"): "#/components/schemas/ACMEDNS01CapabilitiesPermission",
            ("ACMEDNS01Capabilities", "mutationModes"): "#/components/schemas/ACMEDNS01CapabilitiesMutationPath",
            ("ACMEDNS01Capabilities", "blockingRequirements"): "#/components/schemas/ACMEDNS01CapabilitiesBlockingRequirement",
            (
                "ACMEDNS01AgentPublicationStatus",
                "blockingRequirements",
            ): "#/components/schemas/ACMEDNS01AgentPublicationBlockingRequirement",
            ("ACMEDNS01CapabilitiesEvidence", "mutationModes"): "#/components/schemas/ACMEDNS01CapabilitiesMutationPath",
            ("ACMEDNS01CapabilitiesEvidence", "blockingRequirements"): "#/components/schemas/ACMEDNS01CapabilitiesBlockingRequirement",
            ("HexShieldCapabilities", "operations"): "#/components/schemas/HexShieldCapabilityOperation",
            (
                "HexShieldCapabilitiesApplicationRecord",
                "allowedRecordTypes",
            ): "#/components/schemas/HexShieldApplicationRecordType",
            (
                "HexShieldCapabilitiesApplicationRecord",
                "forbiddenRecordTypes",
            ): "#/components/schemas/HexShieldForbiddenRecordType",
            ("HexShieldCapabilitiesDNS01", "permissions"): "#/components/schemas/HexShieldDNS01Permission",
            (
                "HexShieldCapabilitiesDNS01TruthModel",
                "acceptedIntentDoesNotMean",
            ): "#/components/schemas/HexShieldDNS01AcceptedIntentExclusion",
            (
                "HexShieldCapabilitiesDNS01TruthModel",
                "dns01SuccessRequires",
            ): "#/components/schemas/HexShieldDNS01SuccessRequirement",
            (
                "HexShieldCapabilitiesAuthorization",
                "permissions",
            ): "#/components/schemas/HexShieldAuthorizationPermission",
            (
                "HexShieldCapabilitiesAuthorization",
                "scopePrefixes",
            ): "#/components/schemas/HexShieldAuthorizationScopePrefix",
            (
                "HexShieldCapabilitiesTruthModel",
                "authoritativeSuccessRequires",
            ): "#/components/schemas/HexShieldAuthoritativeSuccessRequirement",
            (
                "HexShieldCapabilitiesTruthModel",
                "requestAcceptedDoesNotMean",
            ): "#/components/schemas/HexShieldRequestAcceptedExclusion",
        },
    )
    require_openapi_failure_code_refs(
        "services/manager-api/openapi/openapi.yaml",
        {
            "ACMEDNS01StatusResult": "#/components/schemas/ACMEDNS01FailureCode",
            "ACMEDNS01CheckResult": "#/components/schemas/ACMEDNS01FailureCode",
        },
    )
    require_openapi_no_duplicate_properties(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            "DNS01PresentRequest",
            "DNS01CleanupRequest",
            "DNS01CleanupStaleRequest",
            "DNS01CheckRequest",
            "DNS01RecordResult",
            "DNS01IntentStatus",
            "DNS01CleanupStaleResult",
            "DNS01CheckResult",
        },
    )
    require_openapi_no_duplicate_properties(
        "services/manager-api/openapi/openapi.yaml",
        {
            "ACMEDNS01PresentRequest",
            "ACMEDNS01CleanupRequest",
            "ACMEDNS01CleanupStaleRequest",
            "ACMEDNS01CheckRequest",
            "ACMEDNS01RecordResult",
            "ACMEDNS01StatusResult",
            "ACMEDNS01CleanupStaleResult",
            "ACMEDNS01CheckResult",
        },
    )
    require_openapi_required_fields(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            "HexShieldApplicationRecordResult": {
                "requestId",
                "changeId",
                "contractVersion",
                "zoneId",
                "zone",
                "approvalState",
                "desiredGeneration",
                "desiredDigest",
                "deliveryStatus",
                "agentStatus",
                "appliedStatus",
                "authoritativeVerification",
                "convergenceState",
                "driftResult",
                "retryable",
                "auditEvidenceReference",
                "createdAt",
                "updatedAt",
                "links",
            },
            "HexShieldAuthoritativeVerification": {
                "changeId",
                "contractVersion",
                "authoritativeVerification",
                "convergenceState",
                "driftResult",
                "retryable",
                "auditEvidenceReference",
            },
            "DNS01RecordResult": {"providerStatus", "retryable", "auditEvidenceReference", "truthModel"},
            "DNS01IntentStatus": {"intentId", "providerStatus", "agentStatus", "retryable", "auditEvidenceReference"},
            "DNS01CleanupStaleResult": {"providerStatus", "cleaned", "preserved", "retryable", "auditEvidenceReference", "evidence", "truthModel"},
            "DNS01CheckResult": {"propagated", "authoritativeObserved", "retryable", "auditEvidenceReference", "evidence"},
        },
    )
    require_openapi_required_fields(
        "services/manager-api/openapi/openapi.yaml",
        {
            "HexShieldApplicationRecordResult": {
                "requestId",
                "changeId",
                "contractVersion",
                "zoneId",
                "zone",
                "approvalState",
                "desiredGeneration",
                "desiredDigest",
                "deliveryStatus",
                "agentStatus",
                "appliedStatus",
                "authoritativeVerification",
                "convergenceState",
                "driftResult",
                "retryable",
                "auditEvidenceReference",
                "createdAt",
                "updatedAt",
                "links",
            },
            "ACMEDNS01RecordResult": {"providerStatus", "retryable", "auditEvidenceReference", "evidence"},
            "ACMEDNS01StatusResult": {
                "intentId",
                "providerStatus",
                "propagationState",
                "agentAcknowledged",
                "authoritativeObservationRequired",
                "authoritativeObservationPending",
                "authoritativeObserved",
                "cleanupRequested",
                "cleanupDelivered",
                "cleanupObserved",
                "retryable",
                "auditEvidenceReference",
                "evidence",
            },
            "ACMEDNS01CleanupStaleResult": {"provider", "cleanedRecords", "retryable", "auditEvidenceReference", "evidence"},
            "ACMEDNS01CheckResult": {"propagated", "authoritativeObserved", "attempts", "retryable", "auditEvidenceReference", "evidence"},
            "ACMEDNS01CheckEvidence": {
                "source",
                "mode",
                "freshness",
                "providerExportObserved",
                "authoritativeDNSQueryConfigured",
                "authoritativeDNSQueryRequired",
                "authoritativeDNSQueryObserved",
                "retainedAgentIntentObserved",
            },
            "ACMEDNS01MutationEvidence": {
                "source",
                "mode",
                "freshness",
                "providerReadbackObserved",
                "providerAbsenceObserved",
                "observedSoaSerial",
                "independentAuthoritativeObserved",
                "cleanupAbsenceObserved",
                "hexDNSCertificateRole",
                "certificateLifecycleOwner",
            },
        },
    )
    require_openapi_required_field_sets(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            "DNS01PresentRequest": {"zone", "challenge_fqdn", "value"},
            "DNS01CleanupRequest": {"zone", "challenge_fqdn", "value"},
            "DNS01CleanupStaleRequest": {"zone", "older_than_seconds"},
            "DNS01CheckRequest": {"zone", "challenge_fqdn", "expected_value"},
        },
    )
    require_openapi_closed_objects(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {"DNS01PresentRequest", "DNS01CleanupRequest", "DNS01CleanupStaleRequest", "DNS01CheckRequest"},
    )
    require_openapi_required_field_sets(
        "services/manager-api/openapi/openapi.yaml",
        {
            "ACMEDNS01PresentRequest": {"zone", "challenge_fqdn", "value"},
            "ACMEDNS01CleanupRequest": {"zone", "challenge_fqdn", "value"},
            "ACMEDNS01CleanupStaleRequest": {"zone"},
            "ACMEDNS01CheckRequest": {"zone", "challenge_fqdn", "expected_value"},
        },
    )
    require_openapi_closed_objects(
        "services/manager-api/openapi/openapi.yaml",
        {"ACMEDNS01PresentRequest", "ACMEDNS01CleanupRequest", "ACMEDNS01CleanupStaleRequest", "ACMEDNS01CheckRequest"},
    )
    require_openapi_dns01_request_id_schema("contracts/hexdns-hexshield/v1/openapi.yaml")
    require_manager_openapi_dns01_request_id_schema("services/manager-api/openapi/openapi.yaml")
    require_manager_openapi_dns01_zone_scope_schema("services/manager-api/openapi/openapi.yaml")
    require_openapi_dns01_intent_id_schema(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        "DNS01IntentID",
        ("DNS01RecordResult", "DNS01IntentStatus", "DNS01CleanupStaleResult"),
        "#/components/schemas/DNS01IntentID",
    )
    require_openapi_closed_objects(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {"DNS01RecordResult", "DNS01IntentStatus", "DNS01CleanupStaleResult", "DNS01CheckResult"},
    )
    require_openapi_closed_objects(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {"DNS01MutationEvidence", "DNS01StatusEvidence", "DNS01CheckEvidence", "DNS01TruthModel"},
    )
    require_openapi_property_refs(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        {
            ("DNS01RecordResult", "providerStatus"): "#/components/schemas/DNS01RecordProviderStatus",
            ("DNS01RecordResult", "evidence"): "#/components/schemas/DNS01MutationEvidence",
            ("DNS01RecordResult", "truthModel"): "#/components/schemas/DNS01TruthModel",
            ("DNS01IntentStatus", "providerStatus"): "#/components/schemas/DNS01IntentProviderStatus",
            ("DNS01IntentStatus", "agentStatus"): "#/components/schemas/DNS01AgentStatus",
            ("DNS01IntentStatus", "evidence"): "#/components/schemas/DNS01StatusEvidence",
            ("DNS01CleanupStaleResult", "providerStatus"): "#/components/schemas/DNS01CleanupStaleProviderStatus",
            ("DNS01CleanupStaleResult", "evidence"): "#/components/schemas/DNS01MutationEvidence",
            ("DNS01CleanupStaleResult", "truthModel"): "#/components/schemas/DNS01TruthModel",
            ("DNS01CheckResult", "evidence"): "#/components/schemas/DNS01CheckEvidence",
        },
    )
    require_openapi_closed_objects(
        "services/manager-api/openapi/openapi.yaml",
        {"ACMEDNS01RecordResult", "ACMEDNS01StatusResult", "ACMEDNS01CleanupStaleResult", "ACMEDNS01CheckResult"},
    )
    require_openapi_closed_objects(
        "services/manager-api/openapi/openapi.yaml",
        {"ACMEDNS01MutationEvidence", "ACMEDNS01CheckEvidence"},
    )
    require_openapi_closed_objects(
        "services/manager-api/openapi/openapi.yaml",
        {
            "ACMEDNS01Capabilities",
            "ACMEDNS01CapabilitiesTTL",
            "ACMEDNS01PropagationVerification",
            "ACMEDNS01AgentPublicationStatus",
            "ACMEDNS01ZoneMutation",
            "ACMEDNS01CapabilitiesEvidence",
        },
    )
    require_openapi_dns01_intent_id_schema(
        "services/manager-api/openapi/openapi.yaml",
        "ACMEDNS01IntentID",
        ("ACMEDNS01RecordResult", "ACMEDNS01StatusResult", "ACMEDNS01CleanupStaleResult"),
        "#/components/schemas/ACMEDNS01IntentID",
    )
    require_openapi_dns01_challenge_value_schema(
        "contracts/hexdns-hexshield/v1/openapi.yaml",
        "DNS01ChallengeValue",
        {
            "DNS01PresentRequest": "value",
            "DNS01CleanupRequest": "value",
            "DNS01CheckRequest": "expected_value",
        },
    )
    require_openapi_dns01_challenge_value_schema(
        "services/manager-api/openapi/openapi.yaml",
        "ACMEDNS01ChallengeValue",
        {
            "ACMEDNS01PresentRequest": "value",
            "ACMEDNS01CleanupRequest": "value",
            "ACMEDNS01CheckRequest": "expected_value",
        },
    )
    require_openapi_dns01_cleanup_stale_threshold_schema("contracts/hexdns-hexshield/v1/openapi.yaml")
    require_manager_openapi_dns01_cleanup_stale_threshold_schema("services/manager-api/openapi/openapi.yaml")
    require_openapi_hexshield_exact_text_schema("contracts/hexdns-hexshield/v1/openapi.yaml", "HexShield contract OpenAPI")
    require_openapi_hexshield_exact_text_schema("services/manager-api/openapi/openapi.yaml", "Manager OpenAPI")

    fixture_entries = candidate.get("fixture_hashes", [])
    if len(fixture_entries) < 10:
        fail("candidate must retain the HexShield and DNS-01 fixture set")
    bundle_lines: list[str] = []
    for entry in sorted(fixture_entries, key=lambda item: item["path"]):
        require_hash(entry["path"], entry["sha256"])
        rel = Path(entry["path"]).relative_to("contracts/hexdns-hexshield/v1").as_posix()
        bundle_lines.append(f"{rel} {entry['sha256']}")
    bundle = hashlib.sha256(("\n".join(bundle_lines) + "\n").encode("utf-8")).hexdigest()
    if bundle != candidate.get("fixtures_hash"):
        fail(f"fixtures_hash mismatch: expected {candidate.get('fixtures_hash')}, got {bundle}")
    fixture_paths = {entry["path"] for entry in fixture_entries}
    require_fixture_validation_coverage(fixture_paths)
    for schema_path, definition, fixtures in SCHEMA_FIXTURES:
        require_hash(schema_path, schema_hash_by_path(schema_hashes, schema_path))
        for fixture in fixtures:
            if fixture not in fixture_paths:
                fail(f"candidate fixture set is missing schema-covered fixture: {fixture}")
            require_fixture_schema(schema_path, definition, fixture)
    require_dns01_record_result_fixture_semantics()
    require_dns01_status_fixture_semantics()
    require_dns01_cleanup_stale_fixture_semantics()
    require_dns01_check_fixture_semantics()
    require_application_record_fixture_semantics()
    require_hexshield_desired_state_fixture_semantics()
    require_hexshield_authoritative_verification_fixture_semantics()

    print("HexShield integration candidate contract: OK")


if __name__ == "__main__":
    main()
