#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";

import {
  HEXDNS_APPLICATION_RECORDS_BASE_PATH,
  HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
  HEXDNS_APPLICATION_RECORDS_REQUIRED_METHODS,
} from "../../internal/integrations/hexdns/application-records.js";
import {
  displayHexdnsPath,
  redactHexdnsMessage,
  resolveHexdnsContractRoot,
  resolveHexdnsRepoRoot,
} from "./hexdns-paths.mjs";

const requiredPaths = [
  "/api/v1/integrations/hexshield/capabilities",
  "/api/v1/integrations/hexshield/application-records",
  "/api/v1/integrations/hexshield/application-records/{changeId}",
  "/api/v1/integrations/hexshield/application-records/{changeId}/desired-state",
  "/api/v1/integrations/hexshield/application-records/{changeId}/observed-state",
  "/api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification",
  "/api/v1/integrations/hexshield/application-record-removals",
  "/api/v1/integrations/hexshield/application-records/{changeId}/tombstone",
  "/api/v1/integrations/acme-dns01/present",
  "/api/v1/integrations/acme-dns01/status/{intentId}",
  "/api/v1/integrations/acme-dns01/cleanup",
  "/api/v1/integrations/acme-dns01/cleanup-stale",
  "/api/v1/integrations/acme-dns01/check",
];

const requiredRequestFields = [
  "serviceIdentity",
  "applicationId",
  "applicationGeneration",
  "applicationOwner",
  "environment",
  "site",
  "zone",
  "fqdn",
  "recordType",
  "values",
  "gatewayClusterId",
  "approvedGatewayVIPs",
  "ttl",
  "correlationId",
  "requestExpiresAt",
  "approvalContext",
];

const resultRequiredFields = [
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
];

const checks = [];
let hexdnsRoot = null;
let contractRoot = null;
let openApiPath = null;
let capabilitiesFixturePath = null;
let requestSchemaPath = null;
let resultSchemaPath = null;

try {
  hexdnsRoot = resolveHexdnsRepoRoot(process.env.HEXDNS_REPO_ROOT);
  contractRoot = resolveHexdnsContractRoot(process.env.HEXDNS_HEXSHIELD_CONTRACT_ROOT, hexdnsRoot);
  openApiPath = `${contractRoot}/openapi.yaml`;
  capabilitiesFixturePath = `${contractRoot}/fixtures/hexshield-capabilities-response.json`;
  requestSchemaPath = `${contractRoot}/schemas/hexshield-application-record-request.schema.json`;
  resultSchemaPath = `${contractRoot}/schemas/hexshield-application-record-result.schema.json`;

  const [openApi, capabilities, requestSchema, resultSchema] = await Promise.all([
    readText(openApiPath),
    readJson(capabilitiesFixturePath),
    readJson(requestSchemaPath),
    readJson(resultSchemaPath),
  ]);

  check("contract_root_exists", existsSync(contractRoot), { contractRoot: displayHexdnsPath(contractRoot, hexdnsRoot) });
  check("openapi_declares_contract_version", openApi.includes(`contractApiVersion: ${HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION}`));
  check("capabilities_fixture_contract_version", capabilities.contractVersion === HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION, {
    observed: capabilities.contractVersion,
  });
  check("capabilities_product_hexdns", capabilities.product === "HexDNS", { observed: capabilities.product });
  check("hexshield_adapter_base_path_matches_contract", HEXDNS_APPLICATION_RECORDS_BASE_PATH === "/api/v1/integrations/hexshield", {
    adapterBasePath: HEXDNS_APPLICATION_RECORDS_BASE_PATH,
  });

  for (const path of requiredPaths) {
    check(`openapi_path:${path}`, openApi.includes(`  ${path}:`) || openApi.includes(`  ${path.replaceAll("{", "\\{").replaceAll("}", "\\}")}:`));
  }

  for (const operation of [
    ...HEXDNS_APPLICATION_RECORDS_REQUIRED_METHODS,
    "RequestApplicationRecordRemoval",
    "GetApplicationRecordTombstone",
    "RequestDNS01Present",
    "GetDNS01Status",
    "RequestDNS01Cleanup",
    "RequestDNS01CleanupStale",
    "CheckDNS01Propagation",
  ]) {
    check(`openapi_operation:${operation}`, openApi.includes(`operationId: ${operation}`));
    check(`capabilities_operation:${operation}`, capabilities.operations.includes(operation));
  }

  check("application_record_complete_rrset_required", capabilities.applicationRecord?.completeRRSetRequired === true);
  check("application_record_approved_gateway_required", capabilities.applicationRecord?.approvedGatewayVIPRequired === true);
  check("application_record_no_broad_zone_admin", capabilities.applicationRecord?.broadZoneAdministration === false);
  check("application_record_cname_approval_required", capabilities.applicationRecord?.cnameRequiresApproval === true);
  check("dns01_cleanup_preserves_sibling_txt", capabilities.dns01?.truthModel?.cleanupPreservesSiblingTXT === true);
  check("dns01_raw_txt_not_returned_in_status", capabilities.dns01?.truthModel?.rawTXTValueReturnedInStatus === false);
  check("request_accepted_not_live_proof", capabilities.truthModel?.requestAcceptedDoesNotMean?.includes("authoritative_dns_live"));

  for (const field of requiredRequestFields) {
    check(`request_schema_required:${field}`, requestSchema.required.includes(field));
    check(`request_schema_property:${field}`, Object.hasOwn(requestSchema.properties, field));
  }
  for (const field of resultRequiredFields) {
    check(`result_schema_required:${field}`, resultSchema.required.includes(field));
    check(`result_schema_property:${field}`, Object.hasOwn(resultSchema.properties, field));
  }
  check("request_schema_rejects_unknown_fields", requestSchema.additionalProperties === false);
  check("result_schema_rejects_unknown_fields", resultSchema.additionalProperties === false);
  check("request_record_types_are_safe", JSON.stringify(requestSchema.properties.recordType).includes("A") &&
    JSON.stringify(requestSchema.properties.recordType).includes("AAAA") &&
    JSON.stringify(requestSchema.properties.recordType).includes("CNAME") &&
    !JSON.stringify(requestSchema.properties.recordType).includes("TXT"));

  const failed = checks.filter((entry) => !entry.ok);
  const body = {
    ok: failed.length === 0,
    status: failed.length === 0 ? "PASS" : "FAIL",
    classification: "LOCAL_CONTRACT_COMPATIBILITY",
    hexdns_repo_root: displayHexdnsPath(hexdnsRoot, hexdnsRoot),
    contract_root: displayHexdnsPath(contractRoot, hexdnsRoot),
    openapi_path: displayHexdnsPath(openApiPath, hexdnsRoot),
    capabilities_fixture_path: displayHexdnsPath(capabilitiesFixturePath, hexdnsRoot),
    request_schema_path: displayHexdnsPath(requestSchemaPath, hexdnsRoot),
    result_schema_path: displayHexdnsPath(resultSchemaPath, hexdnsRoot),
    contract_version: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
    adapter_base_path: HEXDNS_APPLICATION_RECORDS_BASE_PATH,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    generic_record_crud_substitute_allowed: false,
    checks,
    failed_checks: failed.map((entry) => entry.name),
  };
  console.log(JSON.stringify(body, null, 2));
  process.exitCode = body.ok ? 0 : 1;
} catch (error) {
  console.log(JSON.stringify({
    ok: false,
    status: "FAIL",
    classification: "LOCAL_CONTRACT_COMPATIBILITY",
    hexdns_repo_root: hexdnsRoot ? displayHexdnsPath(hexdnsRoot, hexdnsRoot) : "UNRESOLVED_HEXDNS_ROOT",
    contract_root: contractRoot ? displayHexdnsPath(contractRoot, hexdnsRoot) : "UNRESOLVED_CONTRACT_ROOT",
    error: redactHexdnsMessage(error.message, hexdnsRoot),
    contains_live_hexdns_evidence: false,
    production_ready_claimed: false,
  }, null, 2));
  process.exitCode = 1;
}

function check(name, ok, details = {}) {
  checks.push({ name, ok: Boolean(ok), ...details });
}

async function readText(path) {
  return readFile(path, "utf8");
}

async function readJson(path) {
  return JSON.parse(await readText(path));
}
