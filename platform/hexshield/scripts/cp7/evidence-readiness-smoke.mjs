#!/usr/bin/env node
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { redactObject } from "../../internal/logging/redaction.js";
import { validateTracker } from "../tracker/validate.mjs";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const manifestDir = resolve(repoRoot, "evidence/features");

const REQUIRED_MANIFEST_FLAGS = [
  "contains_fixture_evidence",
  "contains_live_hexdns_evidence",
  "contains_runtime_envoy_evidence",
  "contains_black_box_qa",
  "contains_human_qa_signoff",
  "contains_manual_dns_verification",
  "contains_human_uat_signoff",
  "contains_production_hardware_custody_evidence",
  "production_gate_eligible",
];

const tracker = validateTracker();
const manifests = loadFeatureManifests();
const missingFlagManifests = manifests.filter((manifest) => manifest.missing_flags.length > 0);
const liveHexDnsManifests = manifests.filter((manifest) => manifest.contains_live_hexdns_evidence === true);
const humanSignoffManifests = manifests.filter((manifest) => manifest.contains_human_qa_signoff === true);
const manualDnsManifests = manifests.filter((manifest) => manifest.contains_manual_dns_verification === true);
const humanUatManifests = manifests.filter((manifest) => manifest.contains_human_uat_signoff === true);
const productionCustodyManifests = manifests.filter((manifest) => manifest.contains_production_hardware_custody_evidence === true);
const productionGateManifests = manifests.filter((manifest) => manifest.production_gate_eligible === true);
const productionReadyClaims = manifests.filter((manifest) => manifest.evidence_safety?.production_readiness_claimed === true);

const localOk = tracker.ok &&
  missingFlagManifests.length === 0 &&
  productionReadyClaims.length === 0 &&
  manualDnsManifests.length > 0 &&
  humanUatManifests.length === 0 &&
  productionCustodyManifests.length === 0;

console.log(JSON.stringify(redactObject({
  ok: localOk,
  classification: localOk ? "IMPLEMENTED_AND_DEV_VERIFIED" : "IMPLEMENTED_NOT_DEV_VERIFIED",
  qa_status: "QA_PENDING",
  qa_full_claimed: false,
  production_ready_claimed: false,
  contains_automated_qa_evidence: true,
  contains_live_hexdns_evidence: liveHexDnsManifests.length > 0,
  contains_human_qa_signoff: humanSignoffManifests.length > 0,
  contains_manual_dns_verification: manualDnsManifests.length > 0,
  contains_human_uat_signoff: humanUatManifests.length > 0,
  contains_production_hardware_custody_evidence: productionCustodyManifests.length > 0,
  manifest_count: manifests.length,
  production_gate_eligible_manifest_count: productionGateManifests.length,
  gates: [
    {
      id: "tracker_schema_and_mirrors",
      status: tracker.ok ? "PASSED" : "FAILED",
      rows: tracker.rows,
      issues: tracker.issues,
    },
    {
      id: "feature_manifest_evidence_flags",
      status: missingFlagManifests.length === 0 ? "PASSED" : "FAILED",
      missing_manifest_count: missingFlagManifests.length,
      required_flags: REQUIRED_MANIFEST_FLAGS,
    },
    {
      id: "manual_dns_evidence_boundary",
      status: manualDnsManifests.length > 0 ? "PASSED" : "FAILED",
      manifest_count: manualDnsManifests.length,
      reason: "At least one manifest must explicitly identify manual DNS verification evidence when manual mode exists.",
    },
    {
      id: "human_uat_and_custody_boundary",
      status: humanUatManifests.length === 0 && productionCustodyManifests.length === 0 ? "PASSED" : "FAILED",
      human_uat_manifest_count: humanUatManifests.length,
      production_custody_manifest_count: productionCustodyManifests.length,
      reason: "Human UAT and production hardware custody remain external gates in this repository state.",
    },
    {
      id: "production_ready_claim_guard",
      status: productionReadyClaims.length === 0 ? "PASSED" : "FAILED",
      violating_manifest_count: productionReadyClaims.length,
    },
  ],
  external_gates: [
    {
      id: "live_hexdns",
      status: "BLOCKED_EXTERNAL",
      reason: liveHexDnsManifests.length > 0
        ? "Bounded local live HexDNS lab evidence is present, but production HexDNS, full activation, independent QA, UAT, and release approval are not present in this repository state."
        : "Live HexDNS endpoint, scoped credentials, trust material, safe live test domain, gateway target, Agent DNS-01 publication proof, and executed live evidence are not present in this repository state.",
      prepared_commands: [
        "npm run qa:hexdns:contract",
        "npm run qa:hexdns:dns01-live",
        "npm run qa:hexdns:application-record-live",
        "npm run qa:hexdns:authoritative-live",
        "npm run qa:hexdns:cleanup-live",
        "npm run qa:hexdns:full",
      ],
    },
    {
      id: "production_key_custody",
      status: "BLOCKED_EXTERNAL",
      reason: "Production HSM/TPM/PKCS#11/external-secret-store custody validation requires site-approved provider access and signoff.",
    },
  ],
  human_gates: [
    {
      id: "independent_qa",
      status: "QA_SIGNOFF_PENDING",
      reason: "Independent QA signoff has not been supplied.",
    },
    {
      id: "uat",
      status: "QA_SIGNOFF_PENDING",
      reason: "UAT signoff has not been supplied.",
    },
  ],
  limitations: [
    "This is local evidence-readiness validation; bounded local live HexDNS lab evidence is not production HexDNS proof, human QA/UAT signoff, production key-custody approval, release approval, or production readiness.",
    "A blocked external or human gate is reported explicitly and is not converted into a passed gate.",
  ],
}), null, 2));
process.exitCode = localOk ? 0 : 1;

function loadFeatureManifests() {
  return readdirSync(manifestDir)
    .filter((fileName) => fileName.endsWith(".json"))
    .sort()
    .map((fileName) => {
      const manifest = JSON.parse(readFileSync(resolve(manifestDir, fileName), "utf8"));
      return {
        file: `evidence/features/${fileName}`,
        row_id: manifest.row_id,
        qa_status: manifest.qa_status,
        contains_live_hexdns_evidence: manifest.contains_live_hexdns_evidence === true,
        contains_human_qa_signoff: manifest.contains_human_qa_signoff === true,
        contains_manual_dns_verification: manifest.contains_manual_dns_verification === true,
        contains_human_uat_signoff: manifest.contains_human_uat_signoff === true,
        contains_production_hardware_custody_evidence: manifest.contains_production_hardware_custody_evidence === true,
        production_gate_eligible: manifest.production_gate_eligible === true,
        evidence_safety: manifest.evidence_safety ?? {},
        missing_flags: REQUIRED_MANIFEST_FLAGS.filter((flag) => typeof manifest[flag] !== "boolean"),
      };
    });
}
