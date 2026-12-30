#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { redactObject, redactSensitive } from "../internal/logging/redaction.js";

export const DEFAULT_GA_READINESS_FILE = "evidence/ga-readiness/ga-readiness.template.json";

export const REQUIRED_GATES = [
  "GA-001",
  "GA-002",
  "GA-003",
  "GA-004",
  "GA-005",
];

export const ALLOWED_GATE_STATUSES = [
  "NOT_STARTED",
  "IN_PROGRESS",
  "BLOCKED",
  "QA_PENDING",
  "QA_FULL",
];

export const HEXDNS_NETWORK_READINESS_LEVELS = Object.freeze([
  Object.freeze({
    level: "L0",
    name: "localhost",
    meaning: "developer smoke only",
  }),
  Object.freeze({
    level: "L1",
    name: "lab non-local",
    meaning: "lab network proof only",
  }),
  Object.freeze({
    level: "L2",
    name: "airgap network",
    meaning: "real non-loopback network proof",
  }),
  Object.freeze({
    level: "L3",
    name: "production secure",
    meaning: "HTTPS or mTLS internal FQDN proof",
  }),
  Object.freeze({
    level: "L4",
    name: "full E2E",
    meaning: "HexShield plus HexDNS plus step-ca DNS-01 certificate issuance proof",
  }),
]);

const NETWORK_LEVEL_ORDER = ["NONE", ...HEXDNS_NETWORK_READINESS_LEVELS.map((level) => level.level)];
const NETWORK_LEVEL_RANK = new Map(NETWORK_LEVEL_ORDER.map((level, index) => [level, index]));
const PASS_STATUSES = new Set(["PASS", "PASSED", "READY", "OK", "SUCCESS", "SUCCEEDED", "DONE", "COMPLETE"]);

const SENSITIVE_EVIDENCE_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /Authorization:\s*Bearer\s+(?!<redacted>|\[REDACTED\])/i,
  /Bearer\s+eyJ[A-Za-z0-9_-]+/,
  /\b(raw[_-]?dns01[_-]?value|raw[_-]?acme[_-]?txt|challenge[_-]?value)\b/i,
  /\b(password|private[_-]?key|token)\s*[:=]\s*(?!<redacted>|\[REDACTED\])/i,
];

export function validateGaReadinessDocument(document) {
  const issues = [];

  if (!document || typeof document !== "object" || Array.isArray(document)) {
    return {
      ok: false,
      issues: [{
        code: "ga_document_invalid",
        message: "GA readiness document must be a JSON object",
      }],
    };
  }

  if (document.kind !== "hexshield-ga-readiness") {
    issues.push({
      code: "ga_kind_invalid",
      message: "kind must be hexshield-ga-readiness",
    });
  }

  if (document.qa_status === "QA_FULL") {
    issues.push({
      code: "ga_document_qa_full_not_allowed",
      message: "document-level QA_FULL is not allowed without external QA signoff evidence",
    });
  }

  const gates = Array.isArray(document.gates) ? document.gates : [];
  if (gates.length === 0) {
    issues.push({
      code: "ga_gates_missing",
      message: "gates array is required",
    });
  }

  for (const requiredGate of REQUIRED_GATES) {
    if (!gates.some((gate) => gate.id === requiredGate)) {
      issues.push({
        code: "ga_required_gate_missing",
        message: `required gate ${requiredGate} is missing`,
      });
    }
  }

  for (const gate of gates) {
    validateGate(gate, issues);
  }

  const networkReadiness = classifyHexDnsNetworkReadiness(document);
  validateGa003NetworkReadiness(gates, networkReadiness, issues);

  const sensitiveHits = findSensitiveEvidence(document);
  issues.push(...sensitiveHits);

  return redactObject({
    ok: issues.length === 0,
    gatesChecked: gates.length,
    requiredGates: REQUIRED_GATES,
    hexDnsNetworkReadiness: networkReadiness.summary,
    issues,
  });
}

export function classifyHexDnsNetworkReadiness(document = {}) {
  const source = findHexDnsNetworkReadiness(document);
  const issues = [];
  const passedLevels = new Set();
  const explicitLevel = normalizeNetworkLevel(
    source?.current_level ??
      source?.highest_level ??
      source?.readiness_level ??
      source?.level,
  );

  if (explicitLevel !== "NONE") {
    for (const level of NETWORK_LEVEL_ORDER.slice(1, NETWORK_LEVEL_RANK.get(explicitLevel) + 1)) {
      passedLevels.add(level);
    }
  }

  for (const level of HEXDNS_NETWORK_READINESS_LEVELS) {
    if (networkLevelPassed(source, level.level)) {
      passedLevels.add(level.level);
    }
  }

  const claimedHighest = highestNetworkLevel(passedLevels);
  const cappedHighest = capNetworkLevelByEndpoint(source, claimedHighest, issues);
  const highestLevel = enforceLevelRequirements(source, document, cappedHighest, issues);
  const stepCaLiveProof = isStepCaLiveProofComplete(source, document);
  const fullE2ePassed = highestLevel === "L4" && stepCaLiveProof;

  if (claimedHighest === "L4" && !stepCaLiveProof) {
    issues.push({
      code: "ga003_l4_requires_step_ca",
      message: "L4 full E2E requires actual step-ca DNS-01 certificate issuance evidence",
    });
  }

  const verificationLevel = verificationLevelForNetworkReadiness(highestLevel, fullE2ePassed);

  return {
    source,
    passedLevels: [...passedLevels].sort(compareNetworkLevels),
    highestLevel,
    verificationLevel,
    s17dStatus: fullE2ePassed ? "QA_PENDING" : highestLevel === "NONE" || highestLevel === "L0" ? "BLOCKED" : "IN_PROGRESS",
    productionAirgapNetworkProof: isNetworkLevelAtLeast(highestLevel, "L2") ? "PASS" : "PENDING",
    productionSecureNetworkProof: isNetworkLevelAtLeast(highestLevel, "L3") ? "PASS" : "PENDING",
    fullE2eProof: fullE2ePassed ? "PASS" : "PENDING/BLOCKED",
    stepCaLiveProof: stepCaLiveProof ? "PASS" : "PENDING/BLOCKED",
    issues,
    summary: {
      highestLevel,
      verificationLevel,
      productionAirgapNetworkProof: isNetworkLevelAtLeast(highestLevel, "L2") ? "PASS" : "PENDING",
      productionSecureNetworkProof: isNetworkLevelAtLeast(highestLevel, "L3") ? "PASS" : "PENDING",
      fullE2eProof: fullE2ePassed ? "PASS" : "PENDING/BLOCKED",
      notes: summaryMessageForNetworkLevel(highestLevel, fullE2ePassed),
    },
  };
}

function validateGa003NetworkReadiness(gates, networkReadiness, issues) {
  const ga003 = gates.find((gate) => gate.id === "GA-003");
  if (!ga003) {
    return;
  }

  issues.push(...networkReadiness.issues);

  if (ga003.status === "QA_FULL" && networkReadiness.fullE2eProof !== "PASS") {
    issues.push({
      code: "ga003_qa_full_requires_l4",
      message: "GA-003 QA_FULL requires L4 full E2E HexShield + HexDNS + step-ca evidence",
      gateId: "GA-003",
      highestLevel: networkReadiness.highestLevel,
    });
  }

  if (ga003.status !== "BLOCKED" && networkReadiness.highestLevel === "L0") {
    issues.push({
      code: "ga003_l0_must_stay_blocked",
      message: "L0 localhost proof is developer smoke only; S17D must remain BLOCKED",
      gateId: "GA-003",
    });
  }
}

function validateGate(gate, issues) {
  if (!gate || typeof gate !== "object" || Array.isArray(gate)) {
    issues.push({
      code: "ga_gate_invalid",
      message: "each gate must be an object",
    });
    return;
  }

  if (!REQUIRED_GATES.includes(gate.id)) {
    issues.push({
      code: "ga_gate_id_unknown",
      message: "gate id is not part of the S17 readiness gate set",
      gateId: gate.id,
    });
  }

  if (!ALLOWED_GATE_STATUSES.includes(gate.status)) {
    issues.push({
      code: "ga_gate_status_invalid",
      message: "gate status is not allowed",
      gateId: gate.id,
      status: gate.status,
    });
  }

  if (!Array.isArray(gate.required_evidence) || gate.required_evidence.length === 0) {
    issues.push({
      code: "ga_required_evidence_missing",
      message: "gate must list required evidence",
      gateId: gate.id,
    });
  }

  if (!Array.isArray(gate.evidence_files)) {
    issues.push({
      code: "ga_evidence_files_invalid",
      message: "gate evidence_files must be an array",
      gateId: gate.id,
    });
  }

  if (gate.status === "QA_FULL") {
    const evidenceFiles = Array.isArray(gate.evidence_files) ? gate.evidence_files : [];
    if (evidenceFiles.length === 0 || !gate.qa_signoff) {
      issues.push({
        code: "ga_qa_full_without_evidence",
        message: "QA_FULL requires evidence files and qa_signoff",
        gateId: gate.id,
      });
    }
  }
}

function findHexDnsNetworkReadiness(document) {
  if (!document || typeof document !== "object") {
    return {};
  }

  const ga003 = Array.isArray(document.gates)
    ? document.gates.find((gate) => gate?.id === "GA-003")
    : undefined;

  return document.network_readiness ??
    document.networkReadiness ??
    document.hexdns?.network_readiness ??
    document.hexdns?.networkReadiness ??
    ga003?.network_readiness ??
    ga003?.networkReadiness ??
    {};
}

function normalizeNetworkLevel(value) {
  const normalized = String(value ?? "NONE").trim().toUpperCase();
  return NETWORK_LEVEL_RANK.has(normalized) ? normalized : "NONE";
}

function networkLevelPassed(source, level) {
  const entry = networkLevelEntry(source, level);
  if (typeof entry === "boolean") {
    return entry;
  }

  if (!entry || typeof entry !== "object") {
    return false;
  }

  return isPassLike(entry.status) ||
    entry.pass === true ||
    entry.passed === true ||
    entry.ready === true ||
    entry.verified === true;
}

function networkLevelEntry(source, level) {
  if (!source || typeof source !== "object") {
    return undefined;
  }

  const lower = level.toLowerCase();
  const labels = [
    level,
    lower,
    `level_${lower}`,
    `level${level.slice(1)}`,
  ];

  for (const container of [source.levels, source.proofs, source.results, source]) {
    if (!container || typeof container !== "object") {
      continue;
    }

    for (const label of labels) {
      if (Object.hasOwn(container, label)) {
        return container[label];
      }
    }
  }

  return undefined;
}

function isPassLike(value) {
  return PASS_STATUSES.has(String(value ?? "").trim().toUpperCase());
}

function highestNetworkLevel(levels) {
  let highest = "NONE";
  for (const level of levels) {
    if (compareNetworkLevels(level, highest) > 0) {
      highest = level;
    }
  }

  return highest;
}

function compareNetworkLevels(left, right) {
  return (NETWORK_LEVEL_RANK.get(left) ?? 0) - (NETWORK_LEVEL_RANK.get(right) ?? 0);
}

function isNetworkLevelAtLeast(level, minimum) {
  return compareNetworkLevels(level, minimum) >= 0;
}

function capNetworkLevelByEndpoint(source, highestLevel, issues) {
  if (!isNetworkLevelAtLeast(highestLevel, "L2")) {
    return highestLevel;
  }

  const endpoints = networkReadinessEndpoints(source);
  const hasHostDocker = endpoints.some((endpoint) => endpoint.hostname === "host.docker.internal");
  const hasLoopback = endpoints.some((endpoint) => isLoopbackHostname(endpoint.hostname));
  if (hasHostDocker || hasLoopback) {
    issues.push({
      code: "ga003_network_level_endpoint_too_weak",
      message: "127.0.0.1 and host.docker.internal cannot prove L2 or higher network readiness",
      highestClaimedLevel: highestLevel,
    });
    return hasHostDocker ? "L1" : "L0";
  }

  return highestLevel;
}

function enforceLevelRequirements(source, document, highestLevel, issues) {
  let level = highestLevel;

  if (isNetworkLevelAtLeast(level, "L2") && !hasSeparateNetworkProof(source)) {
    issues.push({
      code: "ga003_l2_requires_non_loopback_network",
      message: "L2 requires non-loopback IP or internal DNS reachable from a separate host, container, or network namespace",
      highestClaimedLevel: highestLevel,
    });
    level = lowerNetworkLevel(level, "L1");
  }

  if (isNetworkLevelAtLeast(level, "L3") && !hasSecureTransportProof(source)) {
    issues.push({
      code: "ga003_l3_requires_https_or_mtls",
      message: "L3 requires HTTPS or mTLS internal FQDN proof",
      highestClaimedLevel: highestLevel,
    });
    level = lowerNetworkLevel(level, "L2");
  }

  if (isNetworkLevelAtLeast(level, "L4") && !isStepCaLiveProofComplete(source, document)) {
    level = lowerNetworkLevel(level, "L3");
  }

  return level;
}

function lowerNetworkLevel(current, maximum) {
  return compareNetworkLevels(current, maximum) > 0 ? maximum : current;
}

function networkReadinessEndpoints(source) {
  const candidates = [];
  collectEndpointStrings(source, candidates);

  return candidates.flatMap((candidate) => {
    try {
      return [new URL(candidate)];
    } catch {
      return [];
    }
  });
}

function collectEndpointStrings(value, output) {
  if (Array.isArray(value)) {
    value.forEach((entry) => collectEndpointStrings(entry, output));
    return;
  }

  if (!value || typeof value !== "object") {
    if (typeof value === "string" && /^https?:\/\//i.test(value)) {
      output.push(value);
    }
    return;
  }

  for (const [key, entry] of Object.entries(value)) {
    if (/url|endpoint|fqdn|host/i.test(key) || typeof entry === "string") {
      collectEndpointStrings(entry, output);
    } else if (entry && typeof entry === "object") {
      collectEndpointStrings(entry, output);
    }
  }
}

function isLoopbackHostname(hostname) {
  return hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname === "::1" ||
    /^127\./.test(hostname);
}

function hasSeparateNetworkProof(source) {
  const flags = [
    "separate_host",
    "separate_container",
    "separate_network_namespace",
    "reachable_from_separate_host",
    "reachable_from_nonlocal_client",
    "non_loopback",
  ];

  if (flags.some((flag) => findBooleanFlag(source, flag))) {
    return true;
  }

  const endpoints = networkReadinessEndpoints(source);
  return endpoints.some((endpoint) =>
    endpoint.hostname &&
      endpoint.hostname !== "host.docker.internal" &&
      !isLoopbackHostname(endpoint.hostname),
  );
}

function hasSecureTransportProof(source) {
  const text = JSON.stringify(source ?? {}).toLowerCase();
  if (/\bmtls\b|\bhttps\b|client[_-]?cert/.test(text)) {
    return true;
  }

  return networkReadinessEndpoints(source).some((endpoint) => endpoint.protocol === "https:");
}

function findBooleanFlag(value, flag) {
  if (Array.isArray(value)) {
    return value.some((entry) => findBooleanFlag(entry, flag));
  }

  if (!value || typeof value !== "object") {
    return false;
  }

  return Object.entries(value).some(([key, entry]) =>
    key === flag && entry === true ||
      (entry && typeof entry === "object" && findBooleanFlag(entry, flag)),
  );
}

function isStepCaLiveProofComplete(source, document) {
  const candidates = [
    source?.step_ca,
    source?.stepCa,
    document.step_ca,
    document.stepCa,
    ...findNestedStepCaProofs(source),
  ].filter((candidate) => candidate && typeof candidate === "object");

  return candidates.some((stepCa) => {
    const status = String(stepCa.status ?? stepCa.certificate_e2e_proof ?? "").trim().toUpperCase();
    return isPassLike(status) ||
      stepCa.certificate_issued === true ||
      stepCa.issued_certificate === true ||
      stepCa.acme_certificate_issued === true;
  });
}

function findNestedStepCaProofs(value) {
  if (Array.isArray(value)) {
    return value.flatMap((entry) => findNestedStepCaProofs(entry));
  }

  if (!value || typeof value !== "object") {
    return [];
  }

  return Object.entries(value).flatMap(([key, entry]) => {
    const nested = entry && typeof entry === "object" ? findNestedStepCaProofs(entry) : [];
    return key === "step_ca" || key === "stepCa" ? [entry, ...nested] : nested;
  });
}

function verificationLevelForNetworkReadiness(highestLevel, fullE2ePassed) {
  if (fullE2ePassed) {
    return "DEV_FULL";
  }

  if (highestLevel === "NONE" || highestLevel === "L0") {
    return "BLOCKED";
  }

  return "DEV_PARTIAL";
}

function summaryMessageForNetworkLevel(highestLevel, fullE2ePassed) {
  if (fullE2ePassed) {
    return "L4 full E2E passed; QA/e2e signoff may be evaluated separately.";
  }

  if (highestLevel === "L3") {
    return "L3 production secure network proof passed; step-ca certificate E2E remains pending.";
  }

  if (highestLevel === "L2") {
    return "L2 airgap network proof passed; HTTPS/mTLS production secure proof remains pending.";
  }

  if (highestLevel === "L1") {
    return "L1 lab non-local proof is dev partial only and not production network readiness.";
  }

  if (highestLevel === "L0") {
    return "L0 localhost proof is developer smoke only; S17D remains blocked.";
  }

  return "No HexDNS network readiness proof has passed.";
}

function findSensitiveEvidence(value, path = "$") {
  if (Array.isArray(value)) {
    return value.flatMap((item, index) => findSensitiveEvidence(item, `${path}[${index}]`));
  }

  if (value && typeof value === "object") {
    return Object.entries(value).flatMap(([key, entry]) => findSensitiveEvidence(entry, `${path}.${key}`));
  }

  if (typeof value !== "string") {
    return [];
  }

  return SENSITIVE_EVIDENCE_PATTERNS
    .filter((pattern) => pattern.test(value))
    .map((pattern) => ({
      code: "ga_sensitive_evidence_detected",
      message: "GA evidence contains a secret-like value and must be redacted",
      path,
      pattern: pattern.toString(),
    }));
}

function readJson(filePath) {
  return JSON.parse(readFileSync(filePath, "utf8"));
}

function runCli() {
  const filePath = process.argv[2] ?? DEFAULT_GA_READINESS_FILE;
  let result;

  try {
    result = validateGaReadinessDocument(readJson(filePath));
  } catch (error) {
    result = {
      ok: false,
      issues: [{
        code: "ga_readiness_file_error",
        message: redactSensitive(error.message),
      }],
    };
  }

  process.stdout.write(`${JSON.stringify(redactObject(result), null, 2)}\n`);
  process.exitCode = result.ok ? 0 : 1;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli();
}
