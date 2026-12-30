import { redactObject } from "../logging/redaction.js";
import { HYBRID_GROUPS, inspectOpenSslCapabilities } from "./openssl.js";

export const PQ_TLS_STATUS = Object.freeze({
  PASS: "PASS",
  WARN: "WARN",
  FAIL: "FAIL",
  NOT_VERIFIED: "NOT_VERIFIED",
});

export function inspectPqTlsPolicy(config = {}, options = {}) {
  const policy = normalizePqTlsPolicy(config);
  const findings = [];

  if (!policy.configured || policy.mode === "off") {
    return redactObject({
      pq_tls: {
        ...policy,
        runtime: null,
        negotiatedGroupEvidence: {
          required: false,
          present: false,
          group: null,
        },
        status: PQ_TLS_STATUS.PASS,
        findings,
      },
    });
  }

  const runtime = options.runtimeEvidence ??
    inspectOpenSslCapabilities({
      commandRunner: options.commandRunner,
      versionOutput: options.versionOutput,
      groupOutput: options.groupOutput,
      kemOutput: options.kemOutput,
      signatureOutput: options.signatureOutput,
      minVersion: policy.openssl.minVersion,
    });

  const negotiatedGroupEvidence = normalizeNegotiatedGroupEvidence(
    options.negotiatedGroupEvidence,
    policy.requireNegotiatedGroupEvidence,
  );

  addRuntimeFindings(policy, runtime, findings);
  addNegotiatedGroupFindings(policy, negotiatedGroupEvidence, findings);

  return redactObject({
    pq_tls: {
      ...policy,
      runtime,
      negotiatedGroupEvidence,
      status: statusFromFindings(policy, findings),
      findings,
    },
  });
}

export function normalizePqTlsPolicy(config = {}) {
  const root = config.hex_shield ?? config;
  const pq = root.pq_tls ?? {};
  const mode = normalizeMode(pq);
  const preferredGroups = Array.isArray(pq.preferred_groups)
    ? pq.preferred_groups.map((entry) => String(entry))
    : [];

  return {
    configured: Object.keys(pq).length > 0,
    enabled: pq.enabled === true || mode !== "off",
    experimental: pq.experimental === true,
    mode,
    provider: pq.provider ?? "openssl",
    minTlsVersion: pq.min_tls_version ?? root.tls_policy?.min_version ?? "TLSv1.3",
    preferredGroups,
    allowClassicalFallback: pq.allow_classical_fallback ?? mode !== "require-hybrid",
    requireRuntimeCapability: pq.require_runtime_capability === true || mode === "require-hybrid",
    requireNegotiatedGroupEvidence: pq.require_negotiated_group_evidence === true || mode === "require-hybrid",
    signatureAlgorithms: {
      allowed: Array.isArray(pq.signature_algorithms?.allowed) ? pq.signature_algorithms.allowed : [],
      mode: pq.signature_algorithms?.mode ?? "audit-only",
    },
    openssl: {
      minVersion: pq.openssl?.min_version ?? "3.5.0",
      requireDefaultProvider: pq.openssl?.require_default_provider !== false,
    },
  };
}

export function hasHybridGroup(groups = []) {
  return groups.some((entry) => HYBRID_GROUPS.some((group) => group.toLowerCase() === String(entry).toLowerCase()));
}

function addRuntimeFindings(policy, runtime, findings) {
  if (!policy.requireRuntimeCapability && policy.mode === "audit-only") {
    if (!runtime?.opensslDetected) {
      findings.push(finding("not_verified", "pq_runtime_not_verified", "OpenSSL runtime capability was not verified"));
    }
    return;
  }

  if (!runtime?.opensslDetected) {
    findings.push(finding(
      policy.mode === "require-hybrid" ? "critical" : "warning",
      "pq_openssl_not_detected",
      "OpenSSL runtime was not detected",
    ));
    return;
  }

  if (runtime.versionAtLeastMin !== true) {
    findings.push(finding(
      policy.mode === "require-hybrid" ? "critical" : "warning",
      "pq_openssl_version_not_verified",
      "OpenSSL runtime does not meet the configured PQC minimum version",
    ));
  }

  if ((policy.mode === "prefer-hybrid" || policy.mode === "require-hybrid") && runtime.supportsX25519MLKEM768 !== true) {
    findings.push(finding(
      policy.mode === "require-hybrid" ? "critical" : "warning",
      "pq_x25519mlkem768_not_verified",
      "OpenSSL runtime did not report X25519MLKEM768 support",
    ));
  }

  if (policy.signatureAlgorithms.mode === "require") {
    const required = policy.signatureAlgorithms.allowed;
    if (required.includes("ML-DSA") && runtime.supportsMlDsa !== true) {
      findings.push(finding("critical", "pq_mldsa_not_verified", "ML-DSA support was not verified"));
    }
    if (required.includes("SLH-DSA") && runtime.supportsSlhDsa !== true) {
      findings.push(finding("critical", "pq_slhdsa_not_verified", "SLH-DSA support was not verified"));
    }
  }
}

function addNegotiatedGroupFindings(policy, evidence, findings) {
  if (!evidence.required && !evidence.present) {
    return;
  }

  if (evidence.required && !evidence.present) {
    findings.push(finding(
      policy.mode === "require-hybrid" ? "critical" : "not_verified",
      "pq_negotiated_group_missing",
      "negotiated TLS group evidence is required but missing",
    ));
    return;
  }

  if (evidence.present && evidence.group && !hasHybridGroup([evidence.group])) {
    findings.push(finding(
      policy.mode === "require-hybrid" ? "critical" : "warning",
      "pq_negotiated_group_not_hybrid",
      "negotiated TLS group evidence is not a configured hybrid group",
    ));
  }
}

function normalizeNegotiatedGroupEvidence(input, required) {
  if (!input) {
    return {
      required,
      present: false,
      group: null,
    };
  }

  const group = input.group ?? input.negotiatedGroup ?? input.negotiated_group ?? null;
  return {
    required,
    present: Boolean(group),
    group,
    source: input.source ?? "operator-evidence",
  };
}

function statusFromFindings(policy, findings) {
  if (findings.some((entry) => entry.severity === "critical" || entry.severity === "error")) {
    return PQ_TLS_STATUS.FAIL;
  }

  if (findings.some((entry) => entry.severity === "warning")) {
    return PQ_TLS_STATUS.WARN;
  }

  if (findings.some((entry) => entry.severity === "not_verified")) {
    return policy.mode === "audit-only" ? PQ_TLS_STATUS.NOT_VERIFIED : PQ_TLS_STATUS.WARN;
  }

  return PQ_TLS_STATUS.PASS;
}

function normalizeMode(pq) {
  if (pq.mode === undefined || pq.mode === null) {
    return pq.enabled === true ? "audit-only" : "off";
  }

  return String(pq.mode).trim().toLowerCase();
}

function finding(severity, code, message) {
  return {
    severity,
    code,
    message,
  };
}
