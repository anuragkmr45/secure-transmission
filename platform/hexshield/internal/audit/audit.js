import { connect as connectTls } from "node:tls";
import { readFileSync, statSync } from "node:fs";
import { basename } from "node:path";

import { validateConfigFile } from "../config/loader.js";
import { REDACTED, redactObject, redactSensitive } from "../logging/redaction.js";
import {
  createTransportConfigFromHexShield,
  validateTransportConfig,
} from "../transport/transport.js";
import { verifyOfflineBundle } from "../packaging/offline.js";
import { inspectOsHwrng } from "../entropy/index.js";
import { inspectPqTlsPolicy, readPqEvidenceFile } from "../pqc/index.js";
import {
  DEFAULT_MAX_AUDIT_EXPORT_EVENTS,
  createAuditEventCheckpoint,
  loadAuditEventCheckpoint,
  loadAuditEventExport,
  verifyAuditEventCheckpoint,
} from "./checkpoint.js";

export const AUDIT_MODE = "hexshield-security-audit";
export const AUDIT_SCHEMA_VERSION = 1;
export const DEFAULT_AUDIT_FAIL_ON = "critical";

const SEVERITY_ORDER = Object.freeze({
  info: 0,
  warning: 1,
  error: 2,
  critical: 3,
});
const CRITICAL_CONFIG_CODES = new Set([
  "production_http_forbidden",
  "http_url_forbidden",
  "legacy_tls_forbidden",
  "unsafe_tls12_fallback",
  "tls12_exception_required",
  "insecure_skip_verify_forbidden",
  "reject_unauthorized_false",
  "verification_disabled",
  "postgres_sslmode_forbidden",
  "server_name_verification_disabled",
  "mtls_required",
  "client_auth_required",
  "mtls_client_certificate_required",
  "mtls_verification_disabled",
  "step_ca_http_forbidden",
  "step_ca_tls_verification_disabled",
  "step_ca_inline_secret_forbidden",
  "pq_governance_required",
]);
const GENERATED_SCAN_RULES = Object.freeze([
  {
    code: "generated_private_key_material",
    severity: "critical",
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    message: "generated file contains private-key material",
  },
  {
    code: "generated_authorization_token",
    severity: "critical",
    pattern: /Authorization:\s*Bearer\s+(?!\[REDACTED\]|<redacted>)/i,
    message: "generated file contains an unredacted Authorization bearer token",
  },
  {
    code: "generated_jwt_token",
    severity: "critical",
    pattern: /\bBearer\s+eyJ[A-Za-z0-9_-]+/i,
    message: "generated file contains an unredacted JWT-like bearer token",
  },
  {
    code: "generated_raw_dns01_value",
    severity: "critical",
    pattern: new RegExp([
      "raw-acme-" + "dns01-value",
      "dry-run-" + "dns01-txt-value",
      "dry-run-" + "challenge-token",
    ].join("|"), "i"),
    message: "generated file contains raw ACME DNS-01 challenge material",
  },
  {
    code: "generated_insecure_skip_verify",
    severity: "critical",
    pattern: /insecureSkipVerify\s*[:=]\s*true/i,
    message: "generated file disables TLS verification with insecureSkipVerify",
  },
  {
    code: "generated_reject_unauthorized_false",
    severity: "critical",
    pattern: /rejectUnauthorized\s*[:=]\s*false/i,
    message: "generated file disables TLS verification with rejectUnauthorized=false",
  },
  {
    code: "generated_sslmode_disable",
    severity: "critical",
    pattern: /sslmode\s*[:=]\s*(disable|allow|prefer)|sslmode=(disable|allow|prefer)/i,
    message: "generated file weakens PostgreSQL TLS verification",
  },
  {
    code: "generated_legacy_tls",
    severity: "critical",
    pattern: /TLSv?1[._ -]?0|TLSv?1[._ -]?1|SSLv2|SSLv3/i,
    message: "generated file references a forbidden legacy TLS version",
  },
  {
    code: "generated_direct_dns_backend",
    severity: "critical",
    pattern: /powerdns|hexdns postgres|zone-file write|zone file write/i,
    message: "generated file references direct DNS backend access",
  },
  {
    code: "generated_default_application_backend",
    severity: "critical",
    pattern: /\bdefault_backend\s+\S+/i,
    message: "generated file defines a default application backend",
  },
  {
    code: "generated_wildcard_application_route",
    severity: "critical",
    pattern: /domains:\s*(?:\[\s*["']?\*["']?\s*\]|\n\s*-\s*["']?\*["']?)/i,
    message: "generated file defines a wildcard application route",
  },
  {
    code: "generated_default_envoy_filter_chain",
    severity: "critical",
    pattern: /filter_chains:\s*\n\s*-\s+transport_socket:/i,
    message: "generated file defines an Envoy default application filter chain",
  },
  {
    code: "generated_failure_mode_allow",
    severity: "critical",
    pattern: /failure_mode_allow\s*:\s*true/i,
    message: "generated file allows fail-open authorization behavior",
  },
]);

export class SecurityAuditError extends Error {
  constructor({ code = "security_audit_error", message = "security audit failed", details = {} } = {}) {
    super(redactSensitive(message));
    this.name = "SecurityAuditError";
    this.code = code;
    this.details = redactObject(details);
  }

  toJSON() {
    return redactObject({
      name: this.name,
      code: this.code,
      message: this.message,
      details: this.details,
    });
  }
}

export async function runSecurityAudit(input = {}) {
  const context = normalizeAuditContext(input);
  const findings = [];
  const checks = {
    config: null,
    entropy: null,
    pqTls: null,
    generatedFiles: [],
    runtimeTargets: [],
    supplyChain: null,
    auditEvidence: null,
  };
  let config = null;

  if (context.configPath) {
    const configAudit = auditConfig(context.configPath, context.environment, findings);
    checks.config = configAudit.check;
    config = configAudit.config;
  } else {
    addFinding(findings, {
      severity: "warning",
      code: "audit_config_missing",
      message: "no HexShield config was provided for audit",
      subject: "config",
      remediation: "Pass --config <path> so the audit can evaluate production TLS and mTLS policy.",
    });
  }

  checks.entropy = auditEntropyEvidence(context, config, findings);
  checks.pqTls = auditPqTlsEvidence(context, config, findings);
  checks.generatedFiles = context.generatedFiles.map((filePath) => auditGeneratedFile(filePath, config, findings));
  checks.runtimeTargets = await auditRuntimeTargets(context.runtimeTargets, config, findings);
  checks.supplyChain = auditSupplyChain(context, findings);
  checks.auditEvidence = auditEventCheckpointEvidence(context, findings);

  const summary = summarizeFindings(findings);
  const gate = evaluateCiGate(findings, context.failOn);

  return redactObject({
    ok: gate.ok,
    schemaVersion: AUDIT_SCHEMA_VERSION,
    mode: AUDIT_MODE,
    generatedAt: context.generatedAt,
    status: gate.ok ? "PASS" : "FAIL",
    ciGate: gate,
    summary,
    findings,
    checks,
    security: {
      rawSecretsPrinted: false,
      rawDns01ValuesPrinted: false,
      privateKeysPrinted: false,
      evidenceRedacted: true,
      directPowerDnsAccess: false,
      directHexDnsPostgresAccess: false,
      zoneFileWrites: false,
      rawRandomBytesRead: false,
      rawRandomBytesLogged: false,
      seedInConfig: false,
      hexShieldGeneratedKeys: false,
      liveRuntimeProbeDefault: "disabled",
    },
    qaStatus: "QA_PENDING",
  });
}

export function auditEntropyEvidence(context, config, findings = []) {
  if (!config?.entropy && !context.entropyEvidenceDir) {
    return null;
  }

  if (!config) {
    addFinding(findings, {
      severity: "warning",
      code: "entropy_config_missing",
      message: "entropy evidence was requested without a valid HexShield config",
      subject: "entropy",
      remediation: "Pass a valid --config with hex_shield.entropy so evidence can be evaluated against policy.",
    });
    return null;
  }

  const result = inspectOsHwrng(config, {
    evidenceDir: context.entropyEvidenceDir,
    hwrngDevicePath: context.entropyHwrngDevicePath,
    sysfsRoot: context.entropySysfsRoot,
  });
  const entropy = result.entropy;

  for (const finding of entropy.findings) {
    addFinding(findings, {
      severity: auditSeverityFromEvidenceFinding(finding, config),
      code: finding.code,
      message: finding.message,
      subject: finding.path ?? "entropy",
      remediation: remediationForEntropyFinding(finding.code),
      details: finding.details,
    });
  }

  if (entropy.findings.length === 0) {
    addFinding(findings, {
      severity: "info",
      code: "entropy_evidence_checked",
      message: "entropy OS-HWRNG evidence passed configured policy",
      subject: "entropy",
    });
  }

  return entropy;
}

export function auditPqTlsEvidence(context, config, findings = []) {
  if (!config?.pq_tls) {
    return null;
  }

  const runtimeEvidence = readRuntimeEvidence(context.pqRuntimeEvidenceFile);
  const negotiatedGroupEvidence = readPqEvidenceFile(context.pqNegotiatedGroupEvidenceFile);
  const result = inspectPqTlsPolicy(config, {
    runtimeEvidence,
    negotiatedGroupEvidence,
  });
  const pqTls = result.pq_tls;

  for (const finding of pqTls.findings) {
    addFinding(findings, {
      severity: auditSeverityFromPqFinding(finding, pqTls),
      code: finding.code,
      message: finding.message,
      subject: "pq_tls",
      remediation: remediationForPqFinding(finding.code),
    });
  }

  if (pqTls.findings.length === 0) {
    addFinding(findings, {
      severity: "info",
      code: "pq_tls_evidence_checked",
      message: "PQC TLS policy evidence passed configured checks",
      subject: "pq_tls",
    });
  }

  return pqTls;
}

export function auditConfig(configPath, environment, findings = []) {
  const validation = validateConfigFile(configPath, { environment });
  const check = {
    path: configPath,
    valid: validation.valid,
    source: validation.source,
    environment: validation.config?.environment ?? environment ?? null,
    profile: validation.config?.profile ?? null,
    issueCount: validation.issues.length,
  };

  if (!validation.valid) {
    for (const issue of validation.issues) {
      addFinding(findings, {
        severity: severityForConfigIssue(issue),
        code: `config_${issue.code}`,
        message: issue.message,
        subject: issue.path,
        remediation: remediationForConfigIssue(issue.code),
      });
    }

    return { check, config: null };
  }

  const transport = validateTransportFromConfig(validation.config, findings);
  check.policy = validation.policy;
  check.transport = transport;

  addFinding(findings, {
    severity: "info",
    code: "config_valid",
    message: "HexShield config passed schema and policy validation",
    subject: configPath,
  });

  return { check, config: validation.config };
}

export function auditGeneratedFile(filePath, config, findings = []) {
  let text;
  try {
    text = readFileSync(filePath, "utf8");
  } catch (error) {
    addFinding(findings, {
      severity: "error",
      code: "generated_file_read_failed",
      message: "generated file could not be read",
      subject: basename(String(filePath)),
      remediation: "Check the generated-file path and rerun the audit.",
      details: { error: error.message },
    });
    return {
      path: filePath,
      ok: false,
      issues: 1,
    };
  }

  const fileFindingsBefore = findings.length;
  for (const rule of GENERATED_SCAN_RULES) {
    if (rule.pattern.test(text)) {
      addFinding(findings, {
        severity: rule.severity,
        code: rule.code,
        message: rule.message,
        subject: filePath,
        remediation: remediationForGeneratedRule(rule.code),
      });
    }
  }

  if (config?.environment === "prod" || config?.environment === "stage") {
    const httpMatches = [...text.matchAll(/\bhttp:\/\/[^\s"'<>]+/gi)];
    for (const match of httpMatches) {
      addFinding(findings, {
        severity: "critical",
        code: "generated_production_http",
        message: "generated file contains a plaintext HTTP URL for a production-like config",
        subject: filePath,
        remediation: "Use HTTPS or mTLS for production traffic. Plain HTTP is allowed only in explicit dev/lab profile.",
        details: {
          url: redactSensitive(match[0]),
        },
      });
    }
  }

  if (/Generated by HexShield S11 proxy renderer/.test(text) && config) {
    auditProxyRendererText(filePath, text, config, findings);
  }

  return {
    path: filePath,
    bytes: Buffer.byteLength(text),
    ok: findings.length === fileFindingsBefore,
    issues: findings.length - fileFindingsBefore,
    redactedEvidence: true,
  };
}

export async function auditRuntimeTargets(targets = [], config = null, findings = []) {
  const results = [];
  for (const target of targets) {
    results.push(await auditRuntimeTarget(target, config, findings));
  }

  if (targets.length === 0) {
    addFinding(findings, {
      severity: "info",
      code: "runtime_targets_not_provided",
      message: "no runtime TLS target was provided for endpoint audit",
      subject: "runtime",
      remediation: "Pass --runtime-url for static runtime policy checks. Use --live-runtime-probe only for approved endpoints.",
    });
  }

  return results;
}

export async function auditRuntimeTarget(target, config, findings = []) {
  const normalized = normalizeRuntimeTarget(target);
  const result = {
    url: normalized.urlText,
    liveProbeRequested: normalized.liveProbe,
    liveProbeAttempted: false,
    ok: true,
    tls: null,
  };

  let url;
  try {
    url = new URL(normalized.urlText);
  } catch {
    addFinding(findings, {
      severity: "critical",
      code: "runtime_url_invalid",
      message: "runtime URL must be absolute",
      subject: "runtime",
      remediation: "Use an absolute https:// runtime URL.",
    });
    result.ok = false;
    return result;
  }

  if (url.protocol !== "https:") {
    const severity = productionLike(config) ? "critical" : "warning";
    addFinding(findings, {
      severity,
      code: "runtime_plain_http",
      message: "runtime target uses plaintext HTTP",
      subject: normalized.urlText,
      remediation: "Use HTTPS or mTLS for runtime traffic. Plain HTTP is allowed only in explicit dev/lab profile.",
    });
    result.ok = false;
    return result;
  }

  if (!normalized.liveProbe) {
    addFinding(findings, {
      severity: "info",
      code: "runtime_live_probe_not_requested",
      message: "runtime target passed static HTTPS policy; live TLS handshake was not requested",
      subject: runtimeSubject(url),
      remediation: "Use --live-runtime-probe for an approved endpoint when live network probing is in scope.",
    });
    return result;
  }

  if (!isLocalRuntimeHost(url.hostname) && normalized.allowNonLocal !== true) {
    addFinding(findings, {
      severity: "error",
      code: "runtime_live_probe_nonlocal_blocked",
      message: "live runtime probe is restricted to loopback unless explicitly allowed",
      subject: runtimeSubject(url),
      remediation: "Use loopback for dev verification or pass --allow-nonlocal-runtime-probe only for approved internal endpoints.",
    });
    result.ok = false;
    return result;
  }

  result.liveProbeAttempted = true;
  const probe = await probeTlsEndpoint(url, normalized);
  result.tls = probe.tls;
  if (!probe.ok) {
    addFinding(findings, {
      severity: "error",
      code: "runtime_tls_probe_failed",
      message: "runtime TLS probe failed",
      subject: runtimeSubject(url),
      remediation: "Check endpoint reachability, trust bundle, SNI, and certificate validity.",
      details: probe.error,
    });
    result.ok = false;
    return result;
  }

  if (productionLike(config) && probe.tls.protocol !== "TLSv1.3") {
    addFinding(findings, {
      severity: "critical",
      code: "runtime_tls13_required",
      message: "production-like runtime target did not negotiate TLS 1.3",
      subject: runtimeSubject(url),
      remediation: "Configure the endpoint to require TLS 1.3 for production traffic.",
      details: { protocol: probe.tls.protocol },
    });
    result.ok = false;
  }

  if (probe.tls.authorized !== true) {
    addFinding(findings, {
      severity: "critical",
      code: "runtime_certificate_untrusted",
      message: "runtime certificate was not trusted by the configured trust material",
      subject: runtimeSubject(url),
      remediation: "Provide the correct CA bundle and keep server identity verification enabled.",
      details: { authorizationError: probe.tls.authorizationError },
    });
    result.ok = false;
  }

  return result;
}

export function auditSupplyChain(context, findings = []) {
  const checks = {
    packageJson: false,
    secretScanScript: false,
    testScript: false,
    lintScript: false,
    buildScript: false,
    offlineBundle: null,
  };

  let packageJson;
  try {
    packageJson = JSON.parse(readFileSync("package.json", "utf8"));
    checks.packageJson = true;
  } catch (error) {
    addFinding(findings, {
      severity: "error",
      code: "supply_package_json_unreadable",
      message: "package.json could not be read",
      subject: "package.json",
      remediation: "Keep package metadata available for audit and release checks.",
      details: { error: error.message },
    });
    return checks;
  }

  checks.secretScanScript = Boolean(packageJson.scripts?.["secret-scan"]);
  checks.testScript = Boolean(packageJson.scripts?.test);
  checks.lintScript = Boolean(packageJson.scripts?.lint);
  checks.buildScript = Boolean(packageJson.scripts?.build);

  for (const [key, ok] of Object.entries({
    secretScanScript: checks.secretScanScript,
    testScript: checks.testScript,
    lintScript: checks.lintScript,
    buildScript: checks.buildScript,
  })) {
    if (!ok) {
      addFinding(findings, {
        severity: "error",
        code: `supply_${key}_missing`,
        message: `package.json is missing required ${key} evidence command`,
        subject: "package.json",
        remediation: "Add the required npm script so CI can reproduce audit evidence.",
      });
    }
  }

  if (context.bundleDir) {
    const verification = verifyOfflineBundle({ bundleDir: context.bundleDir, now: context.generatedAt });
    checks.offlineBundle = {
      checked: true,
      ok: verification.ok,
      artifactCount: verification.summary.artifactCount,
      externalNetworkRequired: verification.security.externalNetworkRequired,
      issues: verification.issues,
    };

    if (!verification.ok) {
      addFinding(findings, {
        severity: "critical",
        code: "supply_offline_bundle_invalid",
        message: "offline bundle verification failed",
        subject: context.bundleDir,
        remediation: "Regenerate the offline bundle and verify SHA-256 checksums before release.",
        details: { issues: verification.issues },
      });
    }
  } else {
    addFinding(findings, {
      severity: "info",
      code: "supply_offline_bundle_not_provided",
      message: "offline bundle verification was not requested",
      subject: "supply-chain",
      remediation: "Pass --bundle-dir to include offline bundle verification in release audit evidence.",
    });
  }

  return checks;
}

export function auditEventCheckpointEvidence(context, findings = []) {
  if (!context.auditEventsFile) {
    addFinding(findings, {
      severity: "info",
      code: "audit_events_export_not_provided",
      message: "audit event export checkpoint verification was not requested",
      subject: "audit-events",
      remediation: "Pass --audit-events-file and --audit-checkpoint-file to verify tamper-evident audit history evidence.",
    });
    return null;
  }

  try {
    const exportDocument = loadAuditEventExport(context.auditEventsFile);
    const checkpoint = createAuditEventCheckpoint({
      exportDocument,
      generatedAt: context.generatedAt,
      previousDigest: context.auditPreviousDigest,
      maxEvents: context.auditMaxEvents,
    });
    const result = {
      checked: true,
      ok: true,
      event_count: checkpoint.event_count,
      source_counts: checkpoint.source_counts,
      first_created_at: checkpoint.first_created_at,
      last_created_at: checkpoint.last_created_at,
      chain_digest: checkpoint.chain_digest,
      checkpoint,
      verification: null,
      raw_event_details_included: false,
      bounded_event_limit: context.auditMaxEvents,
    };

    if (context.auditCheckpointFile) {
      const expectedCheckpoint = loadAuditEventCheckpoint(context.auditCheckpointFile);
      result.verification = verifyAuditEventCheckpoint({
        exportDocument,
        checkpoint: expectedCheckpoint,
        maxEvents: context.auditMaxEvents,
      });
      result.ok = result.verification.ok;
      if (!result.verification.ok) {
        addFinding(findings, {
          severity: "critical",
          code: "audit_checkpoint_mismatch",
          message: "audit event export does not match the supplied tamper-evident checkpoint",
          subject: "audit-events",
          remediation: "Investigate audit table mutation, truncation, reorder, or wrong checkpoint input before accepting the evidence.",
          details: {
            mismatch_fields: result.verification.mismatch_fields,
            reason: result.verification.reason,
          },
        });
      } else {
        addFinding(findings, {
          severity: "info",
          code: "audit_checkpoint_verified",
          message: "audit event export matched the supplied tamper-evident checkpoint",
          subject: "audit-events",
        });
      }
    } else {
      addFinding(findings, {
        severity: "warning",
        code: "audit_checkpoint_reference_missing",
        message: "audit event export checkpoint was generated but not compared with a supplied checkpoint",
        subject: "audit-events",
        remediation: "Store the checkpoint separately and pass --audit-checkpoint-file on later audits to detect mutation.",
      });
    }

    return redactObject(result);
  } catch (error) {
    addFinding(findings, {
      severity: "critical",
      code: error.code ?? "audit_checkpoint_invalid",
      message: error.message ?? "audit checkpoint evidence is invalid",
      subject: "audit-events",
      remediation: "Provide a bounded ordered JSON export of audit_events and bff_session_events and rerun the audit.",
      details: error.details,
    });
    return {
      checked: true,
      ok: false,
      error_code: error.code ?? "audit_checkpoint_invalid",
      raw_event_details_included: false,
      bounded_event_limit: context.auditMaxEvents,
    };
  }
}

function validateTransportFromConfig(config, findings) {
  const transportConfig = createTransportConfigFromHexShield(config);
  const validation = validateTransportConfig(transportConfig);
  if (!validation.valid) {
    for (const issue of validation.issues) {
      addFinding(findings, {
        severity: severityForConfigIssue(issue),
        code: `transport_${issue.code}`,
        message: issue.message,
        subject: issue.path,
        remediation: remediationForConfigIssue(issue.code),
      });
    }
  }

  return {
    valid: validation.valid,
    issueCount: validation.issues.length,
    endpointConfigured: Boolean(transportConfig.endpointUrl),
  };
}

function auditProxyRendererText(filePath, text, config, findings) {
  if ((config.environment === "prod" || config.environment === "stage") && !/TLSv1_3|TLSv1\.3/.test(text)) {
    addFinding(findings, {
      severity: "critical",
      code: "generated_proxy_tls13_missing",
      message: "production proxy config does not visibly require TLS 1.3",
      subject: filePath,
      remediation: "Regenerate proxy config from a production TLS 1.3 policy.",
    });
  }

  if (config.profile?.includes("mtls") && !/require_client_certificate:\s*true|ssl_verify_client\s+on|verify required/i.test(text)) {
    addFinding(findings, {
      severity: "critical",
      code: "generated_proxy_client_auth_missing",
      message: "mTLS profile proxy config does not visibly require client certificate validation",
      subject: filePath,
      remediation: "Regenerate proxy config from an mTLS profile and enable client certificate validation.",
    });
  }
}

function normalizeAuditContext(input) {
  return {
    configPath: input.configPath,
    environment: input.environment,
    generatedFiles: Array.isArray(input.generatedFiles) ? input.generatedFiles : [],
    runtimeTargets: Array.isArray(input.runtimeTargets) ? input.runtimeTargets : [],
    bundleDir: input.bundleDir,
    entropyEvidenceDir: input.entropyEvidenceDir,
    entropyHwrngDevicePath: input.entropyHwrngDevicePath,
    entropySysfsRoot: input.entropySysfsRoot,
    pqRuntimeEvidenceFile: input.pqRuntimeEvidenceFile,
    pqNegotiatedGroupEvidenceFile: input.pqNegotiatedGroupEvidenceFile,
    auditEventsFile: input.auditEventsFile,
    auditCheckpointFile: input.auditCheckpointFile,
    auditPreviousDigest: input.auditPreviousDigest ?? null,
    auditMaxEvents: Number(input.auditMaxEvents ?? DEFAULT_MAX_AUDIT_EXPORT_EVENTS),
    failOn: normalizeFailOn(input.failOn ?? DEFAULT_AUDIT_FAIL_ON),
    generatedAt: normalizeDate(input.generatedAt ?? input.now ?? new Date()).toISOString(),
  };
}

function normalizeRuntimeTarget(target) {
  if (typeof target === "string") {
    return {
      urlText: target,
      liveProbe: false,
      allowNonLocal: false,
    };
  }

  return {
    urlText: String(target.url ?? ""),
    caFile: target.caFile,
    serverName: target.serverName,
    timeoutMs: Number(target.timeoutMs ?? 5000),
    liveProbe: target.liveProbe === true,
    allowNonLocal: target.allowNonLocal === true,
  };
}

function normalizeFailOn(input) {
  const failOn = String(input).trim().toLowerCase();
  if (!Object.hasOwn(SEVERITY_ORDER, failOn)) {
    throw new SecurityAuditError({
      code: "audit_fail_on_invalid",
      message: "audit fail-on must be one of info, warning, error, critical",
      details: { failOn },
    });
  }

  return failOn;
}

function normalizeDate(input) {
  const parsed = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(parsed.getTime())) {
    throw new SecurityAuditError({
      code: "audit_date_invalid",
      message: "audit timestamp is invalid",
    });
  }

  return parsed;
}

function addFinding(findings, finding) {
  findings.push(redactObject({
    severity: finding.severity,
    code: finding.code,
    message: finding.message,
    subject: finding.subject,
    remediation: finding.remediation,
    details: finding.details,
  }));
}

function summarizeFindings(findings) {
  const counts = {
    critical: 0,
    error: 0,
    warning: 0,
    info: 0,
  };

  for (const finding of findings) {
    counts[finding.severity] += 1;
  }

  return {
    findingsTotal: findings.length,
    ...counts,
  };
}

function evaluateCiGate(findings, failOn) {
  const threshold = SEVERITY_ORDER[failOn];
  const failed = findings.some((finding) => SEVERITY_ORDER[finding.severity] >= threshold);
  return {
    ok: !failed,
    failed,
    failOn,
  };
}

function severityForConfigIssue(issue) {
  return CRITICAL_CONFIG_CODES.has(issue.code) ? "critical" : "error";
}

function remediationForConfigIssue(code) {
  if (/http/.test(code)) {
    return "Use HTTPS or mTLS for production traffic. Plain HTTP is allowed only in explicit dev/lab profile.";
  }

  if (/tls|ssl|verify|unauthorized|skip/.test(code)) {
    return "Use TLS 1.3, keep verification enabled, and remove unsafe TLS bypasses.";
  }

  if (/mtls|client_auth/.test(code)) {
    return "Enable mTLS and require client certificate authentication for the selected profile.";
  }

  if (/ca|step/.test(code)) {
    return "Use HTTPS private ACME and trusted CA bundle references without inline secret material.";
  }

  return "Fix the HexShield config and rerun `hexshield audit`.";
}

function remediationForGeneratedRule(code) {
  if (/private_key|authorization|token|dns01/.test(code)) {
    return "Regenerate the file without embedding secrets, tokens, private keys, or raw DNS-01 challenge values.";
  }

  if (/tls|sslmode|verify|http/.test(code)) {
    return "Regenerate the file from a production-safe HexShield policy.";
  }

  if (/backend|route|filter_chain|failure_mode/.test(code)) {
    return "Regenerate the proxy or policy config with exact SNI/Host routing, no default application route, and fail-closed policy behavior.";
  }

  return "Remove direct DNS backend access and use the HexDNS Manager API adapter contract only.";
}

function remediationForEntropyFinding(code) {
  if (/seed|raw|material/.test(code)) {
    return "Remove raw seed, entropy, random-byte, QRNG token, or key material from config/evidence.";
  }

  if (/rngd/.test(code)) {
    return "Provide redacted rngd/rng-tools evidence showing the service is active.";
  }

  if (/vendor/.test(code)) {
    return "Provide redacted vendor QRNG health evidence before making production claims.";
  }

  if (/keygen/.test(code)) {
    return "Provide external key-generation runtime evidence; HexShield must not generate keys.";
  }

  return "Provide redacted OS-HWRNG evidence and rerun the audit.";
}

function remediationForPqFinding(code) {
  if (/openssl|runtime|x25519|mldsa|slhdsa/.test(code)) {
    return "Provide OpenSSL 3.5-compatible runtime capability evidence or relax policy to audit-only.";
  }

  if (/negotiated/.test(code)) {
    return "Provide redacted live TLS negotiated-group evidence from the actual runtime endpoint.";
  }

  return "Fix PQC TLS policy or provide explicit runtime evidence before claiming support.";
}

function auditSeverityFromEvidenceFinding(finding, config) {
  if (finding.severity === "critical") {
    return "critical";
  }

  if (finding.severity === "error") {
    return productionLike(config) ? "critical" : "error";
  }

  if (finding.severity === "not_verified") {
    return productionLike(config) ? "critical" : "warning";
  }

  return finding.severity ?? "warning";
}

function auditSeverityFromPqFinding(finding, pqTls) {
  if (finding.severity === "critical") {
    return "critical";
  }

  if (finding.severity === "error") {
    return pqTls.mode === "require-hybrid" ? "critical" : "error";
  }

  if (finding.severity === "not_verified") {
    return pqTls.mode === "audit-only" ? "info" : "warning";
  }

  return finding.severity ?? "warning";
}

function readRuntimeEvidence(filePath) {
  const evidence = readPqEvidenceFile(filePath);
  if (!evidence) {
    return undefined;
  }

  return evidence.runtime ?? evidence;
}

function productionLike(config) {
  return config?.environment === "prod" || config?.environment === "stage";
}

function runtimeSubject(url) {
  return `${url.protocol}//${url.hostname}:${url.port || "443"}`;
}

function isLocalRuntimeHost(hostname) {
  return ["localhost", "127.0.0.1", "::1"].includes(hostname);
}

function probeTlsEndpoint(url, target) {
  return new Promise((resolve) => {
    let settled = false;
    const options = {
      host: url.hostname,
      port: Number(url.port || 443),
      servername: target.serverName ?? url.hostname,
      minVersion: "TLSv1.2",
      rejectUnauthorized: true,
      timeout: target.timeoutMs,
    };

    if (target.caFile) {
      options.ca = readFileSync(target.caFile, "utf8");
    }

    const socket = connectTls(options, () => {
      settled = true;
      const peer = socket.getPeerCertificate();
      const tls = {
        protocol: socket.getProtocol(),
        cipher: socket.getCipher()?.standardName ?? socket.getCipher()?.name,
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ?? null,
        peerCertificate: peer && Object.keys(peer).length > 0
          ? {
            subject: peer.subject,
            issuer: peer.issuer,
            validFrom: peer.valid_from,
            validTo: peer.valid_to,
            fingerprint256: peer.fingerprint256,
          }
          : null,
      };
      socket.end();
      resolve({ ok: true, tls });
    });

    socket.once("timeout", () => {
      if (settled) {
        return;
      }

      settled = true;
      socket.destroy();
      resolve({
        ok: false,
        tls: null,
        error: {
          code: "runtime_tls_probe_timeout",
          message: "runtime TLS probe timed out",
        },
      });
    });

    socket.once("error", (error) => {
      if (settled) {
        return;
      }

      settled = true;
      resolve({
        ok: false,
        tls: null,
        error: {
          code: "runtime_tls_probe_error",
          message: redactSensitive(error.message),
        },
      });
    });
  });
}

export function fileExists(filePath) {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}
