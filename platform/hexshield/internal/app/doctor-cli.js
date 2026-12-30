import { existsSync } from "node:fs";

import { runSecurityAudit } from "../audit/audit.js";
import { BRAND, commandText } from "../brand/identity.js";
import { defaultConfigNames, validateConfigFile } from "../config/loader.js";
import {
  CertificateMaterialError,
  inspectCertificateMaterial,
} from "../certs/material.js";
import { redactError, redactObject, redactSensitive } from "../logging/redaction.js";

const MTLS_PROFILES = new Set(["mtls-service", "mtls-device", "mesh-strict-mtls"]);

export const DOCTOR_HELP = `${commandText("doctor")}

Usage:
  ${commandText("doctor")} [--config <path>] [--environment dev|lab|stage|prod] [--json]
  ${commandText("check")} [--config <path>] [--environment dev|lab|stage|prod] [--json]
  ${commandText("doctor", "--help")}

Runs local, operator-friendly health checks for config, TLS policy, mTLS
certificate paths, entropy evidence, and PQC evidence. It does not contact DNS,
CA, Kubernetes, or nonlocal runtime services.
`;

export async function runDoctorCommand(args, io, options = {}) {
  const commandName = options.commandName ?? "doctor";
  if (args.includes("--help") || args.includes("-h")) {
    write(io.stdout, DOCTOR_HELP);
    return 0;
  }

  const parsed = parseDoctorArgs(args);
  if (parsed.error) {
    writeDoctorError(io.stderr, commandName, parsed.error, parsed.json);
    return 2;
  }

  const configPath = parsed.configPath ?? detectConfigPath();
  if (!configPath) {
    writeDoctorError(
      io.stderr,
      commandName,
      `no config found; pass --config <path> or run ${commandText("setup")}`,
      parsed.json,
    );
    return 2;
  }

  const result = await buildDoctorResult({
    commandName,
    configPath,
    environment: parsed.environment,
    failOn: parsed.failOn,
    entropyEvidenceDir: parsed.entropyEvidenceDir,
    pqRuntimeEvidenceFile: parsed.pqRuntimeEvidenceFile,
    pqNegotiatedGroupEvidenceFile: parsed.pqNegotiatedGroupEvidenceFile,
  });

  if (parsed.json) {
    writeJson(io.stdout, result);
  } else {
    write(io.stdout, formatDoctorResult(result));
  }

  return result.ok ? 0 : 1;
}

function parseDoctorArgs(args) {
  const parsed = {
    configPath: undefined,
    environment: undefined,
    failOn: "critical",
    entropyEvidenceDir: undefined,
    pqRuntimeEvidenceFile: undefined,
    pqNegotiatedGroupEvidenceFile: undefined,
    json: false,
  };

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--config" || arg === "-c") {
      parsed.configPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = nextValue(args, index);
      index += 1;
    } else if (arg === "--fail-on") {
      parsed.failOn = nextValue(args, index);
      index += 1;
    } else if (arg === "--entropy-evidence-dir") {
      parsed.entropyEvidenceDir = nextValue(args, index);
      index += 1;
    } else if (arg === "--pq-runtime-evidence-file") {
      parsed.pqRuntimeEvidenceFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--pq-negotiated-group-evidence-file") {
      parsed.pqNegotiatedGroupEvidenceFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else if (
      arg === "--runtime-url" ||
      arg === "--live-runtime-probe" ||
      arg === "--allow-nonlocal-runtime-probe"
    ) {
      return { error: "doctor does not run live runtime probes; use audit explicitly for runtime targets" };
    } else {
      return { error: `unknown doctor option: ${arg}` };
    }
  }

  if (args.includes("--config") && !parsed.configPath) {
    return { error: "doctor --config requires a path" };
  }

  return parsed;
}

async function buildDoctorResult(input) {
  const checks = [];
  let validation = null;
  let config = null;
  let auditResult = null;

  try {
    validation = validateConfigFile(input.configPath, {
      environment: input.environment,
    });
  } catch (error) {
    const safeError = redactError(error);
    checks.push(check("config", "Config", "FAIL", "config file could not be read", {
      error: safeError,
      remediation: "Check the config path and file permissions, then rerun doctor.",
    }));
    return finalizeDoctorResult(input, checks, null);
  }

  if (!validation.valid) {
    checks.push(check("config", "Config", "FAIL", "config validation failed", {
      issues: validation.issues,
      remediation: "Fix the listed config fields, then rerun doctor.",
    }));
  } else {
    config = validation.config;
    checks.push(check(
      "config",
      "Config",
      "PASS",
      `valid ${BRAND.cliName} config: ${config.app_id} (${config.environment}, ${config.profile})`,
      {
        environment: config.environment,
        profile: config.profile,
      },
    ));
  }

  try {
    auditResult = await runSecurityAudit({
      configPath: input.configPath,
      environment: input.environment,
      entropyEvidenceDir: input.entropyEvidenceDir,
      pqRuntimeEvidenceFile: input.pqRuntimeEvidenceFile,
      pqNegotiatedGroupEvidenceFile: input.pqNegotiatedGroupEvidenceFile,
      failOn: input.failOn,
    });
    checks.push(check(
      "audit",
      "Security audit",
      auditResult.ok ? "PASS" : "FAIL",
      auditResult.ok
        ? "local security audit passed"
        : `${auditResult.summary.total} audit finding(s) require attention`,
      {
        summary: auditResult.summary,
        findings: auditResult.findings,
      },
    ));
  } catch (error) {
    const safeError = redactError(error);
    checks.push(check("audit", "Security audit", "FAIL", "local security audit could not complete", {
      error: safeError,
      remediation: "Fix config readability and validation issues, then rerun doctor.",
    }));
  }

  checks.push(inspectConfiguredCertificateMaterial(config));
  checks.push(summarizeEntropyCheck(auditResult, config));
  checks.push(summarizePqTlsCheck(auditResult, config));

  return finalizeDoctorResult(input, checks, auditResult);
}

function inspectConfiguredCertificateMaterial(config) {
  if (!config) {
    return check("certificates", "Certificate material", "SKIP", "skipped because config is invalid");
  }

  const mtls = config.mtls ?? {};
  const requiresMtls = mtls.enabled === true || MTLS_PROFILES.has(config.profile);
  if (!requiresMtls) {
    return check("certificates", "Certificate material", "SKIP", "mTLS is not enabled for this profile");
  }

  const missing = [];
  if (!mtls.cert_file) {
    missing.push("hex_shield.mtls.cert_file");
  }
  if (!mtls.key_file) {
    missing.push("hex_shield.mtls.key_file");
  }
  if (!mtls.ca_file) {
    missing.push("hex_shield.mtls.ca_file");
  }
  if (missing.length > 0) {
    return check("certificates", "Certificate material", "FAIL", "mTLS file path references are incomplete", {
      missing,
      remediation: "Configure certificate, private key, and CA/trust bundle file paths.",
    });
  }

  try {
    const result = inspectCertificateMaterial({
      certificateFile: mtls.cert_file,
      privateKeyFile: mtls.key_file,
      trustBundleFile: mtls.ca_file,
      identity: config.app_id,
    });
    return check(
      "certificates",
      "Certificate material",
      result.ok ? "PASS" : "FAIL",
      result.ok
        ? "certificate files, private-key permissions, trust bundle, and expiry metadata passed"
        : `${result.issues.length} certificate material issue(s) found`,
      { result },
    );
  } catch (error) {
    const safeError = error instanceof CertificateMaterialError || typeof error.toJSON === "function"
      ? error.toJSON()
      : redactError(error);
    return check("certificates", "Certificate material", "FAIL", "certificate material inspection failed", {
      error: safeError,
      remediation: "Check certificate, private key, and CA/trust bundle file paths and permissions.",
    });
  }
}

function summarizeEntropyCheck(auditResult, config) {
  if (!config?.entropy) {
    return check("entropy", "Entropy evidence", "SKIP", "entropy evidence is not configured");
  }

  const entropy = auditResult?.checks?.entropy;
  if (!entropy) {
    return check("entropy", "Entropy evidence", "FAIL", "entropy evidence could not be evaluated");
  }

  const status = entropy.status === "PASS" ? "PASS" : entropy.status === "NOT_VERIFIED" ? "WARN" : "FAIL";
  return check(
    "entropy",
    "Entropy evidence",
    status,
    `OS-HWRNG evidence status is ${entropy.status}`,
    { result: entropy },
  );
}

function summarizePqTlsCheck(auditResult, config) {
  if (!config?.pq_tls) {
    return check("pq_tls", "PQC TLS evidence", "SKIP", "PQC TLS policy is not configured");
  }

  const pqTls = auditResult?.checks?.pqTls;
  if (!pqTls) {
    return check("pq_tls", "PQC TLS evidence", "FAIL", "PQC TLS evidence could not be evaluated");
  }

  const status = pqTls.status === "PASS" ? "PASS" : pqTls.status === "NOT_VERIFIED" ? "WARN" : "FAIL";
  return check(
    "pq_tls",
    "PQC TLS evidence",
    status,
    `PQC TLS evidence status is ${pqTls.status}`,
    { result: pqTls },
  );
}

function finalizeDoctorResult(input, checks, auditResult) {
  const status = checks.some((item) => item.status === "FAIL")
    ? "FAIL"
    : checks.some((item) => item.status === "WARN")
      ? "WARN"
      : "PASS";
  const recommendations = collectRecommendations(checks, auditResult);

  return redactObject({
    ok: status !== "FAIL",
    command: input.commandName,
    status,
    configPath: input.configPath,
    checks,
    recommendations,
    security: {
      liveDnsCalls: false,
      liveCaCalls: false,
      liveKubernetesCalls: false,
      nonlocalRuntimeProbe: false,
      rawSecretsPrinted: false,
      privateKeysPrinted: false,
      rawSeedsPrinted: false,
      rawEntropyBytesRead: false,
    },
  });
}

function collectRecommendations(checks, auditResult) {
  const entries = [];
  for (const item of checks) {
    if (item.status !== "FAIL" && item.status !== "WARN") {
      continue;
    }
    if (item.remediation) {
      entries.push(item.remediation);
    }
    if (Array.isArray(item.issues)) {
      for (const issue of item.issues) {
        if (issue.message) {
          entries.push(`${item.label}: ${issue.message}`);
        }
      }
    }
  }

  for (const finding of auditResult?.findings ?? []) {
    if (finding.severity !== "info" && finding.remediation) {
      entries.push(finding.remediation);
    }
  }

  return [...new Set(entries)].slice(0, 12);
}

function formatDoctorResult(result) {
  const lines = [`HexShield ${result.command}: ${result.status}`];
  for (const item of result.checks) {
    lines.push(`${item.label}: ${item.status} - ${item.message}`);
  }

  if (result.recommendations.length > 0) {
    lines.push("", "Next steps:");
    result.recommendations.forEach((entry) => {
      lines.push(`- ${entry}`);
    });
  }

  lines.push("");
  return lines.join("\n");
}

function check(id, label, status, message, details = {}) {
  return {
    id,
    label,
    status,
    message,
    ...details,
  };
}

function detectConfigPath() {
  return defaultConfigNames.find((entry) => existsSync(entry)) ?? null;
}

function nextValue(args, index) {
  const value = args[index + 1];
  return value && !value.startsWith("--") ? value : undefined;
}

function writeDoctorError(stream, commandName, message, json) {
  if (json) {
    writeJson(stream, {
      ok: false,
      command: commandName,
      error: {
        code: "doctor_cli_error",
        message,
      },
    });
    return;
  }

  write(stream, `${message}\nRun '${commandText("doctor", "--help")}'.\n`);
}

function writeJson(stream, input) {
  stream.write(`${JSON.stringify(redactObject(input), null, 2)}\n`);
}

function write(stream, input) {
  stream.write(redactSensitive(input));
}
