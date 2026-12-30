import { runSecurityAudit, SecurityAuditError } from "../audit/audit.js";
import { redactError, redactObject, redactSensitive } from "../logging/redaction.js";

export const AUDIT_HELP = `hexshield audit

Usage:
  hexshield audit --config <path> [--generated-file <path>] [--runtime-url <url>] [--entropy-evidence-dir <path>] [--pq-runtime-evidence-file <path>] [--pq-negotiated-group-evidence-file <path>] [--bundle-dir <path>] [--audit-events-file <path>] [--audit-checkpoint-file <path>] [--audit-max-events <count>] [--fail-on critical|error|warning|info] [--json]
  hexshield audit --help

S15 status:
  Runs local security audit checks for HexShield config, generated files,
  runtime TLS targets, entropy/PQC evidence, CI gate evidence, and
  supply-chain/offline bundle inputs. Audit event exports can be hashed into a
  redacted tamper-evident checkpoint and compared with a stored checkpoint.

Security:
  Audit evidence is redacted. Raw secrets, tokens, private keys, and raw ACME
  DNS-01 values must not appear in stdout, stderr, JSON evidence, docs, or
  tracker evidence. Live runtime probing is disabled by default; when enabled,
  it is restricted to loopback unless explicitly allowed.
`;

export async function runAuditCommand(args, io) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    write(io.stdout, AUDIT_HELP);
    return 0;
  }

  const parsed = parseAuditArgs(args);
  if (parsed.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "audit",
      error: {
        code: "audit_cli_usage_error",
        message: parsed.error,
      },
    });
    return 2;
  }

  try {
    const result = await runSecurityAudit({
      configPath: parsed.configPath,
      environment: parsed.environment,
      generatedFiles: parsed.generatedFiles,
      runtimeTargets: parsed.runtimeTargets,
      entropyEvidenceDir: parsed.entropyEvidenceDir,
      pqRuntimeEvidenceFile: parsed.pqRuntimeEvidenceFile,
      pqNegotiatedGroupEvidenceFile: parsed.pqNegotiatedGroupEvidenceFile,
      bundleDir: parsed.bundleDir,
      auditEventsFile: parsed.auditEventsFile,
      auditCheckpointFile: parsed.auditCheckpointFile,
      auditMaxEvents: parsed.auditMaxEvents,
      failOn: parsed.failOn,
    });
    writeJson(io.stdout, {
      ok: result.ok,
      command: "audit",
      result,
    });
    return result.ok ? 0 : 1;
  } catch (error) {
    const safeError = error instanceof SecurityAuditError || typeof error.toJSON === "function"
      ? error.toJSON()
      : redactError(error);
    writeJson(io.stderr, {
      ok: false,
      command: "audit",
      error: safeError,
    });
    return 1;
  }
}

function parseAuditArgs(args) {
  const parsed = {
    configPath: undefined,
    environment: undefined,
    generatedFiles: [],
    runtimeTargets: [],
    entropyEvidenceDir: undefined,
    pqRuntimeEvidenceFile: undefined,
    pqNegotiatedGroupEvidenceFile: undefined,
    bundleDir: undefined,
    auditEventsFile: undefined,
    auditCheckpointFile: undefined,
    auditMaxEvents: undefined,
    failOn: "critical",
    liveRuntimeProbe: false,
    allowNonLocalRuntimeProbe: false,
    runtimeCaFile: undefined,
    runtimeServerName: undefined,
    runtimeTimeoutMs: undefined,
    json: true,
  };

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--config" || arg === "-c") {
      parsed.configPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = nextValue(args, index);
      index += 1;
    } else if (arg === "--generated-file" || arg === "--generated") {
      parsed.generatedFiles.push(nextValue(args, index));
      index += 1;
    } else if (arg === "--runtime-url" || arg === "--url") {
      parsed.runtimeTargets.push({
        url: nextValue(args, index),
        get caFile() {
          return parsed.runtimeCaFile;
        },
        get serverName() {
          return parsed.runtimeServerName;
        },
        get timeoutMs() {
          return parsed.runtimeTimeoutMs;
        },
        get liveProbe() {
          return parsed.liveRuntimeProbe;
        },
        get allowNonLocal() {
          return parsed.allowNonLocalRuntimeProbe;
        },
      });
      index += 1;
    } else if (arg === "--runtime-ca-file" || arg === "--ca-file") {
      parsed.runtimeCaFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--runtime-server-name" || arg === "--server-name") {
      parsed.runtimeServerName = nextValue(args, index);
      index += 1;
    } else if (arg === "--runtime-timeout-ms") {
      parsed.runtimeTimeoutMs = parsePositiveInteger(nextValue(args, index), "runtime-timeout-ms");
      index += 1;
    } else if (arg === "--live-runtime-probe") {
      parsed.liveRuntimeProbe = true;
    } else if (arg === "--allow-nonlocal-runtime-probe") {
      parsed.allowNonLocalRuntimeProbe = true;
    } else if (arg === "--entropy-evidence-dir") {
      parsed.entropyEvidenceDir = nextValue(args, index);
      index += 1;
    } else if (arg === "--pq-runtime-evidence-file") {
      parsed.pqRuntimeEvidenceFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--pq-negotiated-group-evidence-file") {
      parsed.pqNegotiatedGroupEvidenceFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--bundle-dir" || arg === "--bundle") {
      parsed.bundleDir = nextValue(args, index);
      index += 1;
    } else if (arg === "--audit-events-file") {
      parsed.auditEventsFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--audit-checkpoint-file") {
      parsed.auditCheckpointFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--audit-max-events") {
      parsed.auditMaxEvents = parsePositiveInteger(nextValue(args, index), "audit-max-events");
      index += 1;
    } else if (arg === "--fail-on") {
      parsed.failOn = nextValue(args, index);
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else {
      return { error: "unknown audit option; run 'hexshield audit --help'" };
    }
  }

  if (
    !parsed.configPath &&
    parsed.generatedFiles.length === 0 &&
    parsed.runtimeTargets.length === 0 &&
    !parsed.entropyEvidenceDir &&
    !parsed.pqRuntimeEvidenceFile &&
    !parsed.pqNegotiatedGroupEvidenceFile &&
    !parsed.bundleDir &&
    !parsed.auditEventsFile
  ) {
    return {
      error: "audit requires at least --config, --generated-file, --runtime-url, --entropy-evidence-dir, --pq-runtime-evidence-file, --pq-negotiated-group-evidence-file, --bundle-dir, or --audit-events-file",
    };
  }

  if (parsed.runtimeTimeoutMs?.error) {
    return { error: parsed.runtimeTimeoutMs.error };
  }

  if (parsed.auditMaxEvents?.error) {
    return { error: parsed.auditMaxEvents.error };
  }

  if (parsed.generatedFiles.some((entry) => !entry)) {
    return { error: "audit --generated-file requires a path" };
  }

  if (parsed.runtimeTargets.some((entry) => !entry.url)) {
    return { error: "audit --runtime-url requires a URL" };
  }

  if (parsed.entropyEvidenceDir === undefined && args.includes("--entropy-evidence-dir")) {
    return { error: "audit --entropy-evidence-dir requires a path" };
  }

  if (parsed.pqRuntimeEvidenceFile === undefined && args.includes("--pq-runtime-evidence-file")) {
    return { error: "audit --pq-runtime-evidence-file requires a path" };
  }

  if (parsed.pqNegotiatedGroupEvidenceFile === undefined && args.includes("--pq-negotiated-group-evidence-file")) {
    return { error: "audit --pq-negotiated-group-evidence-file requires a path" };
  }

  if (parsed.auditEventsFile === undefined && args.includes("--audit-events-file")) {
    return { error: "audit --audit-events-file requires a path" };
  }

  if (parsed.auditCheckpointFile === undefined && args.includes("--audit-checkpoint-file")) {
    return { error: "audit --audit-checkpoint-file requires a path" };
  }

  return parsed;
}

function nextValue(args, index) {
  const entry = args[index + 1];
  return entry && !entry.startsWith("--") ? entry : undefined;
}

function parsePositiveInteger(value, name) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    return { error: `${name} must be a positive integer` };
  }

  return parsed;
}

function writeJson(stream, input) {
  stream.write(`${JSON.stringify(redactObject(input), null, 2)}\n`);
}

function write(stream, input) {
  stream.write(redactSensitive(input));
}
