import { validateConfigFile } from "../config/loader.js";
import {
  CertificateMaterialError,
  inspectCertificateMaterial,
  loadDenylistFile,
} from "../certs/material.js";
import { createMockDnsProvider } from "../dns/provider.js";
import { REDACTED, isSensitiveKey, redactError, redactSensitive } from "../logging/redaction.js";
import { runStepCaDns01DryRun } from "../ca/stepca/dry-run.js";

export const CERT_HELP = `hexshield cert

Usage:
  hexshield cert dry-run --config <path> --zone <zone> --fqdn <fqdn> [--challenge-fqdn <fqdn>] [--ttl 60] [--timeout-seconds 120] [--json]
  hexshield cert inspect --cert-file <path> --key-file <path> --trust-bundle <path> --identity <id> [--chain-file <path>] [--not-before <iso>] [--not-after <iso>] [--denylist-file <path>] [--json]
  hexshield cert --help

S10 status:
  dry-run runs an offline DNS-01 certificate-flow dry-run using step-ca config
  validation and an in-memory DNS provider. inspect checks local certificate
  material paths, key permissions, trust bundle state, expiry health, renewal
  metadata, and denylist status.

Security:
  Dry-run output redacts DNS-01 TXT material and challenge tokens.
  Inspect output never reads or prints private-key material.
  Production HexDNS integrations must use the Manager API only.
`;

const CERT_COMMANDS = new Set(["dry-run", "inspect"]);

export async function runCertCommand(args, io) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    write(io.stdout, CERT_HELP);
    return 0;
  }

  const parsed = parseCertArgs(args);
  if (parsed.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "cert",
      error: {
        code: "cert_cli_usage_error",
        message: parsed.error,
      },
    });
    return 2;
  }

  if (parsed.command === "inspect") {
    return runCertInspect(parsed, io);
  }

  const configLoad = loadCertConfig(parsed);
  if (configLoad.error) {
    writeJson(io.stderr, {
      ok: false,
      command: `cert ${parsed.command}`,
      error: configLoad.error,
    });
    return configLoad.exitCode;
  }

  try {
    const result = await runStepCaDns01DryRun({
      hexShieldConfig: configLoad.config,
      dnsProvider: createMockDnsProvider({ name: "mock-hexdns-dns01" }),
      fqdn: parsed.fqdn,
      zone: parsed.zone,
      challengeFqdn: parsed.challengeFqdn,
      ttlSeconds: parsed.ttl,
      timeoutSeconds: parsed.timeoutSeconds,
    });

    writeJson(io.stdout, {
      ok: true,
      command: `cert ${parsed.command}`,
      provider: "step-ca",
      dnsProvider: "mock-hexdns-dns01",
      mocked: true,
      result,
    });
    return 0;
  } catch (error) {
    const safeError = typeof error.toJSON === "function" ? error.toJSON() : redactError(error);
    writeJson(io.stderr, {
      ok: false,
      command: `cert ${parsed.command}`,
      provider: "step-ca",
      dnsProvider: "mock-hexdns-dns01",
      mocked: true,
      error: safeError,
    });
    return 1;
  }
}

function runCertInspect(parsed, io) {
  try {
    const denylist = parsed.denylistFile ? loadDenylistFile(parsed.denylistFile) : [];
    const result = inspectCertificateMaterial({
      certificateFile: parsed.certificateFile,
      privateKeyFile: parsed.privateKeyFile,
      trustBundleFile: parsed.trustBundleFile,
      chainFile: parsed.chainFile,
      identity: parsed.identity,
      serialNumber: parsed.serialNumber,
      fingerprint: parsed.fingerprint,
      notBefore: parsed.notBefore,
      notAfter: parsed.notAfter,
      now: parsed.now,
      renewAtLifetimePercent: parsed.renewAtLifetimePercent,
      renewBeforeDays: parsed.renewBeforeDays,
      nearExpiryDays: parsed.nearExpiryDays,
      denylist,
    });

    writeJson(io.stdout, {
      ok: result.ok,
      command: "cert inspect",
      result,
    });
    return result.ok ? 0 : 1;
  } catch (error) {
    const safeError = error instanceof CertificateMaterialError || typeof error.toJSON === "function"
      ? error.toJSON()
      : redactError(error);
    writeJson(io.stderr, {
      ok: false,
      command: "cert inspect",
      error: safeError,
    });
    return 1;
  }
}

function parseCertArgs(args) {
  const command = args[0];
  if (!CERT_COMMANDS.has(command)) {
    return { error: "unknown cert command; run 'hexshield cert --help'" };
  }

  if (command === "inspect") {
    return parseCertInspectArgs(args);
  }

  return parseCertDryRunArgs(args);
}

function parseCertDryRunArgs(args) {
  const command = args[0];
  const parsed = {
    command,
    configPath: null,
    environment: undefined,
    json: true,
    zone: undefined,
    fqdn: undefined,
    challengeFqdn: undefined,
    ttl: undefined,
    timeoutSeconds: undefined,
  };

  for (let index = 1; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--config" || arg === "-c") {
      parsed.configPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = nextValue(args, index);
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else if (arg === "--zone") {
      parsed.zone = nextValue(args, index);
      index += 1;
    } else if (arg === "--fqdn") {
      parsed.fqdn = nextValue(args, index);
      index += 1;
    } else if (arg === "--challenge-fqdn") {
      parsed.challengeFqdn = nextValue(args, index);
      index += 1;
    } else if (arg === "--ttl") {
      parsed.ttl = parsePositiveInteger(nextValue(args, index), "ttl");
      index += 1;
    } else if (arg === "--timeout-seconds") {
      parsed.timeoutSeconds = parsePositiveInteger(nextValue(args, index), "timeout-seconds");
      index += 1;
    } else if (arg === "--value" || arg === "--expected-value" || arg === "--challenge-token") {
      return { error: "raw DNS-01 TXT values and challenge tokens are generated internally for dry-run" };
    } else {
      return { error: "unknown cert option; run 'hexshield cert --help'" };
    }
  }

  if (!parsed.configPath) {
    return { error: "missing required --config <path>" };
  }

  if (!parsed.zone) {
    return { error: "cert dry-run requires --zone <zone>" };
  }

  if (!parsed.fqdn) {
    return { error: "cert dry-run requires --fqdn <fqdn>" };
  }

  if (parsed.ttl?.error) {
    return { error: parsed.ttl.error };
  }

  if (parsed.timeoutSeconds?.error) {
    return { error: parsed.timeoutSeconds.error };
  }

  return parsed;
}

function parseCertInspectArgs(args) {
  const parsed = {
    command: args[0],
    json: true,
    certificateFile: undefined,
    privateKeyFile: undefined,
    trustBundleFile: undefined,
    chainFile: undefined,
    identity: undefined,
    serialNumber: undefined,
    fingerprint: undefined,
    denylistFile: undefined,
    notBefore: undefined,
    notAfter: undefined,
    now: undefined,
    renewAtLifetimePercent: undefined,
    renewBeforeDays: undefined,
    nearExpiryDays: undefined,
  };

  for (let index = 1; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--cert-file" || arg === "--certificate-file") {
      parsed.certificateFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--key-file" || arg === "--private-key-file") {
      parsed.privateKeyFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--trust-bundle" || arg === "--trust-bundle-file") {
      parsed.trustBundleFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--chain-file") {
      parsed.chainFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--identity") {
      parsed.identity = nextValue(args, index);
      index += 1;
    } else if (arg === "--serial-number" || arg === "--serial") {
      parsed.serialNumber = nextValue(args, index);
      index += 1;
    } else if (arg === "--fingerprint") {
      parsed.fingerprint = nextValue(args, index);
      index += 1;
    } else if (arg === "--denylist-file") {
      parsed.denylistFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--not-before") {
      parsed.notBefore = nextValue(args, index);
      index += 1;
    } else if (arg === "--not-after") {
      parsed.notAfter = nextValue(args, index);
      index += 1;
    } else if (arg === "--now") {
      parsed.now = nextValue(args, index);
      index += 1;
    } else if (arg === "--renew-at-lifetime-percent") {
      parsed.renewAtLifetimePercent = parseNumber(nextValue(args, index), "renew-at-lifetime-percent");
      index += 1;
    } else if (arg === "--renew-before-days") {
      parsed.renewBeforeDays = parseNumber(nextValue(args, index), "renew-before-days");
      index += 1;
    } else if (arg === "--near-expiry-days") {
      parsed.nearExpiryDays = parseNumber(nextValue(args, index), "near-expiry-days");
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else if (arg === "--value" || arg === "--expected-value" || arg === "--challenge-token") {
      return { error: "raw DNS-01 TXT values and challenge tokens are not accepted by cert inspect" };
    } else {
      return { error: "unknown cert inspect option; run 'hexshield cert --help'" };
    }
  }

  if (!parsed.certificateFile) {
    return { error: "cert inspect requires --cert-file <path>" };
  }

  if (!parsed.privateKeyFile) {
    return { error: "cert inspect requires --key-file <path>" };
  }

  if (!parsed.trustBundleFile) {
    return { error: "cert inspect requires --trust-bundle <path>" };
  }

  if (!parsed.identity) {
    return { error: "cert inspect requires --identity <id>" };
  }

  if (parsed.renewAtLifetimePercent?.error) {
    return { error: parsed.renewAtLifetimePercent.error };
  }

  if (parsed.renewBeforeDays?.error) {
    return { error: parsed.renewBeforeDays.error };
  }

  if (parsed.nearExpiryDays?.error) {
    return { error: parsed.nearExpiryDays.error };
  }

  return parsed;
}

function loadCertConfig(parsed) {
  let result;
  try {
    result = validateConfigFile(parsed.configPath, {
      environment: parsed.environment,
    });
  } catch (error) {
    return {
      exitCode: 2,
      error: {
        code: "cert_cli_config_read_error",
        message: redactSensitive(error.message),
      },
    };
  }

  if (!result.valid) {
    return {
      exitCode: 1,
      error: {
        code: "cert_cli_config_invalid",
        message: "HexShield config is invalid",
        issues: result.issues,
      },
    };
  }

  if (result.config.ca?.provider !== "step-ca") {
    return {
      exitCode: 1,
      error: {
        code: "cert_cli_ca_provider_unsupported",
        message: "S9 cert dry-run supports only step-ca CA config",
      },
    };
  }

  if (result.config.dns?.provider !== "hexdns") {
    return {
      exitCode: 1,
      error: {
        code: "cert_cli_dns_provider_unsupported",
        message: "S9 cert dry-run expects HexDNS DNS-01 configuration",
      },
    };
  }

  return { config: result.config };
}

function nextValue(args, index) {
  const value = args[index + 1];
  return value && !value.startsWith("--") ? value : undefined;
}

function parsePositiveInteger(value, name) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    return { error: `${name} must be a positive integer` };
  }

  return parsed;
}

function parseNumber(value, name) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) {
    return { error: `${name} must be a number` };
  }

  return parsed;
}

function writeJson(stream, value) {
  stream.write(`${JSON.stringify(redactJsonValue(value), null, 2)}\n`);
}

function write(stream, value) {
  stream.write(redactSensitive(value));
}

function redactJsonValue(value, seen = new WeakSet()) {
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item, seen));
  }

  if (value instanceof Error) {
    return redactError(value);
  }

  if (!value || typeof value !== "object") {
    return typeof value === "string" ? redactSensitive(value) : value;
  }

  if (seen.has(value)) {
    return "[Circular]";
  }

  seen.add(value);
  const output = Object.fromEntries(
    Object.entries(value).map(([key, entry]) => [
      key,
      isSensitiveKey(key) ? REDACTED : redactJsonValue(entry, seen),
    ]),
  );
  seen.delete(value);
  return output;
}
