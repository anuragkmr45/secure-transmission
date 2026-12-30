import { redactError, redactObject, redactSensitive } from "../logging/redaction.js";
import { validateConfigFile } from "../config/loader.js";
import {
  DeviceOnboardingError,
  createDeviceEnrollmentPlan,
  createDeviceRevocationRecord,
  evaluateDeviceAccess,
  loadDeviceDenylistFile,
  upsertDeviceDenylistFile,
  writeDeviceEnrollmentPlanFile,
} from "../devices/onboarding.js";

export const DEVICE_HELP = `hexshield device

Usage:
  hexshield device enroll --config <path> --device-id <id> --fleet <fleet> --site <site> --dns-zone <zone> [--trust-domain <domain>] [--profile device-mtls] [--cert-ttl-days 90] [--output <path>] [--json]
  hexshield device revoke --device-id <id> --fleet <fleet> --site <site> --dns-zone <zone> --reason <reason> [--trust-domain <domain>] [--denylist-file <path>] [--added-at <iso>] [--json]
  hexshield device check --device-id <id> --fleet <fleet> --site <site> --dns-zone <zone> --denylist-file <path> [--trust-domain <domain>] [--json]
  hexshield device --help

S16 status:
  device enroll creates an offline per-device identity and material plan.
  device revoke writes a targeted device denylist record.
  device check evaluates one device against a denylist.

Security:
  S16 does not generate private keys, issue certificates, contact step-ca,
  contact HexDNS, call PowerDNS, write HexDNS PostgreSQL, or write zone
  files. Raw DNS-01 TXT values and private-key material are not accepted.
`;

const DEVICE_COMMANDS = new Set(["enroll", "revoke", "check"]);
const FORBIDDEN_RAW_MATERIAL_FLAGS = new Set([
  "--private-key",
  "--private-key-file",
  "--key",
  "--key-file",
  "--token",
  "--password",
  "--challenge-token",
  "--value",
  "--expected-value",
]);

export async function runDeviceCommand(args, io) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    write(io.stdout, DEVICE_HELP);
    return 0;
  }

  const parsed = parseDeviceArgs(args);
  if (parsed.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "device",
      error: {
        code: "device_cli_usage_error",
        message: parsed.error,
      },
    });
    return 2;
  }

  if (parsed.command === "enroll") {
    return runDeviceEnroll(parsed, io);
  }

  if (parsed.command === "revoke") {
    return runDeviceRevoke(parsed, io);
  }

  return runDeviceCheck(parsed, io);
}

function runDeviceEnroll(parsed, io) {
  const configLoad = loadDeviceConfig(parsed);
  if (configLoad.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "device enroll",
      error: configLoad.error,
    });
    return configLoad.exitCode;
  }

  try {
    const plan = createDeviceEnrollmentPlan({
      deviceId: parsed.deviceId,
      fleet: parsed.fleet,
      site: parsed.site,
      dnsZone: parsed.dnsZone,
      trustDomain: parsed.trustDomain,
      profile: parsed.profile,
      certTtlDays: parsed.certTtlDays,
      configRef: parsed.configPath,
      hexShieldConfig: configLoad.config,
    });
    const writeResult = parsed.outputFile
      ? writeDeviceEnrollmentPlanFile(parsed.outputFile, plan)
      : null;

    writeJson(io.stdout, {
      ok: true,
      command: "device enroll",
      output: writeResult,
      result: plan,
    });
    return 0;
  } catch (error) {
    writeDeviceError(io.stderr, "device enroll", error);
    return 1;
  }
}

function runDeviceRevoke(parsed, io) {
  try {
    const record = createDeviceRevocationRecord({
      deviceId: parsed.deviceId,
      fleet: parsed.fleet,
      site: parsed.site,
      dnsZone: parsed.dnsZone,
      trustDomain: parsed.trustDomain,
      profile: parsed.profile,
      reason: parsed.reason,
      addedAt: parsed.addedAt,
    });
    const writeResult = parsed.denylistFile
      ? upsertDeviceDenylistFile(parsed.denylistFile, record)
      : null;

    writeJson(io.stdout, {
      ok: true,
      command: "device revoke",
      output: writeResult,
      result: record,
    });
    return 0;
  } catch (error) {
    writeDeviceError(io.stderr, "device revoke", error);
    return 1;
  }
}

function runDeviceCheck(parsed, io) {
  try {
    const denylist = loadDeviceDenylistFile(parsed.denylistFile);
    const result = evaluateDeviceAccess({
      deviceId: parsed.deviceId,
      fleet: parsed.fleet,
      site: parsed.site,
      dnsZone: parsed.dnsZone,
      trustDomain: parsed.trustDomain,
      profile: parsed.profile,
      denylist,
    });

    writeJson(io.stdout, {
      ok: result.ok,
      command: "device check",
      result,
    });
    return result.blocked ? 1 : 0;
  } catch (error) {
    writeDeviceError(io.stderr, "device check", error);
    return 1;
  }
}

function parseDeviceArgs(args) {
  const command = args[0];
  if (!DEVICE_COMMANDS.has(command)) {
    return { error: "unknown device command; run 'hexshield device --help'" };
  }

  const parsed = {
    command,
    json: true,
    configPath: undefined,
    environment: undefined,
    deviceId: undefined,
    fleet: undefined,
    site: undefined,
    dnsZone: undefined,
    trustDomain: undefined,
    profile: undefined,
    certTtlDays: undefined,
    outputFile: undefined,
    denylistFile: undefined,
    reason: undefined,
    addedAt: undefined,
  };

  for (let index = 1; index < args.length; index += 1) {
    const arg = args[index];
    if (FORBIDDEN_RAW_MATERIAL_FLAGS.has(arg)) {
      return { error: `${arg} is not accepted because raw key, token, or challenge material must not enter CLI arguments` };
    }

    if (arg === "--config" || arg === "-c") {
      parsed.configPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = nextValue(args, index);
      index += 1;
    } else if (arg === "--device-id") {
      parsed.deviceId = nextValue(args, index);
      index += 1;
    } else if (arg === "--fleet") {
      parsed.fleet = nextValue(args, index);
      index += 1;
    } else if (arg === "--site") {
      parsed.site = nextValue(args, index);
      index += 1;
    } else if (arg === "--dns-zone") {
      parsed.dnsZone = nextValue(args, index);
      index += 1;
    } else if (arg === "--trust-domain") {
      parsed.trustDomain = nextValue(args, index);
      index += 1;
    } else if (arg === "--profile") {
      parsed.profile = nextValue(args, index);
      index += 1;
    } else if (arg === "--cert-ttl-days") {
      parsed.certTtlDays = parsePositiveInteger(nextValue(args, index), "cert-ttl-days");
      index += 1;
    } else if (arg === "--output") {
      parsed.outputFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--denylist-file") {
      parsed.denylistFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--reason") {
      parsed.reason = nextValue(args, index);
      index += 1;
    } else if (arg === "--added-at") {
      parsed.addedAt = nextValue(args, index);
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else {
      return { error: "unknown device option; run 'hexshield device --help'" };
    }
  }

  if (parsed.certTtlDays?.error) {
    return { error: parsed.certTtlDays.error };
  }

  return validateDeviceArgs(parsed);
}

function validateDeviceArgs(parsed) {
  if (parsed.command === "enroll" && !parsed.configPath) {
    return { error: "device enroll requires --config <path>" };
  }

  for (const field of ["deviceId", "fleet", "site", "dnsZone"]) {
    if (!parsed[field]) {
      return { error: `device ${parsed.command} requires --${toFlagName(field)} <value>` };
    }
  }

  if (parsed.command === "revoke" && !parsed.reason) {
    return { error: "device revoke requires --reason <reason>" };
  }

  if (parsed.command === "check" && !parsed.denylistFile) {
    return { error: "device check requires --denylist-file <path>" };
  }

  return parsed;
}

function loadDeviceConfig(parsed) {
  let result;
  try {
    result = validateConfigFile(parsed.configPath, {
      environment: parsed.environment,
    });
  } catch (error) {
    return {
      exitCode: 2,
      error: {
        code: "device_cli_config_read_error",
        message: redactSensitive(error.message),
      },
    };
  }

  if (!result.valid) {
    return {
      exitCode: 1,
      error: {
        code: "device_cli_config_invalid",
        message: "HexShield config is invalid",
        issues: result.issues,
      },
    };
  }

  return { config: result.config };
}

function writeDeviceError(stream, command, error) {
  const safeError = error instanceof DeviceOnboardingError || typeof error.toJSON === "function"
    ? error.toJSON()
    : redactError(error);
  writeJson(stream, {
    ok: false,
    command,
    error: safeError,
  });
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

function toFlagName(field) {
  return field.replace(/[A-Z]/g, (match) => `-${match.toLowerCase()}`);
}

function writeJson(stream, value) {
  stream.write(`${JSON.stringify(redactObject(value), null, 2)}\n`);
}

function write(stream, value) {
  stream.write(redactSensitive(value));
}
