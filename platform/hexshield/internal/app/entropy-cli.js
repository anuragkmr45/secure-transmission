import { validateConfigFile } from "../config/loader.js";
import { inspectOsHwrng, summarizeEntropyStatus } from "../entropy/index.js";
import { redactError, redactObject, redactSensitive } from "../logging/redaction.js";

export const ENTROPY_HELP = `hexshield entropy

Usage:
  hexshield entropy inspect --config <path> [--environment dev|lab|stage|prod] [--evidence-dir <path>] [--json]
  hexshield entropy inspect --config <path> --hwrng-device-path <path> --sysfs-root <path> --evidence-dir <path> --json
  hexshield entropy --help

S18A status:
  Inspects QRNG card method 1 OS-HWRNG evidence only. The command checks safe
  metadata and operator evidence for /dev/hwrng, Linux hw_random sysfs, rngd,
  vendor health, and external key-generation tools.

Security:
  The command never reads raw /dev/hwrng bytes, never prints QRNG output,
  never accepts raw seeds, never runs vendor commands by default, and never
  generates private/public keys.
`;

export async function runEntropyCommand(args, io) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    write(io.stdout, ENTROPY_HELP);
    return 0;
  }

  const parsed = parseEntropyArgs(args);
  if (parsed.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "entropy",
      error: {
        code: "entropy_cli_usage_error",
        message: parsed.error,
      },
    });
    return 2;
  }

  let loaded;
  try {
    loaded = validateConfigFile(parsed.configPath, {
      environment: parsed.environment,
    });
  } catch (error) {
    writeJson(io.stderr, {
      ok: false,
      command: "entropy inspect",
      error: {
        code: "entropy_cli_config_read_error",
        message: redactSensitive(error.message),
      },
    });
    return 2;
  }

  if (!loaded.valid) {
    writeJson(io.stderr, {
      ok: false,
      command: "entropy inspect",
      error: {
        code: "entropy_cli_config_invalid",
        message: "HexShield config is invalid",
        issues: loaded.issues,
      },
    });
    return 1;
  }

  try {
    const result = inspectOsHwrng(loaded.config, {
      environment: parsed.environment,
      evidenceDir: parsed.evidenceDir,
      hwrngDevicePath: parsed.hwrngDevicePath,
      sysfsRoot: parsed.sysfsRoot,
    });
    const status = result.entropy.status;
    const output = {
      ok: status !== "FAIL",
      command: "entropy inspect",
      result,
    };

    if (parsed.json) {
      writeJson(io.stdout, output);
    } else {
      write(io.stdout, formatEntropySummary(output));
    }

    return output.ok ? 0 : 1;
  } catch (error) {
    writeJson(io.stderr, {
      ok: false,
      command: "entropy inspect",
      error: redactError(error),
    });
    return 1;
  }
}

function parseEntropyArgs(args) {
  const command = args[0];
  if (command !== "inspect") {
    return { error: "unknown entropy command; run 'hexshield entropy --help'" };
  }

  const parsed = {
    command,
    configPath: undefined,
    environment: undefined,
    evidenceDir: undefined,
    hwrngDevicePath: undefined,
    sysfsRoot: undefined,
    json: false,
  };

  for (let index = 1; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--config" || arg === "-c") {
      parsed.configPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = nextValue(args, index);
      index += 1;
    } else if (arg === "--evidence-dir") {
      parsed.evidenceDir = nextValue(args, index);
      index += 1;
    } else if (arg === "--hwrng-device-path") {
      parsed.hwrngDevicePath = nextValue(args, index);
      index += 1;
    } else if (arg === "--sysfs-root") {
      parsed.sysfsRoot = nextValue(args, index);
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else {
      return { error: "unknown entropy option; run 'hexshield entropy --help'" };
    }
  }

  if (!parsed.configPath) {
    return { error: "entropy inspect requires --config <path>" };
  }

  return parsed;
}

function nextValue(args, index) {
  const entry = args[index + 1];
  return entry && !entry.startsWith("--") ? entry : undefined;
}

function formatEntropySummary(output) {
  const summary = summarizeEntropyStatus(output.result);
  return [
    `entropy status: ${summary.status}`,
    `configured: ${summary.configured}`,
    `mode: ${summary.mode}`,
    `device present: ${summary.devicePresent}`,
    `rngd evidence: ${summary.rngdEvidencePresent}`,
    `vendor health evidence: ${summary.vendorHealthEvidencePresent}`,
    `key-generation evidence: ${summary.keyGenerationEvidencePresent}`,
    `raw random bytes read: ${summary.rawRandomBytesRead}`,
    `HexShield generated keys: ${summary.hexShieldGeneratedKeys}`,
    "",
  ].join("\n");
}

function writeJson(stream, input) {
  stream.write(`${JSON.stringify(redactObject(input), null, 2)}\n`);
}

function write(stream, input) {
  stream.write(redactSensitive(input));
}
