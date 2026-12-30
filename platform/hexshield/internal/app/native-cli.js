import { validateConfigFile } from "../config/loader.js";
import {
  NativeTlsConfigError,
  SUPPORTED_NATIVE_TARGETS,
  renderNativeTlsConfig,
} from "../native/configs.js";
import { redactError, redactObject, redactSensitive } from "../logging/redaction.js";

export const NATIVE_HELP = `hexshield native

Usage:
  hexshield native <postgres|valkey|minio|nats|mqtt> --config <path> [--environment dev|lab|stage|prod] [--host <host>] [--port <port>] [--database <name-or-index>] [--username <name>] [--endpoint-url <url>] [--server-name <name>] [--sslmode verify-full] [--json]
  hexshield native --help

S12 status:
  Generates deterministic native TLS helper settings for PostgreSQL, Valkey,
  MinIO/S3, NATS, and MQTT from validated HexShield policy.

Security:
  PostgreSQL uses sslmode=verify-full.
  Valkey uses rediss only.
  MinIO/S3 uses HTTPS only.
  NATS and MQTT use TLS schemes and mTLS material when policy requires it.
  Helper output references file paths but never includes private-key bytes,
  tokens, raw DNS-01 TXT values, or storage credentials.
`;

const SECRET_OPTIONS = new Set([
  "--password",
  "--passwd",
  "--pwd",
  "--token",
  "--api-key",
  "--access-key",
  "--secret-key",
  "--client-secret",
  "--authorization",
  "--bearer",
]);

export function runNativeCommand(args, io) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    write(io.stdout, NATIVE_HELP);
    return 0;
  }

  const parsed = parseNativeArgs(args);
  if (parsed.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "native",
      error: {
        code: "native_cli_usage_error",
        message: parsed.error,
      },
    });
    return 2;
  }

  const configLoad = loadNativeConfig(parsed);
  if (configLoad.error) {
    writeJson(io.stderr, {
      ok: false,
      command: `native ${parsed.target}`,
      error: configLoad.error,
    });
    return configLoad.exitCode;
  }

  try {
    const result = renderNativeTlsConfig({
      hexShieldConfig: configLoad.config,
      policy: configLoad.policy,
      target: parsed.target,
      host: parsed.host,
      port: parsed.port,
      database: parsed.database,
      username: parsed.username,
      endpointUrl: parsed.endpointUrl,
      serverName: parsed.serverName,
      sslmode: parsed.sslmode,
    });

    writeJson(io.stdout, {
      ok: true,
      command: `native ${parsed.target}`,
      result,
    });
    return 0;
  } catch (error) {
    const safeError = error instanceof NativeTlsConfigError || typeof error.toJSON === "function"
      ? error.toJSON()
      : redactError(error);
    writeJson(io.stderr, {
      ok: false,
      command: `native ${parsed.target}`,
      error: safeError,
    });
    return 1;
  }
}

function parseNativeArgs(args) {
  const target = String(args[0] ?? "").trim().toLowerCase();
  if (!SUPPORTED_NATIVE_TARGETS.includes(target)) {
    return { error: `native target must be one of ${SUPPORTED_NATIVE_TARGETS.join(", ")}` };
  }

  const parsed = {
    target,
    configPath: null,
    environment: undefined,
    host: undefined,
    port: undefined,
    database: undefined,
    username: undefined,
    endpointUrl: undefined,
    serverName: undefined,
    sslmode: undefined,
    json: true,
  };

  for (let index = 1; index < args.length; index += 1) {
    const arg = args[index];
    if (SECRET_OPTIONS.has(arg)) {
      return {
        error: "native helpers do not accept raw credentials, tokens, passwords, or storage secret flags",
      };
    }

    if (arg === "--config" || arg === "-c") {
      parsed.configPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = nextValue(args, index);
      index += 1;
    } else if (arg === "--host") {
      parsed.host = nextValue(args, index);
      index += 1;
    } else if (arg === "--port") {
      parsed.port = parsePort(nextValue(args, index), "port");
      index += 1;
    } else if (arg === "--database" || arg === "--db") {
      parsed.database = nextValue(args, index);
      index += 1;
    } else if (arg === "--username" || arg === "--user") {
      parsed.username = nextValue(args, index);
      index += 1;
    } else if (arg === "--endpoint-url" || arg === "--url") {
      parsed.endpointUrl = nextValue(args, index);
      index += 1;
    } else if (arg === "--server-name" || arg === "--sni") {
      parsed.serverName = nextValue(args, index);
      index += 1;
    } else if (arg === "--sslmode") {
      parsed.sslmode = nextValue(args, index);
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else {
      return { error: "unknown native option; run 'hexshield native --help'" };
    }
  }

  if (!parsed.configPath) {
    return { error: "missing required --config <path>" };
  }

  if (parsed.port?.error) {
    return { error: parsed.port.error };
  }

  return parsed;
}

function loadNativeConfig(parsed) {
  let result;
  try {
    result = validateConfigFile(parsed.configPath, {
      environment: parsed.environment,
    });
  } catch (error) {
    return {
      exitCode: 2,
      error: {
        code: "native_cli_config_read_error",
        message: redactSensitive(error.message),
      },
    };
  }

  if (!result.valid) {
    return {
      exitCode: 1,
      error: {
        code: "native_cli_config_invalid",
        message: "HexShield config is invalid",
        issues: result.issues,
      },
    };
  }

  return {
    config: result.config,
    policy: result.policy,
  };
}

function nextValue(args, index) {
  const value = args[index + 1];
  return value && !value.startsWith("--") ? value : undefined;
}

function parsePort(value, name) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    return { error: `${name} must be an integer from 1 to 65535` };
  }

  return parsed;
}

function writeJson(stream, value) {
  stream.write(`${JSON.stringify(redactObject(value), null, 2)}\n`);
}

function write(stream, value) {
  stream.write(redactSensitive(value));
}
