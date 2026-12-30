import { existsSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";

import { BRAND, commandText } from "../brand/identity.js";
import { validateConfigText } from "../config/loader.js";
import { redactObject, redactSensitive } from "../logging/redaction.js";
import { KUBERNETES_RENDER_TARGET } from "../render/kubernetes.js";
import { SUPPORTED_RENDER_TARGETS } from "../render/proxy.js";

const ALL_RENDER_TARGETS = Object.freeze([...SUPPORTED_RENDER_TARGETS, KUBERNETES_RENDER_TARGET]);
const ENVIRONMENTS = new Set(["dev", "lab", "stage", "prod"]);
const MTLS_PROFILES = new Set(["mtls-service", "mtls-device", "mesh-strict-mtls"]);
const RAW_SECRET_FLAGS = new Set([
  "--token",
  "--password",
  "--private-key",
  "--privateKey",
  "--key-material",
  "--keyMaterial",
  "--seed",
  "--random-seed",
  "--randomSeed",
  "--raw-entropy",
]);

export const SETUP_HELP = `${commandText("setup")}

Usage:
  ${commandText("setup")} [--output <path>] [--environment dev|lab|stage|prod] [--app-id <id>] [--render-target envoy|nginx|haproxy|stunnel|kubernetes]
  ${commandText("setup")} --yes --output <path> [--force]
  ${commandText("setup")} --environment prod --profile mtls-service --cert-file <path> --key-file <path> --ca-file <path>
  ${commandText("setup", "--help")}

Creates ${BRAND.configFileName} with safe defaults and file path references only.
Raw secrets, private keys, tokens, random seeds, and entropy bytes are not accepted.
`;

export async function runSetupCommand(args, io) {
  if (args.includes("--help") || args.includes("-h")) {
    write(io.stdout, SETUP_HELP);
    return 0;
  }

  const parsed = parseSetupArgs(args);
  if (parsed.error) {
    writeSetupError(io.stderr, parsed.error, parsed.json);
    return 2;
  }

  let setup;
  if (parsed.yes) {
    setup = buildSetupFromParsed(parsed);
  } else {
    setup = await promptForSetup(parsed, io);
  }

  if (setup.error) {
    writeSetupError(io.stderr, setup.error, parsed.json);
    return 2;
  }

  if (existsSync(parsed.outputPath) && !parsed.force) {
    writeSetupError(
      io.stderr,
      `${parsed.outputPath} already exists; rerun with --force to overwrite it`,
      parsed.json,
    );
    return 2;
  }

  const configText = renderSetupConfig(setup);
  const validation = validateConfigText(configText, { source: parsed.outputPath });
  if (!validation.valid) {
    writeJson(io.stderr, {
      ok: false,
      command: "setup",
      error: {
        code: "setup_generated_config_invalid",
        message: "generated config did not pass HexShield validation",
        issues: validation.issues,
      },
    });
    return 1;
  }

  try {
    writeFileSync(parsed.outputPath, configText, {
      encoding: "utf8",
      flag: parsed.force ? "w" : "wx",
      mode: 0o600,
    });
  } catch (error) {
    writeSetupError(io.stderr, `could not write config file: ${error.message}`, parsed.json);
    return 2;
  }

  if (parsed.json) {
    writeJson(io.stdout, {
      ok: true,
      command: "setup",
      output: parsed.outputPath,
      config: {
        app_id: setup.appId,
        environment: setup.environment,
        profile: setup.profile,
        render_target: setup.renderTarget,
      },
      next: [
        commandText("doctor", "--config", parsed.outputPath),
        commandText("render", "--config", parsed.outputPath),
        commandText("audit", "--config", parsed.outputPath),
      ],
      security: {
        rawSecretsAccepted: false,
        rawSeedsAccepted: false,
        privateKeyMaterialAccepted: false,
      },
    });
  } else {
    write(
      io.stdout,
      [
        `created ${BRAND.cliName} config: ${parsed.outputPath}`,
        `next: ${commandText("doctor", "--config", parsed.outputPath)}`,
        "",
      ].join("\n"),
    );
  }

  return 0;
}

function parseSetupArgs(args) {
  const parsed = {
    outputPath: BRAND.configFileName,
    environment: undefined,
    profile: undefined,
    appId: undefined,
    endpointUrl: undefined,
    certFile: undefined,
    keyFile: undefined,
    caFile: undefined,
    renderTarget: undefined,
    force: false,
    yes: false,
    json: false,
  };

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (RAW_SECRET_FLAGS.has(arg)) {
      return { error: "raw secrets, private keys, seeds, and entropy bytes are not accepted by setup" };
    }

    if (arg === "--output" || arg === "-o") {
      parsed.outputPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = normalizeLower(nextValue(args, index));
      index += 1;
    } else if (arg === "--profile") {
      parsed.profile = normalizeLower(nextValue(args, index));
      index += 1;
    } else if (arg === "--app-id") {
      parsed.appId = nextValue(args, index);
      index += 1;
    } else if (arg === "--endpoint-url") {
      parsed.endpointUrl = nextValue(args, index);
      index += 1;
    } else if (arg === "--cert-file") {
      parsed.certFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--key-file") {
      parsed.keyFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--ca-file" || arg === "--trust-bundle") {
      parsed.caFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--render-target") {
      parsed.renderTarget = normalizeLower(nextValue(args, index));
      index += 1;
    } else if (arg === "--force") {
      parsed.force = true;
    } else if (arg === "--yes" || arg === "-y") {
      parsed.yes = true;
    } else if (arg === "--json") {
      parsed.json = true;
    } else {
      return { error: `unknown setup option: ${arg}` };
    }
  }

  if (!parsed.outputPath) {
    return { error: "setup --output requires a path" };
  }

  for (const [name, value] of Object.entries(parsed)) {
    if (typeof value === "string" && looksLikeRawSecret(value)) {
      return { error: `${name} looks like raw secret material; provide a file path or safe config value instead` };
    }
  }

  return parsed;
}

async function promptForSetup(parsed, io) {
  const stdin = io.stdin ?? process.stdin;
  if (!stdin?.isTTY) {
    return {
      error: "setup is interactive; rerun with --yes and explicit flags for non-interactive use",
    };
  }

  const rl = createInterface({
    input: stdin,
    output: io.stdout,
  });

  try {
    const environment = normalizeLower(
      await ask(rl, "Environment", parsed.environment ?? "dev"),
    );
    const defaultProfile = defaultProfileForEnvironment(environment);
    const profile = normalizeLower(
      await ask(rl, "Profile", parsed.profile ?? defaultProfile),
    );
    const appId = await ask(rl, "Application id", parsed.appId ?? defaultAppId(environment));
    const renderTarget = normalizeLower(
      await ask(rl, "Render target", parsed.renderTarget ?? (MTLS_PROFILES.has(profile) ? "nginx" : "")),
    );
    const endpointUrl = needsPlainHttpEndpoint(profile)
      ? await ask(rl, "Local endpoint URL", parsed.endpointUrl ?? "http://127.0.0.1:8080")
      : parsed.endpointUrl;
    const certFile = MTLS_PROFILES.has(profile)
      ? await ask(rl, "Client certificate file", parsed.certFile ?? "")
      : parsed.certFile;
    const keyFile = MTLS_PROFILES.has(profile)
      ? await ask(rl, "Client private key file path", parsed.keyFile ?? "")
      : parsed.keyFile;
    const caFile = MTLS_PROFILES.has(profile)
      ? await ask(rl, "CA/trust bundle file", parsed.caFile ?? "")
      : parsed.caFile;
    const confirmation = normalizeLower(await ask(rl, `Write ${parsed.outputPath}`, "yes"));
    if (!["y", "yes"].includes(confirmation)) {
      return { error: "setup cancelled" };
    }

    return normalizeSetup({
      ...parsed,
      environment,
      profile,
      appId,
      endpointUrl,
      certFile,
      keyFile,
      caFile,
      renderTarget,
    });
  } finally {
    rl.close();
  }
}

function buildSetupFromParsed(parsed) {
  const environment = parsed.environment ?? "dev";
  const profile = parsed.profile ?? defaultProfileForEnvironment(environment);
  return normalizeSetup({
    ...parsed,
    environment,
    profile,
    appId: parsed.appId ?? defaultAppId(environment),
    endpointUrl: parsed.endpointUrl,
    renderTarget: parsed.renderTarget ?? (MTLS_PROFILES.has(profile) ? "nginx" : undefined),
  });
}

function normalizeSetup(input) {
  const environment = normalizeLower(input.environment);
  const profile = normalizeLower(input.profile);
  const renderTarget = normalizeLower(input.renderTarget);
  const appId = normalizeString(input.appId);
  const endpointUrl = normalizeString(input.endpointUrl);
  const certFile = normalizeString(input.certFile);
  const keyFile = normalizeString(input.keyFile);
  const caFile = normalizeString(input.caFile);

  if (!ENVIRONMENTS.has(environment)) {
    return { error: "environment must be one of dev, lab, stage, prod" };
  }

  if (!appId) {
    return { error: "app id is required" };
  }

  if (renderTarget && !ALL_RENDER_TARGETS.includes(renderTarget)) {
    return { error: `render target must be one of ${ALL_RENDER_TARGETS.join(", ")}` };
  }

  if (MTLS_PROFILES.has(profile)) {
    const missing = [];
    if (!certFile) {
      missing.push("--cert-file");
    }
    if (!keyFile) {
      missing.push("--key-file");
    }
    if (!caFile) {
      missing.push("--ca-file");
    }
    if (missing.length > 0) {
      return {
        error: `mTLS setup requires path references for ${missing.join(", ")}`,
      };
    }
  }

  return {
    environment,
    profile,
    appId,
    endpointUrl: endpointUrl || defaultEndpointForProfile(profile),
    certFile,
    keyFile,
    caFile,
    renderTarget,
  };
}

function renderSetupConfig(setup) {
  const lines = [
    `${BRAND.configRootKey}:`,
    "  version: v1alpha1",
    `  app_id: ${safeYamlScalar(setup.appId)}`,
    `  environment: ${setup.environment}`,
    `  profile: ${setup.profile}`,
    "",
  ];
  if (setup.renderTarget) {
    lines.push(
      "  metadata:",
      `    render_target: ${setup.renderTarget}`,
      "",
    );
  }

  lines.push("  tls_policy:");

  if (needsPlainHttpEndpoint(setup.profile)) {
    lines.push(
      "    min_version: TLS1.2",
      "    verify_server_name: true",
      "    allow_plain_http: true",
      `    endpoint_url: ${safeYamlScalar(setup.endpointUrl)}`,
      "",
      "  mtls:",
      "    enabled: false",
      "    client_auth: none",
    );
  } else if (MTLS_PROFILES.has(setup.profile)) {
    lines.push(
      "    min_version: TLS1.3",
      "    allow_tls12_fallback: false",
      "    verify_server_name: true",
      "    production_http_allowed: false",
      "",
      "  mtls:",
      "    enabled: true",
      "    client_auth: required",
      "    verify_client_certificate: true",
      `    cert_file: ${safeYamlScalar(setup.certFile)}`,
      `    key_file: ${safeYamlScalar(setup.keyFile)}`,
      `    ca_file: ${safeYamlScalar(setup.caFile)}`,
    );
  } else {
    lines.push(
      "    min_version: TLS1.3",
      "    allow_tls12_fallback: false",
      "    verify_server_name: true",
      "    production_http_allowed: false",
      "",
      "  mtls:",
      "    enabled: false",
      "    client_auth: none",
    );
  }

  return `${lines.join("\n")}\n`;
}

async function ask(rl, label, defaultValue) {
  const suffix = defaultValue ? ` [${defaultValue}]` : "";
  const answer = await rl.question(`${label}${suffix}: `);
  return answer.trim() || defaultValue;
}

function defaultProfileForEnvironment(environment) {
  return environment === "prod" || environment === "stage" ? "mtls-service" : "dev-local";
}

function defaultAppId(environment) {
  return environment === "prod" || environment === "stage" ? "hexshield-app" : "hexshield-app-dev";
}

function defaultEndpointForProfile(profile) {
  return needsPlainHttpEndpoint(profile) ? "http://127.0.0.1:8080" : undefined;
}

function needsPlainHttpEndpoint(profile) {
  return profile === "dev-local";
}

function nextValue(args, index) {
  const value = args[index + 1];
  return value && !value.startsWith("--") ? value : undefined;
}

function normalizeString(value) {
  return typeof value === "string" ? value.trim() : "";
}

function normalizeLower(value) {
  return normalizeString(value).toLowerCase();
}

function safeYamlScalar(value) {
  return normalizeString(value).replace(/[\r\n]/gu, " ").trim();
}

function looksLikeRawSecret(value) {
  return new RegExp([
    "-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "Authorization:\\s*Bearer",
    "raw-acme-" + "dns01-value",
    "dry-run-" + "dns01-txt-value",
    "seed\\s*[:=]",
    "randomSeed\\s*[:=]",
    "keyMaterial\\s*[:=]",
  ].join("|"), "iu").test(value);
}

function writeSetupError(stream, message, json) {
  if (json) {
    writeJson(stream, {
      ok: false,
      command: "setup",
      error: {
        code: "setup_cli_error",
        message,
      },
    });
    return;
  }

  write(stream, `${message}\nRun '${commandText("setup", "--help")}'.\n`);
}

function writeJson(stream, input) {
  stream.write(`${JSON.stringify(redactObject(input), null, 2)}\n`);
}

function write(stream, input) {
  stream.write(redactSensitive(input));
}
