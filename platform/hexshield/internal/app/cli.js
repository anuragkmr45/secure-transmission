import { redactSensitive } from "../logging/redaction.js";
import { validateConfigFile } from "../config/loader.js";
import { version } from "../version/version.js";
import { BRAND, commandText } from "../brand/identity.js";
import { runSetupCommand, SETUP_HELP } from "./setup-cli.js";
import { runDoctorCommand, DOCTOR_HELP } from "./doctor-cli.js";
import { runDnsCommand, DNS_HELP } from "./dns-cli.js";
import { runCertCommand, CERT_HELP } from "./cert-cli.js";
import { runRenderCommand, RENDER_HELP } from "./render-cli.js";
import { runNativeCommand, NATIVE_HELP } from "./native-cli.js";
import { runPackageCommand, PACKAGE_HELP } from "./package-cli.js";
import { runAuditCommand, AUDIT_HELP } from "./audit-cli.js";
import { runDeviceCommand, DEVICE_HELP } from "./device-cli.js";
import { runEntropyCommand, ENTROPY_HELP } from "./entropy-cli.js";

const ROOT_HELP = `${BRAND.productName} ${BRAND.cliName} CLI

Usage:
  ${BRAND.cliName} <command> [options]

Commands:
  setup               Create ${BRAND.configFileName} with guided safe defaults.
  doctor              Run a friendly local health check.
  check               Alias for doctor.
  render              Render proxy and sidecar configurations.
  audit               Run security audit checks and CI gates.

Advanced commands:
  version             Print the CLI version.
  validate            Validate ${BRAND.configFileName} policy and schema.
  native              Generate native protocol TLS helper configs.
  package             Create and verify offline air-gap bundles.
  dns                 Run HexDNS DNS-01 and application-record diagnostics.
  cert --help         Show certificate command group help.
  device              Plan device enrollment and targeted revocation.
  entropy             Inspect QRNG OS-HWRNG entropy evidence.

Security posture:
  Production traffic must use HTTPS or mTLS.
  HexDNS integration must use the Manager API only.
  Secrets, tokens, private keys, and raw ACME DNS-01 values must never be logged.

S17A status:
  Config validation, central redaction/safe logging, secure transport policy helpers,
  the generic DNS provider interface, the HexDNS DNS-01 adapter, and HexDNS
  contract tests are implemented. DNS CLI commands and step-ca config validation
  skeleton are implemented. Certificate DNS-01 dry-run orchestration and local
  certificate material inspection are implemented. Proxy/sidecar renderer
  foundations are implemented. Native TLS helper configs are implemented for
  PostgreSQL, Valkey, MinIO/S3, NATS, and MQTT. Kubernetes cert-manager DNS01
  webhook design rendering is implemented. Offline air-gap bundle creation,
  checksum/SBOM verification, exact bundle membership checks, local signed
  release-attestation verification, and safe package metrics are implemented.
  Security audit checks and CI gate evidence are implemented.
  Device identity planning, enrollment CLI shape, and targeted denylist
  revocation are implemented.
  GA readiness gate framework, redacted evidence template, and local validator
  are implemented.
`;

const COMMAND_HELP = {
  setup: SETUP_HELP,
  doctor: DOCTOR_HELP,
  check: DOCTOR_HELP,
  validate: `${commandText("validate")}

Usage:
  ${commandText("validate")} --config <path> [--environment dev|lab|stage|prod] [--json]
  ${commandText("validate", "--help")}

Validates ${BRAND.configFileName} against the S1 schema and production policy gates.
Failure output lists paths and actionable messages without printing secret values.
`,
  render: RENDER_HELP,
  native: NATIVE_HELP,
  package: PACKAGE_HELP,
  dns: DNS_HELP,
  cert: CERT_HELP,
  audit: AUDIT_HELP,
  device: DEVICE_HELP,
  entropy: ENTROPY_HELP,
};

export async function run(args, io) {
  const [command, ...rest] = args;

  if (!command || command === "--help" || command === "-h" || command === "help") {
    write(io.stdout, ROOT_HELP);
    return 0;
  }

  if (command === "version" || command === "--version" || command === "-v") {
    write(io.stdout, `${BRAND.cliName} ${version}\n`);
    return 0;
  }

  if (command === "setup") {
    return runSetupCommand(rest, io);
  }

  if (command === "doctor" || command === "check") {
    return runDoctorCommand(rest, io, { commandName: command });
  }

  if (command === "validate") {
    return validateCommand(rest, io);
  }

  if (command === "render") {
    return runRenderCommand(rest, io);
  }

  if (command === "native") {
    return runNativeCommand(rest, io);
  }

  if (command === "package") {
    return runPackageCommand(rest, io);
  }

  if (command === "dns") {
    return runDnsCommand(rest, io);
  }

  if (command === "cert") {
    return runCertCommand(rest, io);
  }

  if (command === "audit") {
    return runAuditCommand(rest, io);
  }

  if (command === "device") {
    return runDeviceCommand(rest, io);
  }

  if (command === "entropy") {
    return runEntropyCommand(rest, io);
  }

  if (Object.hasOwn(COMMAND_HELP, command)) {
    if (rest.length === 0 || rest.includes("--help") || rest.includes("-h")) {
      write(io.stdout, COMMAND_HELP[command]);
      return 0;
    }

    write(io.stderr, `${command} is a placeholder in S0. Run '${commandText(command, "--help")}'.\n`);
    return 2;
  }

  write(io.stderr, redactSensitive(`unknown command: ${command}\nRun '${commandText("--help")}'.\n`));
  return 2;
}

function validateCommand(args, io) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    write(io.stdout, COMMAND_HELP.validate);
    return 0;
  }

  const parsed = parseValidateArgs(args);
  if (parsed.error) {
    write(io.stderr, `${parsed.error}\nRun '${commandText("validate", "--help")}'.\n`);
    return 2;
  }

  let result;
  try {
    result = validateConfigFile(parsed.configPath, {
      environment: parsed.environment,
      format: parsed.format,
    });
  } catch (error) {
    write(io.stderr, `could not read config file: ${redactSensitive(error.message)}\n`);
    return 2;
  }

  if (!result.valid) {
    const output = parsed.json
      ? JSON.stringify({ valid: false, issues: result.issues }, null, 2) + "\n"
      : formatIssues(result.issues);
    write(io.stderr, output);
    return 1;
  }

  const summary = {
    valid: true,
    app_id: result.config.app_id,
    environment: result.config.environment,
    profile: result.config.profile,
    policy: result.policy,
  };

  if (parsed.json) {
    write(io.stdout, JSON.stringify(summary, null, 2) + "\n");
  } else {
    write(
      io.stdout,
      `valid ${BRAND.cliName} config: ${summary.app_id} (${summary.environment}, ${summary.profile})\n`,
    );
  }

  return 0;
}

function parseValidateArgs(args) {
  const parsed = { configPath: null, environment: undefined, json: false, format: undefined };
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--config" || arg === "-c") {
      parsed.configPath = args[index + 1];
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = args[index + 1];
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else if (arg === "--format") {
      parsed.format = args[index + 1];
      index += 1;
    } else {
      return { error: `unknown validate option: ${arg}` };
    }
  }

  if (!parsed.configPath) {
    return { error: "missing required --config <path>" };
  }

  return parsed;
}

function formatIssues(issues) {
  const lines = [`invalid ${BRAND.cliName} config`];
  for (const item of issues) {
    lines.push(`- ${item.path}: ${item.message}`);
  }

  return `${lines.join("\n")}\n`;
}

function write(stream, value) {
  stream.write(redactSensitive(value));
}
