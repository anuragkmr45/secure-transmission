import { readFileSync } from "node:fs";

import { validateConfigFile } from "../config/loader.js";
import { createHexDnsProvider, HEXDNS_PROVIDER_NAME } from "../dns/hexdns/client.js";
import {
  HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
  createHexDnsApplicationRecordsClient,
} from "../integrations/hexdns/application-records.js";
import { REDACTED, isSensitiveKey, redactError, redactSensitive } from "../logging/redaction.js";

export const DNS_HELP = `hexshield dns

Usage:
  hexshield dns capabilities --provider hexdns --config <path> [--environment prod] [--json]
  hexshield dns present --provider hexdns --config <path> --zone <zone> --fqdn <fqdn> --challenge-fqdn <fqdn> --value-file <path> [--ttl 60] [--json]
  hexshield dns check --provider hexdns --config <path> --zone <zone> --challenge-fqdn <fqdn> --value-file <path> [--timeout-seconds 120] [--json]
  hexshield dns cleanup --provider hexdns --config <path> --zone <zone> --challenge-fqdn <fqdn> --value-file <path> [--json]
  hexshield dns cleanup-stale --provider hexdns --config <path> --zone <zone> --older-than-seconds <seconds> [--json]
  hexshield dns app-record-capabilities --provider hexdns --config <path> [--json]
  hexshield dns app-record-request --provider hexdns --config <path> --zone <zone> --fqdn <fqdn> --record-type A|AAAA|CNAME --record-value <value> --application-id <id> --application-generation <n> --owner <owner> --site <site> --gateway-cluster <id> --ttl <seconds> --idempotency-key <key> [--cname-approved] [--json]
  hexshield dns app-record-release --provider hexdns --config <path> --change-id <id> --zone <zone> --fqdn <fqdn> --record-type A|AAAA|CNAME --record-value <value> --application-id <id> --application-generation <n> --gateway-cluster <id> --idempotency-key <key> [--release-reason <reason>] [--json]
  hexshield dns app-record-change --provider hexdns --config <path> --change-id <id> --fqdn <fqdn> --record-type A|AAAA|CNAME [--json]
  hexshield dns app-record-observed --provider hexdns --config <path> --change-id <id> --fqdn <fqdn> --record-type A|AAAA|CNAME [--json]
  hexshield dns app-record-authoritative --provider hexdns --config <path> --change-id <id> --fqdn <fqdn> --record-type A|AAAA|CNAME [--json]
  hexshield dns --help

Security:
  Raw DNS-01 TXT values must be provided with --value-file and are never printed.
  HexDNS integration uses the Manager API only.
  --mock-response-file is for lab/offline verification only and does not contact HexDNS.
`;

const DNS_COMMANDS = new Set([
  "capabilities",
  "present",
  "check",
  "cleanup",
  "cleanup-stale",
  "app-record-capabilities",
  "app-record-request",
  "app-record-release",
  "app-record-change",
  "app-record-observed",
  "app-record-authoritative",
]);
const VALUE_FILE_COMMANDS = new Set(["present", "check", "cleanup"]);
const APP_RECORD_COMMANDS = new Set(["app-record-capabilities", "app-record-request", "app-record-release", "app-record-change", "app-record-observed", "app-record-authoritative"]);

export async function runDnsCommand(args, io) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    write(io.stdout, DNS_HELP);
    return 0;
  }

  const parsed = parseDnsArgs(args);
  if (parsed.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "dns",
      error: {
        code: "dns_cli_usage_error",
        message: parsed.error,
      },
    });
    return 2;
  }

  let value;
  const knownSensitiveValues = [];
  if (VALUE_FILE_COMMANDS.has(parsed.command)) {
    try {
      value = readValueFile(parsed.valueFile);
      knownSensitiveValues.push(value);
    } catch (error) {
      writeJson(io.stderr, {
        ok: false,
        command: `dns ${parsed.command}`,
        error: {
          code: "dns_cli_value_file_error",
          message: redactSensitive(error.message),
        },
      });
      return 2;
    }
  }

  const providerLoad = APP_RECORD_COMMANDS.has(parsed.command)
    ? loadApplicationRecordsClient(parsed)
    : loadDnsProvider(parsed);
  if (providerLoad.error) {
    writeJson(io.stderr, {
      ok: false,
      command: `dns ${parsed.command}`,
      error: providerLoad.error,
    }, { knownSensitiveValues });
    return providerLoad.exitCode;
  }

  try {
    const result = APP_RECORD_COMMANDS.has(parsed.command)
      ? await executeApplicationRecordCommand(providerLoad.client, parsed)
      : await executeDnsCommand(providerLoad.provider, parsed, value);
    writeJson(io.stdout, {
      ok: true,
      command: `dns ${parsed.command}`,
      provider: HEXDNS_PROVIDER_NAME,
      ...(APP_RECORD_COMMANDS.has(parsed.command) ? { contract_version: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION } : {}),
      mocked: Boolean(parsed.mockResponseFile),
      result,
    }, { knownSensitiveValues });
    return 0;
  } catch (error) {
    const safeError = typeof error.toJSON === "function" ? error.toJSON() : redactError(error, { knownSensitiveValues });
    writeJson(io.stderr, {
      ok: false,
      command: `dns ${parsed.command}`,
      provider: HEXDNS_PROVIDER_NAME,
      mocked: Boolean(parsed.mockResponseFile),
      error: safeError,
    }, { knownSensitiveValues });
    return safeError.code === "hexdns_dns01_not_propagated" ? 3 : 1;
  }
}

function parseDnsArgs(args) {
  const command = args[0];
  if (!DNS_COMMANDS.has(command)) {
    return { error: "unknown dns command; run 'hexshield dns --help'" };
  }

  const parsed = {
    command,
    provider: HEXDNS_PROVIDER_NAME,
    configPath: null,
    environment: undefined,
    json: true,
    mockResponseFile: null,
    zone: undefined,
    fqdn: undefined,
    challengeFqdn: undefined,
    valueFile: undefined,
    ttl: undefined,
    timeoutSeconds: undefined,
    olderThanSeconds: undefined,
    idempotencyKey: undefined,
    applicationId: undefined,
    applicationGeneration: undefined,
    owner: undefined,
    site: undefined,
    gatewayCluster: undefined,
    recordType: undefined,
    recordValue: undefined,
    changeId: undefined,
    releaseReason: undefined,
    cnameApproved: false,
  };

  for (let index = 1; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--config" || arg === "-c") {
      parsed.configPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--environment" || arg === "--env") {
      parsed.environment = nextValue(args, index);
      index += 1;
    } else if (arg === "--provider") {
      parsed.provider = nextValue(args, index);
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
    } else if (arg === "--mock-response-file") {
      parsed.mockResponseFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--zone") {
      parsed.zone = nextValue(args, index);
      index += 1;
    } else if (arg === "--fqdn") {
      parsed.fqdn = nextValue(args, index);
      index += 1;
    } else if (arg === "--challenge-fqdn") {
      parsed.challengeFqdn = nextValue(args, index);
      index += 1;
    } else if (arg === "--value-file") {
      parsed.valueFile = nextValue(args, index);
      index += 1;
    } else if (arg === "--ttl") {
      parsed.ttl = parsePositiveInteger(nextValue(args, index), "ttl");
      index += 1;
    } else if (arg === "--application-id") {
      parsed.applicationId = nextValue(args, index);
      index += 1;
    } else if (arg === "--application-generation") {
      parsed.applicationGeneration = parsePositiveInteger(nextValue(args, index), "application-generation");
      index += 1;
    } else if (arg === "--owner") {
      parsed.owner = nextValue(args, index);
      index += 1;
    } else if (arg === "--site") {
      parsed.site = nextValue(args, index);
      index += 1;
    } else if (arg === "--gateway-cluster") {
      parsed.gatewayCluster = nextValue(args, index);
      index += 1;
    } else if (arg === "--record-type") {
      parsed.recordType = nextValue(args, index);
      index += 1;
    } else if (arg === "--record-value") {
      parsed.recordValue = nextValue(args, index);
      index += 1;
    } else if (arg === "--change-id") {
      parsed.changeId = nextValue(args, index);
      index += 1;
    } else if (arg === "--release-reason") {
      parsed.releaseReason = nextValue(args, index);
      index += 1;
    } else if (arg === "--cname-approved") {
      parsed.cnameApproved = true;
    } else if (arg === "--timeout-seconds") {
      parsed.timeoutSeconds = parsePositiveInteger(nextValue(args, index), "timeout-seconds");
      index += 1;
    } else if (arg === "--older-than-seconds") {
      parsed.olderThanSeconds = parsePositiveInteger(nextValue(args, index), "older-than-seconds");
      index += 1;
    } else if (arg === "--idempotency-key") {
      parsed.idempotencyKey = nextValue(args, index);
      index += 1;
    } else if (arg === "--value" || arg === "--expected-value") {
      return { error: "raw DNS-01 TXT values must be provided with --value-file" };
    } else {
      return { error: "unknown dns option; run 'hexshield dns --help'" };
    }
  }

  if (parsed.provider !== HEXDNS_PROVIDER_NAME) {
    return { error: "S7 supports only --provider hexdns" };
  }

  if (!parsed.configPath) {
    return { error: "missing required --config <path>" };
  }

  if (parsed.ttl?.error) {
    return { error: parsed.ttl.error };
  }

  if (parsed.timeoutSeconds?.error) {
    return { error: parsed.timeoutSeconds.error };
  }

  if (parsed.olderThanSeconds?.error) {
    return { error: parsed.olderThanSeconds.error };
  }

  if (parsed.applicationGeneration?.error) {
    return { error: parsed.applicationGeneration.error };
  }

  return validateDnsCommandArgs(parsed);
}

function validateDnsCommandArgs(parsed) {
  if (APP_RECORD_COMMANDS.has(parsed.command)) {
    return validateApplicationRecordCommandArgs(parsed);
  }

  if (VALUE_FILE_COMMANDS.has(parsed.command) && !parsed.valueFile) {
    return { error: `dns ${parsed.command} requires --value-file <path>` };
  }

  if (["present", "check", "cleanup"].includes(parsed.command)) {
    if (!parsed.zone) {
      return { error: `dns ${parsed.command} requires --zone <zone>` };
    }

    if (!parsed.challengeFqdn) {
      return { error: `dns ${parsed.command} requires --challenge-fqdn <fqdn>` };
    }
  }

  if (parsed.command === "present" && !parsed.fqdn) {
    return { error: "dns present requires --fqdn <fqdn>" };
  }

  if (parsed.command === "cleanup-stale") {
    if (!parsed.zone) {
      return { error: "dns cleanup-stale requires --zone <zone>" };
    }

    if (!Number.isInteger(parsed.olderThanSeconds)) {
      return { error: "dns cleanup-stale requires --older-than-seconds <seconds>" };
    }
  }

  return parsed;
}

function validateApplicationRecordCommandArgs(parsed) {
  if (parsed.command === "app-record-capabilities") {
    return parsed;
  }

  if (parsed.command === "app-record-request") {
    const required = [
      ["zone", parsed.zone],
      ["fqdn", parsed.fqdn],
      ["record-type", parsed.recordType],
      ["record-value", parsed.recordValue],
      ["application-id", parsed.applicationId],
      ["application-generation", parsed.applicationGeneration],
      ["owner", parsed.owner],
      ["site", parsed.site],
      ["gateway-cluster", parsed.gatewayCluster],
      ["ttl", parsed.ttl],
      ["idempotency-key", parsed.idempotencyKey],
    ];
    const missing = required.filter(([, value]) => value === undefined || value === null || value === "").map(([name]) => `--${name}`);
    if (missing.length > 0) {
      return { error: `dns ${parsed.command} requires ${missing.join(", ")}` };
    }
    return parsed;
  }

  if (parsed.command === "app-record-release") {
    const required = [
      ["change-id", parsed.changeId],
      ["zone", parsed.zone],
      ["fqdn", parsed.fqdn],
      ["record-type", parsed.recordType],
      ["record-value", parsed.recordValue],
      ["application-id", parsed.applicationId],
      ["application-generation", parsed.applicationGeneration],
      ["gateway-cluster", parsed.gatewayCluster],
      ["idempotency-key", parsed.idempotencyKey],
    ];
    const missing = required.filter(([, value]) => value === undefined || value === null || value === "").map(([name]) => `--${name}`);
    if (missing.length > 0) {
      return { error: `dns ${parsed.command} requires ${missing.join(", ")}` };
    }
    return parsed;
  }

  const missing = [
    ["change-id", parsed.changeId],
    ["fqdn", parsed.fqdn],
    ["record-type", parsed.recordType],
  ].filter(([, value]) => value === undefined || value === null || value === "").map(([name]) => `--${name}`);
  if (missing.length > 0) {
    return { error: `dns ${parsed.command} requires ${missing.join(", ")}` };
  }

  return parsed;
}

function loadDnsProvider(parsed) {
  let result;
  try {
    result = validateConfigFile(parsed.configPath, {
      environment: parsed.environment,
    });
  } catch (error) {
    return {
      exitCode: 2,
      error: {
        code: "dns_cli_config_read_error",
        message: redactSensitive(error.message),
      },
    };
  }

  if (!result.valid) {
    return {
      exitCode: 1,
      error: {
        code: "dns_cli_config_invalid",
        message: "HexShield config is invalid",
        issues: result.issues,
      },
    };
  }

  if (result.config.dns?.provider !== HEXDNS_PROVIDER_NAME) {
    return {
      exitCode: 1,
      error: {
        code: "dns_cli_provider_unsupported",
        message: "S7 DNS CLI supports only HexDNS",
      },
    };
  }

  try {
    return {
      provider: createHexDnsProvider({ hex_shield: result.config }, {
        fetchImpl: parsed.mockResponseFile ? createMockFetch(parsed.mockResponseFile) : undefined,
        checkMaxAttempts: parsed.mockResponseFile ? 1 : undefined,
      }),
    };
  } catch (error) {
    return {
      exitCode: 1,
      error: typeof error.toJSON === "function" ? error.toJSON() : redactError(error),
    };
  }
}

function loadApplicationRecordsClient(parsed) {
  let result;
  try {
    result = validateConfigFile(parsed.configPath, {
      environment: parsed.environment,
    });
  } catch (error) {
    return {
      exitCode: 2,
      error: {
        code: "dns_cli_config_read_error",
        message: redactSensitive(error.message),
      },
    };
  }

  if (!result.valid) {
    return {
      exitCode: 1,
      error: {
        code: "dns_cli_config_invalid",
        message: "HexShield config is invalid",
        issues: result.issues,
      },
    };
  }

  if (result.config.dns?.provider !== HEXDNS_PROVIDER_NAME) {
    return {
      exitCode: 1,
      error: {
        code: "dns_cli_provider_unsupported",
        message: "HexDNS application-record diagnostics support only HexDNS",
      },
    };
  }

  try {
    return {
      client: createHexDnsApplicationRecordsClient({
        enabled: true,
        managerApiUrl: result.config.dns?.manager_api_url,
        tokenFile: result.config.dns?.auth?.token_file,
        allowHttp: result.policy?.allowPlainHttp === true || result.config.dns?.transport_profile === "dev-local",
        fetchImpl: parsed.mockResponseFile ? createMockFetch(parsed.mockResponseFile) : undefined,
      }),
    };
  } catch (error) {
    return {
      exitCode: 1,
      error: typeof error.toJSON === "function" ? error.toJSON() : redactError(error),
    };
  }
}

function executeDnsCommand(provider, parsed, value) {
  if (parsed.command === "capabilities") {
    return provider.capabilities();
  }

  if (parsed.command === "present") {
    return provider.present({
      zone: parsed.zone,
      fqdn: parsed.fqdn,
      challengeFqdn: parsed.challengeFqdn,
      value,
      ttl: parsed.ttl,
      idempotencyKey: parsed.idempotencyKey,
    });
  }

  if (parsed.command === "check") {
    return provider.check({
      zone: parsed.zone,
      challengeFqdn: parsed.challengeFqdn,
      expectedValue: value,
      timeoutSeconds: parsed.timeoutSeconds,
      idempotencyKey: parsed.idempotencyKey,
    });
  }

  if (parsed.command === "cleanup") {
    return provider.cleanup({
      zone: parsed.zone,
      challengeFqdn: parsed.challengeFqdn,
      value,
      idempotencyKey: parsed.idempotencyKey,
    });
  }

  return provider.cleanupStale({
    zone: parsed.zone,
    olderThanSeconds: parsed.olderThanSeconds,
    idempotencyKey: parsed.idempotencyKey,
  });
}

async function executeApplicationRecordCommand(client, parsed) {
  let result;
  if (parsed.command === "app-record-capabilities") {
    result = await client.GetCapabilities();
  } else if (parsed.command === "app-record-request") {
    result = await client.RequestApplicationRecord({
      serviceIdentity: "hexshield-cli",
      applicationId: parsed.applicationId,
      applicationGeneration: String(parsed.applicationGeneration),
      applicationOwner: parsed.owner,
      environment: parsed.environment ?? "unknown",
      site: parsed.site,
      zone: parsed.zone,
      fqdn: parsed.fqdn,
      recordType: parsed.recordType,
      values: [parsed.recordValue],
      gatewayClusterId: parsed.gatewayCluster,
      approvedGatewayVIPs: [parsed.recordValue],
      ttl: parsed.ttl,
      correlationId: parsed.idempotencyKey,
      requestExpiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      ...(String(parsed.recordType).toUpperCase() === "CNAME" ? { cnameApproved: parsed.cnameApproved } : {}),
      approvalContext: {
        approvalId: "cli-diagnostic",
        approvedBy: "hexshield-cli",
        reason: "operator diagnostic application-record request",
      },
      idempotencyKey: parsed.idempotencyKey,
    });
  } else if (parsed.command === "app-record-release") {
    result = await client.ReleaseApplicationRecord({
      serviceIdentity: "hexshield-cli",
      applicationId: parsed.applicationId,
      applicationGeneration: String(parsed.applicationGeneration),
      zone: parsed.zone,
      fqdn: parsed.fqdn,
      recordType: parsed.recordType,
      values: [parsed.recordValue],
      gatewayClusterId: parsed.gatewayCluster,
      changeId: parsed.changeId,
      correlationId: parsed.idempotencyKey,
      releaseReason: parsed.releaseReason ?? "operator_diagnostic_release",
      idempotencyKey: parsed.idempotencyKey,
    });
  } else {
    const filters = {
      fqdn: parsed.fqdn,
      recordType: parsed.recordType,
    };
    if (parsed.command === "app-record-change") {
      result = await client.GetApplicationRecordChange(parsed.changeId, filters);
    } else if (parsed.command === "app-record-observed") {
      result = await client.GetApplicationRecordObservedState(parsed.changeId, filters);
    } else {
      result = await client.GetAuthoritativeVerification(parsed.changeId, filters);
    }
  }
  return sanitizeApplicationRecordCliResult(result);
}

function sanitizeApplicationRecordCliResult(value) {
  if (Array.isArray(value)) {
    return value.map(sanitizeApplicationRecordCliResult);
  }
  if (!value || typeof value !== "object") {
    return value;
  }
  return Object.fromEntries(
    Object.entries(value)
      .filter(([key]) => !isSensitiveKey(key) && key !== "raw")
      .map(([key, entry]) => [key, sanitizeApplicationRecordCliResult(entry)]),
  );
}

function createMockFetch(mockResponseFile) {
  const text = readFileSync(mockResponseFile, "utf8");
  const document = JSON.parse(text);
  const responses = Array.isArray(document.responses)
    ? [...document.responses]
    : [document];

  return async () => {
    const response = responses.shift();
    if (!response) {
      throw new Error("mock response file did not include enough responses");
    }

    const status = Number.isInteger(response.status) ? response.status : 200;
    const body = Object.hasOwn(response, "body") ? response.body : response;
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: {
        get(name) {
          return String(name).toLowerCase() === "content-type" ? "application/json" : undefined;
        },
      },
      async json() {
        return body;
      },
    };
  };
}

function readValueFile(filePath) {
  const value = readFileSync(filePath, "utf8").trim();
  if (!value) {
    throw new Error("DNS-01 value file is empty");
  }

  return value;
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

function writeJson(stream, value, redaction = {}) {
  stream.write(`${JSON.stringify(redactJsonValue(value, redaction), null, 2)}\n`);
}

function write(stream, value) {
  stream.write(redactSensitive(value));
}

function redactJsonValue(value, redaction, seen = new WeakSet()) {
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item, redaction, seen));
  }

  if (value instanceof Error) {
    return redactError(value, redaction);
  }

  if (!value || typeof value !== "object") {
    return typeof value === "string" ? redactSensitive(value, redaction) : value;
  }

  if (seen.has(value)) {
    return "[Circular]";
  }

  seen.add(value);
  const output = Object.fromEntries(
    Object.entries(value).map(([key, entry]) => [
      key,
      isSensitiveKey(key) ? REDACTED : redactJsonValue(entry, redaction, seen),
    ]),
  );
  seen.delete(value);
  return output;
}
