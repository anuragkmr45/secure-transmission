import { readFileSync } from "node:fs";

import {
  OfflinePackagingError,
  createOfflineBundle,
  readOfflineBundleMetrics,
  verifyOfflineBundle,
} from "../packaging/offline.js";
import { verifyReleaseAttestation } from "../packaging/release-integrity.js";
import { redactError, redactObject, redactSensitive } from "../logging/redaction.js";

export const PACKAGE_HELP = `hexshield package

Usage:
  hexshield package create --bundle-dir <path> [--source-root <path>] [--json]
  hexshield package verify --bundle-dir <path> [--json]
  hexshield package verify-signed --bundle-dir <path> --public-key <path> [--current-version <version>] [--minimum-allowed-version <version>] [--allow-rollback-to-version <version>] [--json]
  hexshield package metrics --bundle-dir <path> [--format prometheus|json]
  hexshield package --help

S14 status:
  Creates and verifies a deterministic HexShield offline bundle containing
  source artifacts, schemas, templates, docs, tests, tracker evidence,
  SHA-256 checksums, a minimal SBOM, and Prometheus text metrics.

Security:
  The package flow reads and writes local files only. It does not contact public
  internet, public DNS, public CAs, HexDNS, PowerDNS, PostgreSQL, step-ca, or
  zone files. CLI output is redacted and never prints private keys, tokens, raw
  ACME DNS-01 values, or release credentials.
`;

export function runPackageCommand(args, io) {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    write(io.stdout, PACKAGE_HELP);
    return 0;
  }

  const parsed = parsePackageArgs(args);
  if (parsed.error) {
    writeJson(io.stderr, {
      ok: false,
      command: "package",
      error: {
        code: "package_cli_usage_error",
        message: parsed.error,
      },
    });
    return 2;
  }

  try {
    if (parsed.action === "create") {
      const result = createOfflineBundle({
        bundleDir: parsed.bundleDir,
        sourceRoot: parsed.sourceRoot,
        bundleName: parsed.bundleName,
      });
      writeJson(io.stdout, { ok: true, command: "package create", result });
      return 0;
    }

    if (parsed.action === "verify") {
      const result = verifyOfflineBundle({ bundleDir: parsed.bundleDir });
      writeJson(io.stdout, { ok: result.ok, command: "package verify", result });
      return result.ok ? 0 : 1;
    }

    if (parsed.action === "verify-signed") {
      const result = verifyReleaseAttestation({
        bundleDir: parsed.bundleDir,
        publicKey: readFileSync(parsed.publicKeyPath, "utf8"),
        currentVersion: parsed.currentVersion,
        minimumAllowedVersion: parsed.minimumAllowedVersion,
        allowRollbackToVersion: parsed.allowRollbackToVersion,
      });
      writeJson(io.stdout, { ok: result.ok, command: "package verify-signed", result });
      return result.ok ? 0 : 1;
    }

    const result = readOfflineBundleMetrics({ bundleDir: parsed.bundleDir });
    if (parsed.format === "prometheus") {
      write(io.stdout, result.metricsText);
    } else {
      writeJson(io.stdout, { ok: result.ok, command: "package metrics", result });
    }
    return result.ok ? 0 : 1;
  } catch (error) {
    const safeError = error instanceof OfflinePackagingError || typeof error.toJSON === "function"
      ? error.toJSON()
      : redactError(error);
    writeJson(io.stderr, {
      ok: false,
      command: `package ${parsed.action}`,
      error: safeError,
    });
    return 1;
  }
}

function parsePackageArgs(args) {
  const action = String(args[0] ?? "").trim().toLowerCase();
  if (!["create", "verify", "verify-signed", "metrics"].includes(action)) {
    return { error: "package action must be one of create, verify, verify-signed, metrics" };
  }

  const parsed = {
    action,
    bundleDir: undefined,
    sourceRoot: undefined,
    bundleName: undefined,
    publicKeyPath: undefined,
    currentVersion: undefined,
    minimumAllowedVersion: undefined,
    allowRollbackToVersion: undefined,
    json: false,
    format: action === "metrics" ? "prometheus" : "json",
  };

  for (let index = 1; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--bundle-dir" || arg === "--bundle") {
      parsed.bundleDir = nextValue(args, index);
      index += 1;
    } else if (arg === "--source-root") {
      parsed.sourceRoot = nextValue(args, index);
      index += 1;
    } else if (arg === "--bundle-name") {
      parsed.bundleName = nextValue(args, index);
      index += 1;
    } else if (arg === "--public-key") {
      parsed.publicKeyPath = nextValue(args, index);
      index += 1;
    } else if (arg === "--current-version") {
      parsed.currentVersion = nextValue(args, index);
      index += 1;
    } else if (arg === "--minimum-allowed-version") {
      parsed.minimumAllowedVersion = nextValue(args, index);
      index += 1;
    } else if (arg === "--allow-rollback-to-version") {
      parsed.allowRollbackToVersion = nextValue(args, index);
      index += 1;
    } else if (arg === "--format") {
      parsed.format = nextValue(args, index);
      index += 1;
    } else if (arg === "--json") {
      parsed.json = true;
      parsed.format = "json";
    } else {
      return { error: "unknown package option; run 'hexshield package --help'" };
    }
  }

  if (!parsed.bundleDir) {
    return { error: "missing required --bundle-dir <path>" };
  }

  if (parsed.action === "verify-signed" && !parsed.publicKeyPath) {
    return { error: "package verify-signed requires --public-key <path>" };
  }

  if (parsed.action === "metrics" && !["prometheus", "json"].includes(parsed.format)) {
    return { error: "package metrics --format must be prometheus or json" };
  }

  return parsed;
}

function nextValue(args, index) {
  const entry = args[index + 1];
  return entry && !entry.startsWith("--") ? entry : undefined;
}

function writeJson(stream, input) {
  stream.write(`${JSON.stringify(redactObject(input), null, 2)}\n`);
}

function write(stream, input) {
  stream.write(redactSensitive(input));
}
