import { spawnSync } from "node:child_process";

import { redactObject, redactSensitive } from "../logging/redaction.js";

export const OPENSSL_MIN_PQC_VERSION = "3.5.0";
export const HYBRID_GROUPS = Object.freeze([
  "X25519MLKEM768",
  "SecP256r1MLKEM768",
  "SecP384r1MLKEM1024",
]);

export function inspectOpenSslCapabilities(options = {}) {
  const commandRunner = options.commandRunner ?? runOpenSslCommand;
  const binary = options.binary ?? "openssl";
  const versionResult = options.versionOutput
    ? { ok: true, stdout: options.versionOutput, stderr: "", status: 0 }
    : commandRunner(binary, ["version"]);

  if (!versionResult.ok) {
    return redactObject({
      opensslDetected: false,
      binary,
      version: null,
      versionAtLeastMin: false,
      supportsHybridGroups: false,
      supportsX25519MLKEM768: false,
      supportsMlKem: false,
      supportsMlDsa: false,
      supportsSlhDsa: false,
      status: "NOT_VERIFIED",
      errors: [redactSensitive(versionResult.stderr || versionResult.error || "openssl version unavailable")],
    });
  }

  const version = parseOpenSslVersion(versionResult.stdout);
  const groupOutput = options.groupOutput ?? commandOutput(commandRunner(binary, ["list", "-tls-groups"]));
  const kemOutput = options.kemOutput ?? commandOutput(commandRunner(binary, ["list", "-kem-algorithms"]));
  const signatureOutput = options.signatureOutput ?? commandOutput(commandRunner(binary, ["list", "-signature-algorithms"]));
  const combined = [groupOutput, kemOutput, signatureOutput].filter(Boolean).join("\n");
  const supportsX25519MLKEM768 = /X25519MLKEM768/i.test(combined);
  const supportsHybridGroups = HYBRID_GROUPS.some((group) => new RegExp(group, "i").test(combined));
  const supportsMlKem = /ML-?KEM/i.test(combined) || supportsHybridGroups;
  const supportsMlDsa = /ML-?DSA/i.test(combined);
  const supportsSlhDsa = /SLH-?DSA/i.test(combined);
  const versionAtLeastMin = compareVersions(version, options.minVersion ?? OPENSSL_MIN_PQC_VERSION) >= 0;

  return redactObject({
    opensslDetected: true,
    binary,
    version,
    versionAtLeastMin,
    supportsHybridGroups,
    supportsX25519MLKEM768,
    supportsMlKem,
    supportsMlDsa,
    supportsSlhDsa,
    status: versionAtLeastMin && supportsHybridGroups ? "PASS" : "NOT_VERIFIED",
    evidence: {
      versionCommand: "openssl version",
      capabilityCommandsBestEffort: true,
    },
  });
}

export function parseOpenSslVersion(output) {
  const match = String(output ?? "").match(/\bOpenSSL\s+(\d+\.\d+\.\d+)/i);
  return match ? match[1] : null;
}

export function compareVersions(left, right) {
  if (!left || !right) {
    return -1;
  }

  const leftParts = String(left).split(".").map((entry) => Number.parseInt(entry, 10));
  const rightParts = String(right).split(".").map((entry) => Number.parseInt(entry, 10));
  for (let index = 0; index < Math.max(leftParts.length, rightParts.length); index += 1) {
    const leftValue = leftParts[index] ?? 0;
    const rightValue = rightParts[index] ?? 0;
    if (leftValue > rightValue) {
      return 1;
    }
    if (leftValue < rightValue) {
      return -1;
    }
  }

  return 0;
}

function runOpenSslCommand(binary, args) {
  const result = spawnSync(binary, args, {
    encoding: "utf8",
    timeout: 5000,
  });

  return {
    ok: result.status === 0,
    status: result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    error: result.error?.message,
  };
}

function commandOutput(result) {
  return result.ok ? result.stdout : "";
}
