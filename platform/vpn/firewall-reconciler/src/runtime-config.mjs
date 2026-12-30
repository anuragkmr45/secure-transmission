import { constants as fsConstants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import path from "node:path";
import { ValidationError } from "./errors.mjs";
import { validateKernelExecutable } from "./kernel-adapters.mjs";
import { validateFirewallConfig } from "./nft-compiler.mjs";
import { parseMlDsa65ProviderCommandSpec } from "../../shared/ml-dsa65-command-provider.mjs";
import {
  assertExactKeys,
  validateGatewayId,
  validateKeyId,
} from "./schema.mjs";

const POSIX_ABSOLUTE_PATH = /^\/[A-Za-z0-9._+/@:-]{1,4095}$/u;

function positiveInteger(value, name, maximum) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
    throw new ValidationError(`${name} must be an integer from 1 through ${maximum}`);
  }
  return value;
}

function nonemptyString(value, name) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 4096 ||
    value.includes("\0")
  ) {
    throw new ValidationError(`${name} must be a non-empty string`);
  }
  return value;
}

function absolutePosixPath(value, name) {
  const text = nonemptyString(value, name);
  if (
    !POSIX_ABSOLUTE_PATH.test(text) ||
    path.posix.normalize(text) !== text ||
    text.split("/").includes(".") ||
    text.split("/").includes("..") ||
    text.endsWith("/")
  ) {
    throw new ValidationError(`${name} must be a normalized absolute POSIX path`);
  }
  return text;
}

function booleanValue(value, name) {
  if (typeof value !== "boolean") {
    throw new ValidationError(`${name} must be boolean`);
  }
  return value;
}

export async function readJsonFile(filename, maximumBytes = 20 * 1024 * 1024) {
  const before = await lstat(filename);
  if (
    !before.isFile() ||
    before.isSymbolicLink() ||
    before.size < 1 ||
    before.size > maximumBytes
  ) {
    throw new ValidationError(
      `${filename} must be a non-symlink regular file from 1 through ${maximumBytes} bytes`,
    );
  }
  let handle;
  let raw;
  try {
    handle = await open(
      filename,
      fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
    );
    const after = await handle.stat();
    if (
      !after.isFile() ||
      after.size < 1 ||
      after.size > maximumBytes ||
      after.dev !== before.dev ||
      after.ino !== before.ino ||
      after.size !== before.size
    ) {
      throw new ValidationError(`${filename} changed while being read`);
    }
    raw = await handle.readFile({ encoding: "utf8" });
  } catch (error) {
    if (error instanceof ValidationError) throw error;
    throw new ValidationError(`${filename} could not be safely read`, {
      cause: error,
    });
  } finally {
    await handle?.close();
  }
  let value;
  try {
    value = JSON.parse(raw);
  } catch (error) {
    throw new ValidationError(`${filename} is not valid JSON`, { cause: error });
  }
  return value;
}

export function validateRuntimeConfig(value, configDirectory = process.cwd()) {
  const hasAcknowledgement =
    value !== null &&
    typeof value === "object" &&
    Object.prototype.hasOwnProperty.call(value, "acknowledgement");
  const hasAllowIpv6Tuples =
    value !== null &&
    typeof value === "object" &&
    Object.prototype.hasOwnProperty.call(value, "allowIpv6Tuples");
  const hasMinimumPolicyEpoch =
    value !== null &&
    typeof value === "object" &&
    Object.prototype.hasOwnProperty.call(value, "minimumPolicyEpoch");
  assertExactKeys(
    value,
    [
      ...(hasAcknowledgement ? ["acknowledgement"] : []),
      ...(hasAllowIpv6Tuples ? ["allowIpv6Tuples"] : []),
      "conntrackBinary",
      "futureClockSkewMs",
      "gatewayId",
      "keyringFile",
      "maximumLifetimeMs",
      "maximumTuples",
      ...(hasMinimumPolicyEpoch ? ["minimumPolicyEpoch"] : []),
      "nftBinary",
      "protectedInterface",
      "schemaVersion",
      "stateDirectory",
      "tableName",
      "tunnelInterface",
      "watchdogIntervalMs",
    ],
    "runtime configuration",
  );
  if (value.schemaVersion !== 1) {
    throw new ValidationError("runtime configuration schemaVersion must be 1");
  }
  const firewallConfig = validateFirewallConfig(value);
  let acknowledgement = null;
  if (hasAcknowledgement) {
    const hasSignedEnvelopeV2 =
      value.acknowledgement !== null &&
      typeof value.acknowledgement === "object" &&
      Object.prototype.hasOwnProperty.call(
        value.acknowledgement,
        "signedEnvelopeV2",
      );
    assertExactKeys(
      value.acknowledgement,
      [
        "file",
        "keyId",
        "privateKeyFile",
        ...(hasSignedEnvelopeV2 ? ["signedEnvelopeV2"] : []),
      ],
      "runtime configuration acknowledgement",
    );
    acknowledgement = {
      file: absolutePosixPath(value.acknowledgement.file, "acknowledgement.file"),
      keyId: validateKeyId(
        value.acknowledgement.keyId,
        "acknowledgement.keyId",
      ),
      privateKeyFile: absolutePosixPath(
        value.acknowledgement.privateKeyFile,
        "acknowledgement.privateKeyFile",
      ),
      signedEnvelopeV2: hasSignedEnvelopeV2
        ? parseAcknowledgementSignedEnvelopeV2(
            value.acknowledgement.signedEnvelopeV2,
          )
        : null,
    };
  }
  return {
    schemaVersion: 1,
    gatewayId: validateGatewayId(value.gatewayId),
    keyringFile: absolutePosixPath(value.keyringFile, "keyringFile"),
    stateDirectory: absolutePosixPath(value.stateDirectory, "stateDirectory"),
    tableName: firewallConfig.tableName,
    tunnelInterface: firewallConfig.tunnelInterface,
    protectedInterface: firewallConfig.protectedInterface,
    nftBinary: validateKernelExecutable(value.nftBinary, "nftBinary"),
    conntrackBinary: validateKernelExecutable(value.conntrackBinary, "conntrackBinary"),
    maximumTuples: positiveInteger(
      value.maximumTuples,
      "maximumTuples",
      1_000_000,
    ),
    maximumLifetimeMs: positiveInteger(
      value.maximumLifetimeMs,
      "maximumLifetimeMs",
      24 * 60 * 60_000,
    ),
    futureClockSkewMs: positiveInteger(
      value.futureClockSkewMs,
      "futureClockSkewMs",
      5 * 60_000,
    ),
    watchdogIntervalMs: positiveInteger(
      value.watchdogIntervalMs,
      "watchdogIntervalMs",
      60_000,
    ),
    acknowledgement,
    allowIpv6Tuples: hasAllowIpv6Tuples
      ? booleanValue(value.allowIpv6Tuples, "allowIpv6Tuples")
      : false,
    minimumPolicyEpoch: hasMinimumPolicyEpoch
      ? nonNegativeInteger(value.minimumPolicyEpoch, "minimumPolicyEpoch", Number.MAX_SAFE_INTEGER)
      : 0,
  };
}

function nonNegativeInteger(value, name, maximum) {
  if (!Number.isSafeInteger(value) || value < 0 || value > maximum) {
    throw new ValidationError(`${name} must be an integer from 0 through ${maximum}`);
  }
  return value;
}

function optionalPositiveInteger(value, name) {
  if (value === null) return null;
  return positiveInteger(value, name, Number.MAX_SAFE_INTEGER);
}

function parseAcknowledgementSignedEnvelopeV2(value) {
  assertExactKeys(
    value,
    ["mlDsa65KeyId", "mlDsa65ProviderCommand", "previousGeneration"],
    "runtime configuration acknowledgement.signedEnvelopeV2",
  );
  const mlDsa65ProviderCommand = nonemptyString(
    value.mlDsa65ProviderCommand,
    "acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand",
  );
  try {
    parseMlDsa65ProviderCommandSpec(mlDsa65ProviderCommand);
  } catch (error) {
    throw new ValidationError(
      "acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand must be a JSON string array",
      { cause: error },
    );
  }
  return Object.freeze({
    mlDsa65KeyId: validateKeyId(
      value.mlDsa65KeyId,
      "acknowledgement.signedEnvelopeV2.mlDsa65KeyId",
    ),
    mlDsa65ProviderCommand,
    previousGeneration: optionalPositiveInteger(
      value.previousGeneration,
      "acknowledgement.signedEnvelopeV2.previousGeneration",
    ),
  });
}
