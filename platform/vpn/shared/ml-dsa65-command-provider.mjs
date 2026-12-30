import { spawnSync } from "node:child_process";
import { canonicalJson } from "./signed-envelope-v2.mjs";

const PROVIDER_STDOUT_LIMIT = 4096;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u;

export function commandMlDsa65Provider(commandSpec) {
  const { command, args } = parseMlDsa65ProviderCommandSpec(commandSpec);
  return Object.freeze({
    sign: (input) => {
      const output = runProvider(command, args, "sign", input);
      if (!isExactObject(output, ["signature"])) {
        throw new Error("ML-DSA-65 provider sign output is invalid");
      }
      return canonicalBase64Url(output.signature, "ML-DSA-65 provider signature");
    },
    verify: (input) => {
      const output = runProvider(command, args, "verify", input);
      if (!isExactObject(output, ["valid"])) {
        throw new Error("ML-DSA-65 provider verify output is invalid");
      }
      return output.valid === true;
    },
  });
}

export function parseMlDsa65ProviderCommandSpec(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > 4096) {
    throw new Error("ML-DSA-65 provider command must be a JSON string array");
  }
  let parts;
  try {
    parts = JSON.parse(value);
  } catch (error) {
    throw new Error("ML-DSA-65 provider command must be a JSON string array", {
      cause: error,
    });
  }
  if (
    !Array.isArray(parts) ||
    parts.length < 1 ||
    parts.length > 16 ||
    parts.some((item) =>
      typeof item !== "string" ||
      item.length === 0 ||
      item.length > 1024 ||
      item.includes("\0") ||
      /[\r\n]/u.test(item))
  ) {
    throw new Error("ML-DSA-65 provider command must be a JSON string array");
  }
  return Object.freeze({
    command: parts[0],
    args: Object.freeze(parts.slice(1)),
  });
}

function runProvider(command, args, operation, input) {
  const providerInput = {
    protocol: "secure-transmission.ml-dsa65-provider.v1",
    operation,
    context: input.context,
    keyId: input.keyId,
    generation: input.generation,
    payloadDigestSha256: input.payloadDigestSha256,
    signingMaterialBase64Url: input.signingMaterial.toString("base64url"),
    ...(operation === "verify" ? { signature: input.signature } : {}),
  };
  const result = spawnSync(command, [...args, operation], {
    input: `${canonicalJson(providerInput)}\n`,
    encoding: "utf8",
    maxBuffer: PROVIDER_STDOUT_LIMIT,
    windowsHide: true,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    const stderr = String(result.stderr ?? "")
      .slice(0, 512)
      .replace(/[^\t\n\r -~]/gu, "");
    throw new Error(`ML-DSA-65 provider ${operation} failed${stderr ? `: ${stderr}` : ""}`);
  }
  if (Buffer.byteLength(String(result.stdout ?? ""), "utf8") > PROVIDER_STDOUT_LIMIT) {
    throw new Error("ML-DSA-65 provider output is too large");
  }
  try {
    return JSON.parse(String(result.stdout));
  } catch (error) {
    throw new Error("ML-DSA-65 provider output is not JSON", {
      cause: error,
    });
  }
}

function canonicalBase64Url(value, label) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !BASE64URL_PATTERN.test(value) ||
    Buffer.from(value, "base64url").toString("base64url") !== value
  ) {
    throw new Error(`${label} is invalid`);
  }
  return value;
}

function isExactObject(value, keys) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}
