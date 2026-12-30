import { ValidationError } from "./errors.mjs";

function canonicalize(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }

  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new ValidationError("canonical JSON only permits safe integers");
    }
    return String(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }

  if (typeof value === "object") {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new ValidationError("canonical JSON only permits plain objects");
    }

    const keys = Object.keys(value).sort();
    return `{${keys
      .map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`)
      .join(",")}}`;
  }

  throw new ValidationError(`unsupported canonical JSON value: ${typeof value}`);
}

export function canonicalJson(value) {
  return canonicalize(value);
}

export function decodeBase64Url(value, fieldName, maximumBytes) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value)
  ) {
    throw new ValidationError(`${fieldName} must be unpadded base64url`);
  }

  const decoded = Buffer.from(value, "base64url");
  if (decoded.length === 0 || decoded.length > maximumBytes) {
    throw new ValidationError(
      `${fieldName} must decode to between 1 and ${maximumBytes} bytes`,
    );
  }
  if (decoded.toString("base64url") !== value) {
    throw new ValidationError(`${fieldName} is not canonical base64url`);
  }
  return decoded;
}

export function parseCanonicalJsonBytes(bytes, fieldName = "payload") {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (error) {
    throw new ValidationError(`${fieldName} is not valid UTF-8`, {
      cause: error,
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new ValidationError(`${fieldName} is not valid JSON`, {
      cause: error,
    });
  }

  if (canonicalJson(parsed) !== text) {
    throw new ValidationError(
      `${fieldName} must use the restricted canonical JSON encoding`,
    );
  }
  return parsed;
}
