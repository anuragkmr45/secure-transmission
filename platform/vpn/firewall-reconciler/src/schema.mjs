import { isIP } from "node:net";
import { ValidationError } from "./errors.mjs";

const GATEWAY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const TIMESTAMP =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d\.\d{3}Z$/;

export function assertPlainObject(value, name) {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.getPrototypeOf(value) !== Object.prototype
  ) {
    throw new ValidationError(`${name} must be a JSON object`);
  }
}

export function assertExactKeys(value, keys, name) {
  assertPlainObject(value, name);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (
    actual.length !== expected.length ||
    actual.some((key, index) => key !== expected[index])
  ) {
    throw new ValidationError(
      `${name} must contain exactly: ${expected.join(", ")}`,
    );
  }
}

export function validateTimestamp(value, name) {
  if (typeof value !== "string" || !TIMESTAMP.test(value)) {
    throw new ValidationError(
      `${name} must be UTC RFC 3339 with millisecond precision`,
    );
  }
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds) || new Date(milliseconds).toISOString() !== value) {
    throw new ValidationError(`${name} is not a real calendar timestamp`);
  }
  return milliseconds;
}

export function validateGatewayId(value, name = "gatewayId") {
  if (typeof value !== "string" || !GATEWAY_ID.test(value)) {
    throw new ValidationError(`${name} has an invalid identifier`);
  }
  return value;
}

export function validateKeyId(value, name = "keyId") {
  if (typeof value !== "string" || !KEY_ID.test(value)) {
    throw new ValidationError(`${name} has an invalid identifier`);
  }
  return value;
}

function validatePositiveSafeInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new ValidationError(`${name} must be a positive safe integer`);
  }
  return value;
}

function validateNonNegativeSafeInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new ValidationError(`${name} must be a non-negative safe integer`);
  }
  return value;
}

export function canonicalIp(value, name) {
  if (typeof value !== "string") {
    throw new ValidationError(`${name} must be a string`);
  }

  const family = isIP(value);
  if (family === 4) {
    const canonical = value
      .split(".")
      .map((part) => String(Number(part)))
      .join(".");
    if (canonical !== value) {
      throw new ValidationError(`${name} must use canonical IPv4 notation`);
    }
    return { value, family };
  }

  if (family === 6) {
    if (value.includes("%") || value !== value.toLowerCase()) {
      throw new ValidationError(`${name} must use canonical IPv6 notation`);
    }
    const normalized = new URL(`http://[${value}]/`).hostname.slice(1, -1);
    if (normalized !== value) {
      throw new ValidationError(`${name} must use canonical IPv6 notation`);
    }
    return { value, family };
  }

  throw new ValidationError(`${name} must be an IPv4 or IPv6 address`);
}

export function tupleKey(tuple) {
  return [
    tuple.sourceIp,
    tuple.destinationIp,
    tuple.protocol,
    String(tuple.destinationPort),
  ].join("|");
}

export function compareTuples(left, right) {
  const leftKey = tupleKey(left);
  const rightKey = tupleKey(right);
  return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
}

export function validateTuple(value, name = "tuple") {
  assertExactKeys(
    value,
    ["destinationIp", "destinationPort", "protocol", "sourceIp"],
    name,
  );
  const source = canonicalIp(value.sourceIp, `${name}.sourceIp`);
  const destination = canonicalIp(value.destinationIp, `${name}.destinationIp`);
  if (source.family !== destination.family) {
    throw new ValidationError(
      `${name} source and destination must use the same IP family`,
    );
  }
  if (value.protocol !== "tcp" && value.protocol !== "udp") {
    throw new ValidationError(`${name}.protocol must be tcp or udp`);
  }
  if (
    !Number.isSafeInteger(value.destinationPort) ||
    value.destinationPort < 1 ||
    value.destinationPort > 65535
  ) {
    throw new ValidationError(
      `${name}.destinationPort must be an integer from 1 through 65535`,
    );
  }
  return {
    sourceIp: source.value,
    destinationIp: destination.value,
    protocol: value.protocol,
    destinationPort: value.destinationPort,
  };
}

export function normalizeSnapshotOptions({
    expectedGatewayId,
    nowMs = Date.now(),
    maximumTuples = 100_000,
    maximumLifetimeMs = 15 * 60_000,
    futureClockSkewMs = 30_000,
    enforceTime = true,
    allowIpv6Tuples = true,
    minimumPolicyEpoch = 0,
  } = {}) {
  const normalizedExpectedGatewayId = validateGatewayId(
    expectedGatewayId,
    "expectedGatewayId",
  );
  validateNonNegativeSafeInteger(nowMs, "nowMs");
  validatePositiveSafeInteger(maximumTuples, "maximumTuples");
  validatePositiveSafeInteger(maximumLifetimeMs, "maximumLifetimeMs");
  validateNonNegativeSafeInteger(futureClockSkewMs, "futureClockSkewMs");
  if (typeof enforceTime !== "boolean") {
    throw new ValidationError("enforceTime must be a boolean");
  }
  if (typeof allowIpv6Tuples !== "boolean") {
    throw new ValidationError("allowIpv6Tuples must be a boolean");
  }
  if (!Number.isSafeInteger(minimumPolicyEpoch) || minimumPolicyEpoch < 0) {
    throw new ValidationError(
      "minimumPolicyEpoch must be a non-negative safe integer",
    );
  }
  return {
    expectedGatewayId: normalizedExpectedGatewayId,
    nowMs,
    maximumTuples,
    maximumLifetimeMs,
    futureClockSkewMs,
    enforceTime,
    allowIpv6Tuples,
    minimumPolicyEpoch,
  };
}

export function validateSnapshot(
  value,
  options = {},
) {
  const {
    expectedGatewayId,
    nowMs,
    maximumTuples,
    maximumLifetimeMs,
    futureClockSkewMs,
    enforceTime,
    allowIpv6Tuples,
    minimumPolicyEpoch,
  } = normalizeSnapshotOptions(options);
  assertExactKeys(
    value,
    [
      "expiresAt",
      "gatewayId",
      "generation",
      "issuedAt",
      "policyEpoch",
      "schemaVersion",
      "tuples",
    ],
    "snapshot",
  );
  if (value.schemaVersion !== 1) {
    throw new ValidationError("snapshot.schemaVersion must be 1");
  }
  const gatewayId = validateGatewayId(value.gatewayId, "snapshot.gatewayId");
  if (gatewayId !== expectedGatewayId) {
    throw new ValidationError("snapshot is addressed to a different gateway");
  }
  if (
    !Number.isSafeInteger(value.generation) ||
    value.generation < 1
  ) {
    throw new ValidationError(
      "snapshot.generation must be a positive safe integer",
    );
  }
  if (
    !Number.isSafeInteger(value.policyEpoch) ||
    value.policyEpoch < 1 ||
    value.policyEpoch < minimumPolicyEpoch
  ) {
    throw new ValidationError(
      "snapshot.policyEpoch must be a positive safe integer at or above the configured minimum",
    );
  }
  const issuedAtMs = validateTimestamp(value.issuedAt, "snapshot.issuedAt");
  const expiresAtMs = validateTimestamp(value.expiresAt, "snapshot.expiresAt");
  if (expiresAtMs <= issuedAtMs) {
    throw new ValidationError("snapshot must expire after it is issued");
  }
  if (expiresAtMs - issuedAtMs > maximumLifetimeMs) {
    throw new ValidationError("snapshot validity exceeds the configured maximum");
  }
  if (enforceTime && issuedAtMs > nowMs + futureClockSkewMs) {
    throw new ValidationError("snapshot was issued too far in the future");
  }
  if (enforceTime && expiresAtMs <= nowMs) {
    throw new ValidationError("snapshot has expired");
  }
  if (!Array.isArray(value.tuples) || value.tuples.length > maximumTuples) {
    throw new ValidationError(
      `snapshot.tuples must be an array of at most ${maximumTuples} entries`,
    );
  }

  const tuples = value.tuples.map((tuple, index) =>
    validateTuple(tuple, `snapshot.tuples[${index}]`),
  );
  if (
    !allowIpv6Tuples &&
    tuples.some(
      (tuple) =>
        canonicalIp(tuple.sourceIp, "snapshot tuple source").family === 6 ||
        canonicalIp(tuple.destinationIp, "snapshot tuple destination").family === 6,
    )
  ) {
    throw new ValidationError(
      "snapshot contains IPv6 tuples but IPv6 tuple application is not commissioned",
    );
  }
  const keys = new Set();
  for (const tuple of tuples) {
    const key = tupleKey(tuple);
    if (keys.has(key)) {
      throw new ValidationError(`snapshot contains duplicate tuple ${key}`);
    }
    keys.add(key);
  }

  return {
    schemaVersion: 1,
    gatewayId,
    generation: value.generation,
    policyEpoch: value.policyEpoch,
    issuedAt: value.issuedAt,
    expiresAt: value.expiresAt,
    tuples: tuples.sort(compareTuples),
  };
}
