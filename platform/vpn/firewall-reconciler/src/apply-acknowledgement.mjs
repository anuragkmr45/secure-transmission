import {
  createPrivateKey,
  createHash,
  randomBytes,
  sign,
} from "node:crypto";
import { constants as fsConstants } from "node:fs";
import {
  lstat,
  open,
  rename,
  unlink,
} from "node:fs/promises";
import path from "node:path";
import { canonicalJson } from "./canonical-json.mjs";
import { StateError, ValidationError } from "./errors.mjs";
import { createSignedEnvelopeV2 } from "../../shared/signed-envelope-v2.mjs";
import {
  assertExactKeys,
  validateGatewayId,
  validateKeyId,
  tupleKey,
  validateTimestamp,
  validateTuple,
} from "./schema.mjs";

export const APPLY_ACKNOWLEDGEMENT_FORMAT =
  "secure-transmission.firewall-apply-ack.v1";
export const APPLY_ACKNOWLEDGEMENT_SIGNATURE_CONTEXT = Buffer.from(
  "SecureTransmission Firewall Kernel Apply Acknowledgement v1\0",
  "utf8",
);
export const APPLY_ACKNOWLEDGEMENT_V2_CONTEXT = "firewall_ack";

const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const POLICY_ENVELOPE_FORMAT = "secure-transmission.gateway-policy.v1";
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const MAXIMUM_POLICY_PAYLOAD_BYTES = 16 * 1024 * 1024;
const MAXIMUM_ACKNOWLEDGEMENT_BYTES = 16_384;

function decodeCanonicalBase64Url(value, name, maximumBytes) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !BASE64URL_PATTERN.test(value)
  ) {
    throw new ValidationError(`${name} must be nonempty unpadded base64url`);
  }
  const decoded = Buffer.from(value, "base64url");
  if (
    decoded.length === 0 ||
    decoded.length > maximumBytes ||
    decoded.toString("base64url") !== value
  ) {
    throw new ValidationError(`${name} is noncanonical or exceeds its size limit`);
  }
  return decoded;
}

function validatePrivateKey(privateKeyPem) {
  let privateKey;
  try {
    privateKey = createPrivateKey(privateKeyPem);
  } catch (error) {
    throw new ValidationError(
      "firewall acknowledgement private key is invalid",
      { cause: error },
    );
  }
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new ValidationError(
      "firewall acknowledgement private key must be Ed25519",
    );
  }
  return privateKey;
}

function validateStateTuples(value, name) {
  if (!Array.isArray(value)) {
    throw new StateError(`${name} must be an array`);
  }
  const tuples = value.map((tuple, index) => {
    try {
      return validateTuple(tuple, `${name}[${index}]`);
    } catch (error) {
      throw new StateError(`${name} contains an invalid tuple`, {
        cause: error,
      });
    }
  });
  const seen = new Set();
  for (const tuple of tuples) {
    const key = tupleKey(tuple);
    if (seen.has(key)) {
      throw new StateError(`${name} contains duplicate tuple ${key}`);
    }
    seen.add(key);
  }
  return tuples;
}

function validateAcknowledgementState(state, gatewayId) {
  try {
    assertExactKeys(
      state,
      [
        "appliedExpiresAt",
        "appliedGeneration",
        "appliedPolicyEpoch",
        "appliedPolicyPayloadSha256",
        "appliedTuples",
        "gatewayId",
        "highWaterGeneration",
        "pendingConntrackDeletes",
        "phase",
        "schemaVersion",
      ],
      "firewall acknowledgement state",
    );
  } catch (error) {
    throw new StateError(
      "cannot acknowledge firewall state with an invalid schema",
      { cause: error },
    );
  }
  if (
    state.schemaVersion !== 3 ||
    state.gatewayId !== gatewayId
  ) {
    throw new StateError(
      "cannot acknowledge firewall state for a different gateway or schema version",
    );
  }
  if (
    !Number.isSafeInteger(state.highWaterGeneration) ||
    state.highWaterGeneration < 0
  ) {
    throw new StateError(
      "cannot acknowledge an invalid firewall high-water generation",
    );
  }
  const pendingConntrackDeletes = validateStateTuples(
    state.pendingConntrackDeletes,
    "firewall acknowledgement pendingConntrackDeletes",
  );

  if (state.phase === "applied") {
    validateStateTuples(
      state.appliedTuples,
      "firewall acknowledgement appliedTuples",
    );
    if (
      !Number.isSafeInteger(state.appliedGeneration) ||
      state.appliedGeneration < 1 ||
      state.appliedGeneration !== state.highWaterGeneration ||
      !Number.isSafeInteger(state.appliedPolicyEpoch) ||
      state.appliedPolicyEpoch < 1 ||
      typeof state.appliedPolicyPayloadSha256 !== "string" ||
      !SHA256_PATTERN.test(state.appliedPolicyPayloadSha256)
    ) {
      throw new StateError(
        "applied firewall state lacks an exact policy payload binding",
      );
    }
    validateTimestamp(
      state.appliedExpiresAt,
      "firewall state appliedExpiresAt",
    );
    return {
      generation: state.appliedGeneration,
      policyEpoch: state.appliedPolicyEpoch,
      // nft meta time accepts whole seconds. Never attest beyond its cutoff.
      policyExpiresAt: new Date(Math.floor(Date.parse(state.appliedExpiresAt) / 1000) * 1000).toISOString(),
      policyPayloadSha256: state.appliedPolicyPayloadSha256,
      status:
        pendingConntrackDeletes.length === 0 ? "applied" : "degraded",
    };
  }

  if (state.phase === "reserved") {
    const appliedTuples = validateStateTuples(
      state.appliedTuples,
      "firewall acknowledgement appliedTuples",
    );
    const hasAppliedPolicyMaterial =
      state.appliedGeneration !== null ||
      state.appliedExpiresAt !== null ||
      state.appliedPolicyEpoch !== null ||
      state.appliedPolicyPayloadSha256 !== null ||
      appliedTuples.length !== 0;
    if (hasAppliedPolicyMaterial) {
      if (
        !Number.isSafeInteger(state.appliedGeneration) ||
        state.appliedGeneration < 1 ||
        state.appliedGeneration > state.highWaterGeneration ||
        state.appliedExpiresAt === null ||
        state.appliedPolicyEpoch === null ||
        state.appliedPolicyPayloadSha256 === null
      ) {
        throw new StateError(
          "reserved firewall acknowledgement has inconsistent retained policy material",
        );
      }
      validateTimestamp(
        state.appliedExpiresAt,
        "firewall state appliedExpiresAt",
      );
      if (
        !Number.isSafeInteger(state.appliedPolicyEpoch) ||
        state.appliedPolicyEpoch < 1 ||
        typeof state.appliedPolicyPayloadSha256 !== "string" ||
        !SHA256_PATTERN.test(state.appliedPolicyPayloadSha256)
      ) {
        throw new StateError(
          "reserved firewall acknowledgement has invalid retained policy binding",
        );
      }
    }
    return {
      generation: null,
      policyEpoch: null,
      policyExpiresAt: null,
      policyPayloadSha256: null,
      status: "failClosed",
    };
  }

  if (state.phase !== "failClosed") {
    throw new StateError("cannot acknowledge an unknown firewall phase");
  }
  const failClosedAppliedTuples = validateStateTuples(
    state.appliedTuples,
    "firewall acknowledgement appliedTuples",
  );
  if (
    state.appliedGeneration !== null ||
    state.appliedExpiresAt !== null ||
    state.appliedPolicyEpoch !== null ||
    state.appliedPolicyPayloadSha256 !== null ||
    failClosedAppliedTuples.length !== 0
  ) {
    throw new StateError(
      "fail-closed firewall acknowledgement cannot contain applied policy material",
    );
  }
  return {
    generation: null,
    policyEpoch: null,
    policyExpiresAt: null,
    policyPayloadSha256: null,
    status: "failClosed",
  };
}

async function syncDirectory(directory, platform) {
  let handle;
  try {
    handle = await open(
      directory,
      fsConstants.O_RDONLY |
        (fsConstants.O_DIRECTORY ?? 0) |
        (fsConstants.O_NOFOLLOW ?? 0),
    );
    await handle.sync();
  } catch (error) {
    if (
      platform !== "win32" ||
      !["EINVAL", "EPERM", "EISDIR"].includes(error?.code)
    ) {
      throw error;
    }
  } finally {
    await handle?.close();
  }
}

export function policyPayloadSha256(envelope) {
  try {
    assertExactKeys(
      envelope,
      ["algorithm", "format", "keyId", "payload", "signature"],
      "signed policy envelope",
    );
  } catch (error) {
    throw new ValidationError(
      "signed policy envelope has an invalid digest binding schema",
      { cause: error },
    );
  }
  if (envelope.algorithm !== "Ed25519" || envelope.format !== POLICY_ENVELOPE_FORMAT) {
    throw new ValidationError(
      "signed policy envelope digest binding identity is unsupported",
    );
  }
  validateKeyId(envelope.keyId, "signed policy envelope keyId");
  const payload = decodeCanonicalBase64Url(
    envelope.payload,
    "signed policy envelope payload",
    MAXIMUM_POLICY_PAYLOAD_BYTES,
  );
  const signature = decodeCanonicalBase64Url(
    envelope.signature,
    "signed policy envelope signature",
    128,
  );
  if (signature.length !== 64) {
    throw new ValidationError(
      "signed policy envelope signature must be exactly 64 bytes",
    );
  }
  return createHash("sha256").update(payload).digest("hex");
}

export function isUnsafeAcknowledgementPrivateKeyFileMetadata(
  metadata,
  { platform, effectiveUid },
) {
  return (
    !metadata.isFile() ||
    metadata.isSymbolicLink() ||
    metadata.size < 1 ||
    metadata.size > 32_768 ||
    (platform !== "win32" && (metadata.mode & 0o077) !== 0) ||
    (platform !== "win32" &&
      effectiveUid !== null &&
      metadata.uid !== 0 &&
      metadata.uid !== effectiveUid)
  );
}

export function isUnsafeAcknowledgementFileMetadata(
  metadata,
  { platform, effectiveUid },
) {
  return (
    !metadata.isFile() ||
    metadata.isSymbolicLink() ||
    metadata.size < 1 ||
    metadata.size > MAXIMUM_ACKNOWLEDGEMENT_BYTES ||
    (platform !== "win32" && (metadata.mode & 0o027) !== 0) ||
    (platform !== "win32" &&
      effectiveUid !== null &&
      metadata.uid !== 0 &&
      metadata.uid !== effectiveUid)
  );
}

export async function readAcknowledgementPrivateKeyFile(
  filename,
  {
    platform = process.platform,
    effectiveUid =
      typeof process.geteuid === "function" ? process.geteuid() : null,
  } = {},
) {
  let before;
  try {
    before = await lstat(filename);
  } catch (error) {
    throw new ValidationError(
      "firewall acknowledgement private key is unavailable",
      { cause: error },
    );
  }
  if (
    isUnsafeAcknowledgementPrivateKeyFileMetadata(before, {
      platform,
      effectiveUid,
    })
  ) {
    throw new ValidationError(
      "firewall acknowledgement private key must be a private root-owned regular file",
    );
  }

  let handle;
  try {
    handle = await open(
      filename,
      fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
    );
    const after = await handle.stat();
    if (
      isUnsafeAcknowledgementPrivateKeyFileMetadata(after, {
        platform,
        effectiveUid,
      }) ||
      after.dev !== before.dev ||
      after.ino !== before.ino ||
      after.size !== before.size
    ) {
      throw new ValidationError(
        "firewall acknowledgement private key changed while being read",
      );
    }
    return await handle.readFile({ encoding: "utf8" });
  } finally {
    await handle?.close();
  }
}

export class ApplyAcknowledgementPublisher {
  constructor({
    gatewayId,
    keyId,
    privateKeyPem,
    acknowledgementFile,
    signedEnvelopeV2 = null,
    platform = process.platform,
    effectiveUid =
      typeof process.geteuid === "function" ? process.geteuid() : null,
  }) {
    this.gatewayId = validateGatewayId(gatewayId);
    this.keyId = validateKeyId(keyId);
    this.privateKeyPem = privateKeyPem;
    this.privateKey = validatePrivateKey(privateKeyPem);
    this.acknowledgementFile = path.resolve(acknowledgementFile);
    this.directory = path.dirname(this.acknowledgementFile);
    this.signedEnvelopeV2 = validateSignedEnvelopeV2PublisherOptions(signedEnvelopeV2);
    this.platform = platform;
    this.effectiveUid = effectiveUid;
    this.writeTail = Promise.resolve();
  }

  publish(state, kernelAppliedAtMs) {
    const operation = this.writeTail
      .catch(() => undefined)
      .then(() => this.#publish(state, kernelAppliedAtMs));
    this.writeTail = operation.catch(() => undefined);
    return operation;
  }

  invalidate() {
    const operation = this.writeTail
      .catch(() => undefined)
      .then(() => this.#invalidate());
    this.writeTail = operation.catch(() => undefined);
    return operation;
  }

  async #verifyDirectory() {
    let metadata;
    try {
      metadata = await lstat(this.directory);
    } catch (error) {
      throw new StateError(
        "firewall acknowledgement directory is unavailable",
        { cause: error },
      );
    }
    if (
      !metadata.isDirectory() ||
      metadata.isSymbolicLink() ||
      (this.platform !== "win32" && (metadata.mode & 0o022) !== 0) ||
      (this.platform !== "win32" &&
        this.effectiveUid !== null &&
        metadata.uid !== 0 &&
        metadata.uid !== this.effectiveUid)
    ) {
      throw new StateError(
        "firewall acknowledgement directory must be service-owned and not writable by other principals",
      );
    }
    return metadata;
  }

  async #verifyExistingFile({ expectedContents = null } = {}) {
    let metadata;
    try {
      metadata = await lstat(this.acknowledgementFile);
    } catch (error) {
      if (error?.code === "ENOENT" && expectedContents === null) return;
      throw new StateError(
        "firewall acknowledgement file cannot be inspected",
        { cause: error },
      );
    }
    if (isUnsafeAcknowledgementFileMetadata(metadata, {
      platform: this.platform,
      effectiveUid: this.effectiveUid,
    })) {
      throw new StateError(
        "firewall acknowledgement must be a service-owned regular file not writable by other principals",
      );
    }
    let handle;
    try {
      handle = await open(
        this.acknowledgementFile,
        fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
      );
      const opened = await handle.stat();
      if (
        isUnsafeAcknowledgementFileMetadata(opened, {
          platform: this.platform,
          effectiveUid: this.effectiveUid,
        }) ||
        opened.dev !== metadata.dev ||
        opened.ino !== metadata.ino ||
        opened.size !== metadata.size
      ) {
        throw new StateError(
          "firewall acknowledgement changed or became unsafe while opening it",
        );
      }
      if (expectedContents !== null) {
        const contents = await handle.readFile({ encoding: "utf8" });
        if (
          Buffer.byteLength(contents, "utf8") !== opened.size ||
          contents.includes("\u0000")
        ) {
          throw new StateError(
            "firewall acknowledgement content must match the opened file size and contain text JSON only",
          );
        }
        if (contents !== expectedContents) {
          throw new StateError(
            "firewall acknowledgement final content did not match the signed envelope",
          );
        }
      }
    } finally {
      await handle?.close();
    }
  }

  async #publish(state, kernelAppliedAtMs) {
    const stateBinding = validateAcknowledgementState(state, this.gatewayId);
    if (
      !Number.isSafeInteger(kernelAppliedAtMs) ||
      kernelAppliedAtMs < 0 ||
      new Date(kernelAppliedAtMs).getTime() !== kernelAppliedAtMs
    ) {
      throw new StateError(
        "firewall acknowledgement kernel apply time is invalid",
      );
    }
    if (
      stateBinding.policyExpiresAt !== null &&
      Date.parse(stateBinding.policyExpiresAt) <= kernelAppliedAtMs
    ) {
      throw new StateError(
        "firewall acknowledgement cannot sign an expired applied policy",
      );
    }
    const kernelAppliedAt = new Date(kernelAppliedAtMs).toISOString();
    const payload = {
      schemaVersion: 1,
      gatewayId: this.gatewayId,
      highWaterGeneration: state.highWaterGeneration,
      generation: stateBinding.generation,
      policyEpoch: stateBinding.policyEpoch,
      policyPayloadSha256: stateBinding.policyPayloadSha256,
      policyExpiresAt: stateBinding.policyExpiresAt,
      kernelAppliedAt,
      status: stateBinding.status,
    };
    const envelope = this.signedEnvelopeV2 === null
      ? createLegacyAcknowledgementEnvelope(payload, this.keyId, this.privateKey)
      : createSignedEnvelopeV2({
          context: APPLY_ACKNOWLEDGEMENT_V2_CONTEXT,
          generation: requirePositiveHighWaterGeneration(state.highWaterGeneration),
          previousGeneration: this.signedEnvelopeV2.previousGeneration,
          issuedAt: kernelAppliedAt,
          payload,
          ed25519: {
            keyId: this.keyId,
            privateKeyPem: this.privateKeyPem,
          },
          mlDsa65: {
            keyId: this.signedEnvelopeV2.mlDsa65KeyId,
            provider: this.signedEnvelopeV2.mlDsa65Provider,
          },
        });
    await this.#writeAtomically(`${canonicalJson(envelope)}\n`);
    return envelope;
  }

  async #writeAtomically(contents) {
    const before = await this.#verifyDirectory();
    await this.#verifyExistingFile();
    const temporary = path.join(
      this.directory,
      `.${path.basename(this.acknowledgementFile)}.${process.pid}.${randomBytes(12).toString("hex")}.tmp`,
    );
    let handle;
    try {
      handle = await open(
        temporary,
        fsConstants.O_WRONLY |
          fsConstants.O_CREAT |
          fsConstants.O_EXCL |
          (fsConstants.O_NOFOLLOW ?? 0),
        0o640,
      );
      await handle.writeFile(contents, { encoding: "utf8" });
      if (this.platform !== "win32") await handle.chmod(0o640);
      await handle.sync();
      await handle.close();
      handle = undefined;
      const after = await this.#verifyDirectory();
      if (before.dev !== after.dev || before.ino !== after.ino) {
        throw new StateError(
          "firewall acknowledgement directory changed during publication",
        );
      }
      await rename(temporary, this.acknowledgementFile);
      await this.#verifyExistingFile({ expectedContents: contents });
      await syncDirectory(this.directory, this.platform);
    } catch (error) {
      try {
        await unlink(temporary);
      } catch (cleanupError) {
        if (cleanupError?.code !== "ENOENT") {
          throw new StateError(
            "failed to clean up an incomplete firewall acknowledgement",
            { cause: cleanupError },
          );
        }
      }
      if (error instanceof StateError) throw error;
      throw new StateError(
        "failed to durably publish firewall acknowledgement",
        { cause: error },
      );
    } finally {
      await handle?.close();
    }
  }

  async #invalidate() {
    await this.#verifyDirectory();
    await this.#verifyExistingFile();
    try {
      await unlink(this.acknowledgementFile);
    } catch (error) {
      if (error?.code !== "ENOENT") {
        throw new StateError(
          "failed to invalidate firewall acknowledgement",
          { cause: error },
        );
      }
    }
    await syncDirectory(this.directory, this.platform);
  }
}

function createLegacyAcknowledgementEnvelope(payload, keyId, privateKey) {
  const payloadBytes = Buffer.from(canonicalJson(payload), "utf8");
  const signature = sign(
    null,
    Buffer.concat([
      APPLY_ACKNOWLEDGEMENT_SIGNATURE_CONTEXT,
      payloadBytes,
    ]),
    privateKey,
  );
  return {
    algorithm: "Ed25519",
    format: APPLY_ACKNOWLEDGEMENT_FORMAT,
    keyId,
    payload: payloadBytes.toString("base64url"),
    signature: signature.toString("base64url"),
  };
}

function validateSignedEnvelopeV2PublisherOptions(value) {
  if (value === null || value === undefined) return null;
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ValidationError("SignedEnvelopeV2 firewall acknowledgement options are invalid");
  }
  const keys = Object.keys(value).sort();
  const expected = ["mlDsa65KeyId", "mlDsa65Provider", "previousGeneration"].sort();
  if (
    keys.length !== expected.length ||
    keys.some((key, index) => key !== expected[index])
  ) {
    throw new ValidationError("SignedEnvelopeV2 firewall acknowledgement options have unsupported fields");
  }
  const mlDsa65KeyId = validateKeyId(value.mlDsa65KeyId, "SignedEnvelopeV2 firewall acknowledgement ML-DSA keyId");
  if (typeof value.mlDsa65Provider?.sign !== "function") {
    throw new ValidationError("SignedEnvelopeV2 firewall acknowledgement ML-DSA signing provider is required");
  }
  if (
    value.previousGeneration !== null &&
    (!Number.isSafeInteger(value.previousGeneration) || value.previousGeneration < 1)
  ) {
    throw new ValidationError("SignedEnvelopeV2 firewall acknowledgement previous generation is invalid");
  }
  return Object.freeze({
    mlDsa65KeyId,
    mlDsa65Provider: value.mlDsa65Provider,
    previousGeneration: value.previousGeneration,
  });
}

function requirePositiveHighWaterGeneration(value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new StateError("SignedEnvelopeV2 firewall acknowledgement requires a positive high-water generation");
  }
  return value;
}
