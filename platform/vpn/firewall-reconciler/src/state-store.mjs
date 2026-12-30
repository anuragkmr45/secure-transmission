import {
  constants as fsConstants,
} from "node:fs";
import {
  lstat,
  mkdir,
  open,
  rename,
  rm,
} from "node:fs/promises";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { canonicalJson } from "./canonical-json.mjs";
import { StateError, ValidationError } from "./errors.mjs";
import {
  assertExactKeys,
  compareTuples,
  tupleKey,
  validateGatewayId,
  validateTimestamp,
  validateTuple,
} from "./schema.mjs";

const STATE_FILE = "firewall-state.json";
const LOCK_FILE = "reconcile.lock";
const MAXIMUM_STATE_BYTES = 20 * 1024 * 1024;
const MAXIMUM_LOCK_BYTES = 4096;

export function emptyState(gatewayId) {
  return {
    schemaVersion: 3,
    gatewayId,
    highWaterGeneration: 0,
    phase: "failClosed",
    appliedGeneration: null,
    appliedExpiresAt: null,
    appliedPolicyEpoch: null,
    appliedPolicyPayloadSha256: null,
    appliedTuples: [],
    pendingConntrackDeletes: [],
  };
}

function validateNullableGeneration(value, name) {
  if (
    value !== null &&
    (!Number.isSafeInteger(value) || value < 1)
  ) {
    throw new StateError(`${name} must be null or a positive safe integer`);
  }
  return value;
}

function validateStateTuples(value, name) {
  if (!Array.isArray(value)) {
    throw new StateError(`${name} must be an array`);
  }
  const result = value.map((tuple, index) => {
    try {
      return validateTuple(tuple, `${name}[${index}]`);
    } catch (error) {
      throw new StateError(`${name} contains an invalid tuple`, {
        cause: error,
      });
    }
  });
  const seen = new Set();
  for (const tuple of result) {
    const key = tupleKey(tuple);
    if (seen.has(key)) {
      throw new StateError(`${name} contains duplicate tuple ${key}`);
    }
    seen.add(key);
  }
  return result.sort(compareTuples);
}

export function validateStoredState(value, expectedGatewayId) {
  const legacy = value?.schemaVersion === 1;
  const legacyWithoutPolicyEpoch = value?.schemaVersion === 1 || value?.schemaVersion === 2;
  try {
    assertExactKeys(
      value,
      [
        "appliedExpiresAt",
        "appliedGeneration",
        ...(legacyWithoutPolicyEpoch ? [] : ["appliedPolicyEpoch"]),
        ...(legacy ? [] : ["appliedPolicyPayloadSha256"]),
        "appliedTuples",
        "gatewayId",
        "highWaterGeneration",
        "pendingConntrackDeletes",
        "phase",
        "schemaVersion",
      ],
      "stored state",
    );
  } catch (error) {
    throw new StateError("stored state has an invalid schema", {
      cause: error,
    });
  }
  if (![1, 2, 3].includes(value.schemaVersion)) {
    throw new StateError("stored state schemaVersion must be 1, 2, or 3");
  }
  let gatewayId;
  try {
    gatewayId = validateGatewayId(value.gatewayId, "stored state gatewayId");
  } catch (error) {
    throw new StateError("stored state gatewayId is invalid", { cause: error });
  }
  if (gatewayId !== expectedGatewayId) {
    throw new StateError("stored state belongs to another gateway");
  }
  if (
    !Number.isSafeInteger(value.highWaterGeneration) ||
    value.highWaterGeneration < 0
  ) {
    throw new StateError(
      "stored state highWaterGeneration must be a non-negative safe integer",
    );
  }
  if (!["applied", "reserved", "failClosed"].includes(value.phase)) {
    throw new StateError("stored state phase is invalid");
  }
  const appliedGeneration = validateNullableGeneration(
    value.appliedGeneration,
    "stored state appliedGeneration",
  );
  if (
    appliedGeneration !== null &&
    appliedGeneration > value.highWaterGeneration
  ) {
    throw new StateError(
      "stored state appliedGeneration exceeds highWaterGeneration",
    );
  }
  let appliedExpiresAt = null;
  if (value.appliedExpiresAt !== null) {
    try {
      validateTimestamp(
        value.appliedExpiresAt,
        "stored state appliedExpiresAt",
      );
      appliedExpiresAt = value.appliedExpiresAt;
    } catch (error) {
      throw new StateError("stored state appliedExpiresAt is invalid", {
        cause: error,
      });
    }
  }
  let appliedPolicyPayloadSha256 = null;
  if (!legacy && value.appliedPolicyPayloadSha256 !== null) {
    if (
      typeof value.appliedPolicyPayloadSha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(value.appliedPolicyPayloadSha256)
    ) {
      throw new StateError(
        "stored state appliedPolicyPayloadSha256 is invalid",
      );
    }
    appliedPolicyPayloadSha256 = value.appliedPolicyPayloadSha256;
  }
  let appliedPolicyEpoch = null;
  if (!legacyWithoutPolicyEpoch) {
    appliedPolicyEpoch = validateNullableGeneration(
      value.appliedPolicyEpoch,
      "stored state appliedPolicyEpoch",
    );
  }
  const appliedTuples = validateStateTuples(
    value.appliedTuples,
    "stored state appliedTuples",
  );
  const pendingConntrackDeletes = validateStateTuples(
    value.pendingConntrackDeletes,
    "stored state pendingConntrackDeletes",
  );
  if (value.phase === "applied") {
    if (appliedGeneration === null || appliedExpiresAt === null) {
      throw new StateError("applied state requires generation and expiry");
    }
    if (
      !legacyWithoutPolicyEpoch &&
      (appliedPolicyEpoch === null || appliedPolicyPayloadSha256 === null)
    ) {
      throw new StateError(
        "schema-v3 applied state requires exact policy epoch and payload digest",
      );
    }
  } else if (value.phase === "reserved") {
    const hasAppliedPolicyMaterial =
      appliedGeneration !== null ||
      appliedExpiresAt !== null ||
      appliedPolicyEpoch !== null ||
      appliedPolicyPayloadSha256 !== null ||
      appliedTuples.length !== 0;
    if (
      !legacyWithoutPolicyEpoch &&
      hasAppliedPolicyMaterial &&
      (
        appliedGeneration === null ||
        appliedExpiresAt === null ||
        appliedPolicyEpoch === null ||
        appliedPolicyPayloadSha256 === null
      )
    ) {
      throw new StateError(
        "schema-v3 reserved state with retained applied policy material requires consistent generation, expiry, and policy binding",
      );
    }
  } else if (value.phase === "failClosed") {
    if (
      appliedGeneration !== null ||
      appliedExpiresAt !== null ||
      appliedPolicyEpoch !== null ||
      appliedPolicyPayloadSha256 !== null ||
      appliedTuples.length !== 0
    ) {
      throw new StateError("failClosed state cannot contain an applied policy");
    }
  }

  return {
    schemaVersion: 3,
    gatewayId,
    highWaterGeneration: value.highWaterGeneration,
    phase: value.phase,
    appliedGeneration,
    appliedExpiresAt,
    appliedPolicyEpoch,
    appliedPolicyPayloadSha256,
    appliedTuples,
    pendingConntrackDeletes,
  };
}

async function syncDirectory(directory) {
  let handle;
  try {
    handle = await open(directory, "r");
    await handle.sync();
  } catch (error) {
    // Windows does not permit fsync on a directory. Linux, the deployment
    // target, does; ignore only the platform-specific unsupported errors.
    if (!["EINVAL", "EPERM", "EISDIR"].includes(error.code)) throw error;
  } finally {
    await handle?.close();
  }
}

export function isUnsafeFirewallStateMetadata(metadata, {
  maximumBytes = MAXIMUM_STATE_BYTES,
  platform = process.platform,
  effectiveUid = typeof process.geteuid === "function" ? process.geteuid() : null,
} = {}) {
  return (
    metadata === null ||
    typeof metadata !== "object" ||
    typeof metadata.isFile !== "function" ||
    typeof metadata.isSymbolicLink !== "function" ||
    !Number.isSafeInteger(maximumBytes) ||
    maximumBytes < 1 ||
    !metadata.isFile() ||
    metadata.isSymbolicLink() ||
    metadata.size < 1 ||
    metadata.size > maximumBytes ||
    (platform !== "win32" && (metadata.mode & 0o077) !== 0) ||
    (
      platform !== "win32" &&
      effectiveUid !== null &&
      metadata.uid !== effectiveUid
    )
  );
}

function isUnsafeStateDirectoryMetadata(metadata, {
  platform = process.platform,
  effectiveUid = typeof process.geteuid === "function" ? process.geteuid() : null,
} = {}) {
  return (
    metadata === null ||
    typeof metadata !== "object" ||
    typeof metadata.isDirectory !== "function" ||
    typeof metadata.isSymbolicLink !== "function" ||
    !metadata.isDirectory() ||
    metadata.isSymbolicLink() ||
    (platform !== "win32" && (metadata.mode & 0o077) !== 0) ||
    (
      platform !== "win32" &&
      effectiveUid !== null &&
      metadata.uid !== effectiveUid
    )
  );
}

function isUnsafeLockFileMetadata(metadata, {
  platform = process.platform,
  effectiveUid = typeof process.geteuid === "function" ? process.geteuid() : null,
} = {}) {
  return (
    metadata === null ||
    typeof metadata !== "object" ||
    typeof metadata.isFile !== "function" ||
    typeof metadata.isSymbolicLink !== "function" ||
    !metadata.isFile() ||
    metadata.isSymbolicLink() ||
    metadata.size < 1 ||
    metadata.size > MAXIMUM_LOCK_BYTES ||
    (platform !== "win32" && (metadata.mode & 0o077) !== 0) ||
    (
      platform !== "win32" &&
      effectiveUid !== null &&
      metadata.uid !== effectiveUid
    )
  );
}

export class StateStore {
  constructor({
    directory,
    gatewayId,
    malformedLockStaleMs = 30_000,
    platform = process.platform,
    effectiveUid = typeof process.geteuid === "function" ? process.geteuid() : null,
  }) {
    if (typeof directory !== "string" || directory.length === 0) {
      throw new ValidationError("state directory is required");
    }
    this.directory = path.resolve(directory);
    this.gatewayId = validateGatewayId(gatewayId);
    this.statePath = path.join(this.directory, STATE_FILE);
    this.lockPath = path.join(this.directory, LOCK_FILE);
    this.malformedLockStaleMs = malformedLockStaleMs;
    this.platform = platform;
    this.effectiveUid = effectiveUid;
  }

  async initialize() {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const metadata = await lstat(this.directory);
    if (isUnsafeStateDirectoryMetadata(metadata, {
      platform: this.platform,
      effectiveUid: this.effectiveUid,
    })) {
      throw new StateError(
        "firewall state directory must be service-owned, non-symlink, and private",
      );
    }
  }

  async #readStateFile({ expectedRaw = null } = {}) {
    let metadata;
    try {
      metadata = await lstat(this.statePath);
    } catch (error) {
      if (error.code === "ENOENT") return null;
      throw new StateError("failed to inspect firewall state", { cause: error });
    }
    if (isUnsafeFirewallStateMetadata(metadata, {
      platform: this.platform,
      effectiveUid: this.effectiveUid,
    })) {
      throw new StateError(
        "firewall state must be a private non-symlink regular file",
      );
    }
    let handle;
    let raw;
    try {
      handle = await open(
        this.statePath,
        fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
      );
      const opened = await handle.stat();
      if (
        isUnsafeFirewallStateMetadata(opened, {
          platform: this.platform,
          effectiveUid: this.effectiveUid,
        }) ||
        opened.dev !== metadata.dev ||
        opened.ino !== metadata.ino ||
        opened.size !== metadata.size
      ) {
        throw new StateError("firewall state changed or became unsafe while opening it");
      }
      raw = await handle.readFile({ encoding: "utf8" });
      if (
        Buffer.byteLength(raw, "utf8") !== opened.size ||
        raw.includes("\u0000")
      ) {
        throw new StateError(
          "firewall state content must match the opened file size and contain text JSON only",
        );
      }
      if (expectedRaw !== null && raw !== expectedRaw) {
        throw new StateError("firewall state final content did not match the saved state");
      }
    } catch (error) {
      if (error instanceof StateError) throw error;
      throw new StateError("failed to safely read firewall state", { cause: error });
    } finally {
      await handle?.close();
    }
    return raw;
  }

  async load() {
    await this.initialize();
    const raw = await this.#readStateFile();
    if (raw === null) return emptyState(this.gatewayId);
    return this.#parseCanonicalState(raw);
  }

  #parseCanonicalState(raw) {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new StateError("firewall state is not valid JSON", {
        cause: error,
      });
    }
    let canonical;
    try {
      canonical = `${canonicalJson(parsed)}\n`;
    } catch (error) {
      throw new StateError("firewall state cannot be canonicalized", {
        cause: error,
      });
    }
    if (raw !== canonical) {
      throw new StateError(
        "firewall state is not in its canonical on-disk representation",
      );
    }
    return validateStoredState(parsed, this.gatewayId);
  }

  async save(state) {
    const validated = validateStoredState(state, this.gatewayId);
    await this.initialize();
    const current = await this.load();
    if (validated.highWaterGeneration < current.highWaterGeneration) {
      throw new StateError(
        `refusing to decrease high-water generation from ${current.highWaterGeneration} to ${validated.highWaterGeneration}`,
      );
    }
    const temporaryPath = path.join(
      this.directory,
      `.${STATE_FILE}.${process.pid}.${randomUUID()}.tmp`,
    );
    const serialized = `${canonicalJson(validated)}\n`;
    let handle;
    try {
      handle = await open(
        temporaryPath,
        fsConstants.O_WRONLY |
          fsConstants.O_CREAT |
          fsConstants.O_EXCL |
          (fsConstants.O_NOFOLLOW ?? 0),
        0o600,
      );
      await handle.writeFile(serialized, "utf8");
      if (this.platform !== "win32") await handle.chmod(0o600);
      await handle.sync();
      await handle.close();
      handle = undefined;
      await rename(temporaryPath, this.statePath);
      await this.#readStateFile({ expectedRaw: serialized });
      await syncDirectory(this.directory);
    } catch (error) {
      await handle?.close();
      await rm(temporaryPath, { force: true });
      throw new StateError("failed to durably persist firewall state", {
        cause: error,
      });
    }
  }

  async #pidIsAlive(pid) {
    if (!Number.isSafeInteger(pid) || pid < 1) return false;
    try {
      process.kill(pid, 0);
      return true;
    } catch (error) {
      return error.code === "EPERM";
    }
  }

  #parseLock(raw) {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new StateError("reconciliation lock is not valid JSON", {
        cause: error,
      });
    }
    try {
      if (`${canonicalJson(parsed)}\n` !== raw) {
        throw new StateError(
          "reconciliation lock is not in its canonical on-disk representation",
        );
      }
      assertExactKeys(parsed, ["pid", "startedAt"], "reconciliation lock");
      if (!Number.isSafeInteger(parsed.pid) || parsed.pid < 1) {
        throw new StateError(
          "reconciliation lock pid must be a positive safe integer",
        );
      }
      const startedAtMs = validateTimestamp(
        parsed.startedAt,
        "reconciliation lock startedAt",
      );
      if (startedAtMs > Date.now() + 5000) {
        throw new StateError(
          "reconciliation lock startedAt is too far in the future",
        );
      }
      return {
        pid: parsed.pid,
        startedAt: parsed.startedAt,
      };
    } catch (error) {
      if (error instanceof StateError) throw error;
      throw new StateError(
        "reconciliation lock exists but is incomplete or cannot be validated",
        { cause: error },
      );
    }
  }

  async #openLock() {
    try {
      return await open(this.lockPath, "wx", 0o600);
    } catch (error) {
      if (error.code !== "EEXIST") {
        throw new StateError("failed to acquire reconciliation lock", {
          cause: error,
        });
      }
    }

    let lock;
    let metadata;
    try {
      metadata = await this.#inspectExistingLockForRecovery();
      const raw = await this.#readLockFile(metadata);
      lock = this.#parseLock(raw);
    } catch (error) {
      if (
        metadata &&
        Date.now() - metadata.mtimeMs >= this.malformedLockStaleMs
      ) {
        await rm(this.lockPath);
        try {
          return await open(this.lockPath, "wx", 0o600);
        } catch (retryError) {
          throw new StateError(
            "lost the race to recover a stale malformed reconciliation lock",
            { cause: retryError },
          );
        }
      }
      throw new StateError(
        "reconciliation lock exists but is incomplete or cannot be validated",
        { cause: error },
      );
    }
    if (await this.#pidIsAlive(lock.pid)) {
      throw new StateError(
        `another reconciler process holds the lock (pid ${lock.pid})`,
      );
    }
    await rm(this.lockPath);
    try {
      return await open(this.lockPath, "wx", 0o600);
    } catch (error) {
      throw new StateError("lost the race to acquire reconciliation lock", {
        cause: error,
      });
    }
  }

  async #inspectExistingLockForRecovery() {
    try {
      const metadata = await lstat(this.lockPath);
      if (
        metadata.isSymbolicLink() ||
        !metadata.isFile() ||
        metadata.size > MAXIMUM_LOCK_BYTES ||
        (
          this.platform !== "win32" &&
          this.effectiveUid !== null &&
          metadata.uid !== this.effectiveUid
        )
      ) {
        throw new StateError("reconciliation lock file is unsafe");
      }
      return metadata;
    } catch (error) {
      if (error instanceof StateError) throw error;
      throw new StateError("failed to inspect reconciliation lock", {
        cause: error,
      });
    }
  }

  async #readLockFile(metadata) {
    let handle;
    try {
      handle = await open(
        this.lockPath,
        fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
      );
      const opened = await handle.stat();
      if (
        isUnsafeLockFileMetadata(opened, {
          platform: this.platform,
          effectiveUid: this.effectiveUid,
        }) ||
        opened.dev !== metadata.dev ||
        opened.ino !== metadata.ino ||
        opened.size !== metadata.size
      ) {
        throw new StateError("reconciliation lock file is unsafe");
      }
      const raw = await handle.readFile({ encoding: "utf8" });
      if (
        Buffer.byteLength(raw, "utf8") !== opened.size ||
        raw.includes("\u0000")
      ) {
        throw new StateError("reconciliation lock file content is unsafe");
      }
      return raw;
    } finally {
      await handle?.close();
    }
  }

  async withLock(callback) {
    await this.initialize();
    const handle = await this.#openLock();
    try {
      await handle.writeFile(
        `${canonicalJson({ pid: process.pid, startedAt: new Date().toISOString() })}\n`,
        "utf8",
      );
      await handle.sync();
      return await callback();
    } finally {
      await handle.close();
      await rm(this.lockPath, { force: true });
    }
  }
}
