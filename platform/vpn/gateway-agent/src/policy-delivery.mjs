import { randomBytes } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import {
  lstat,
  open,
  rename,
  unlink,
} from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { BrokerError, GatewayAgentError } from './errors.mjs';

const ENVELOPE_KEYS = Object.freeze([
  'algorithm',
  'format',
  'keyId',
  'payload',
  'signature',
]);
const ENVELOPE_FORMAT = 'secure-transmission.gateway-policy.v1';
const KEY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u;
const MAXIMUM_DECODED_PAYLOAD_BYTES = 16 * 1024 * 1024;

function invalidEnvelope(message, cause = undefined) {
  return new BrokerError('INVALID_GATEWAY_POLICY_ENVELOPE', message, {
    rejected: true,
    cause,
  });
}

function decodeCanonicalBase64Url(value, name, maximumBytes) {
  if (
    typeof value !== 'string'
    || value.length === 0
    || !BASE64URL_PATTERN.test(value)
  ) {
    throw invalidEnvelope(`${name} must be nonempty unpadded base64url`);
  }
  let decoded;
  try {
    decoded = Buffer.from(value, 'base64url');
  } catch (error) {
    throw invalidEnvelope(`${name} is invalid`, error);
  }
  if (
    decoded.byteLength === 0
    || decoded.byteLength > maximumBytes
    || decoded.toString('base64url') !== value
  ) {
    throw invalidEnvelope(`${name} is noncanonical or exceeds its size limit`);
  }
  return decoded;
}

export function validateGatewayPolicyEnvelope(value, maximumResponseBytes = 20_000_000) {
  if (
    value === null
    || typeof value !== 'object'
    || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
  ) {
    throw invalidEnvelope('Gateway policy envelope must be a plain JSON object');
  }
  const actualKeys = Object.keys(value).sort();
  const expectedKeys = [...ENVELOPE_KEYS].sort();
  if (
    actualKeys.length !== expectedKeys.length
    || actualKeys.some((key, index) => key !== expectedKeys[index])
  ) {
    throw invalidEnvelope('Gateway policy envelope has unsupported or missing fields');
  }
  if (value.algorithm !== 'Ed25519' || value.format !== ENVELOPE_FORMAT) {
    throw invalidEnvelope('Gateway policy envelope algorithm or format is unsupported');
  }
  if (typeof value.keyId !== 'string' || !KEY_ID_PATTERN.test(value.keyId)) {
    throw invalidEnvelope('Gateway policy envelope keyId is invalid');
  }
  if (!Number.isSafeInteger(maximumResponseBytes) || maximumResponseBytes < 1) {
    throw new GatewayAgentError(
      'INVALID_POLICY_RESPONSE_LIMIT',
      'Gateway policy response size limit is invalid',
    );
  }
  if (Buffer.byteLength(JSON.stringify(value), 'utf8') > maximumResponseBytes) {
    throw invalidEnvelope('Gateway policy envelope exceeds its response size limit');
  }

  decodeCanonicalBase64Url(
    value.payload,
    'Gateway policy payload',
    MAXIMUM_DECODED_PAYLOAD_BYTES,
  );
  const signature = decodeCanonicalBase64Url(
    value.signature,
    'Gateway policy signature',
    128,
  );
  if (signature.byteLength !== 64) {
    throw invalidEnvelope('Gateway policy Ed25519 signature must be exactly 64 bytes');
  }

  const envelope = Object.freeze({
    algorithm: value.algorithm,
    format: value.format,
    keyId: value.keyId,
    payload: value.payload,
    signature: value.signature,
  });
  return envelope;
}

export function isUnsafePolicyInboxMetadata(metadata, {
  maximumResponseBytes,
  platform = process.platform,
  effectiveUid = typeof process.geteuid === 'function' ? process.geteuid() : null,
} = {}) {
  return (
    metadata === null
    || typeof metadata !== 'object'
    || !Number.isSafeInteger(maximumResponseBytes)
    || maximumResponseBytes < 1
    || typeof metadata.isFile !== 'function'
    || typeof metadata.isSymbolicLink !== 'function'
    || !metadata.isFile()
    || metadata.isSymbolicLink()
    || metadata.size < 1
    || metadata.size > maximumResponseBytes
    || (platform !== 'win32' && (metadata.mode & 0o027) !== 0)
    || (
      platform !== 'win32'
      && effectiveUid !== null
      && metadata.uid !== effectiveUid
    )
  );
}

export class PolicyInboxWriter {
  #runtimeDirectory;
  #inboxFile;
  #maximumResponseBytes;
  #platform;
  #effectiveUid;
  #initialized = false;
  #writeTail = Promise.resolve();

  constructor({
    runtimeDirectory,
    inboxFile,
    maximumResponseBytes,
    platform = process.platform,
    effectiveUid = typeof process.geteuid === 'function' ? process.geteuid() : null,
  }) {
    if (dirname(inboxFile) !== runtimeDirectory) {
      throw new GatewayAgentError(
        'INVALID_POLICY_INBOX',
        'Gateway policy inbox must be directly inside its runtime directory',
      );
    }
    this.#runtimeDirectory = runtimeDirectory;
    this.#inboxFile = inboxFile;
    this.#maximumResponseBytes = maximumResponseBytes;
    this.#platform = platform;
    this.#effectiveUid = effectiveUid;
  }

  async initialize() {
    await this.#verifyRuntimeDirectory();
    await this.#verifyExistingInbox({ requireCanonicalEnvelope: true });
    this.#initialized = true;
  }

  write(value) {
    if (!this.#initialized) {
      throw new GatewayAgentError(
        'POLICY_INBOX_NOT_INITIALIZED',
        'Gateway policy inbox is not initialized',
      );
    }
    const envelope = validateGatewayPolicyEnvelope(value, this.#maximumResponseBytes);
    const payload = JSON.stringify(envelope);
    if (Buffer.byteLength(payload, 'utf8') > this.#maximumResponseBytes) {
      throw new BrokerError(
        'INVALID_GATEWAY_POLICY_ENVELOPE',
        'Gateway policy inbox content exceeds its size limit',
        { rejected: true },
      );
    }
    const operation = this.#writeTail.then(() => this.#writeAtomically(payload));
    // Keep serialization after a failed attempt without poisoning every later
    // policy poll. The failing caller still receives the original rejection.
    this.#writeTail = operation.catch(() => {});
    return operation;
  }

  async #verifyRuntimeDirectory() {
    let metadata;
    try {
      metadata = await lstat(this.#runtimeDirectory);
    } catch (error) {
      throw new GatewayAgentError(
        'POLICY_RUNTIME_DIRECTORY_UNAVAILABLE',
        'Gateway policy runtime directory is unavailable',
        { cause: error },
      );
    }
    if (
      !metadata.isDirectory()
      || metadata.isSymbolicLink()
      || (this.#platform !== 'win32' && (metadata.mode & 0o022) !== 0)
      || (
        this.#platform !== 'win32'
        && this.#effectiveUid !== null
        && metadata.uid !== this.#effectiveUid
      )
    ) {
      throw new GatewayAgentError(
        'UNSAFE_POLICY_RUNTIME_DIRECTORY',
        'Gateway policy runtime directory must be service-owned, non-symlink, and not writable by group or others',
      );
    }
    return metadata;
  }

  async #verifyExistingInbox({
    expectedPayload = null,
    requireCanonicalEnvelope = false,
  } = {}) {
    let metadata;
    try {
      metadata = await lstat(this.#inboxFile);
    } catch (error) {
      if (error?.code === 'ENOENT') return;
      throw new GatewayAgentError(
        'POLICY_INBOX_UNAVAILABLE',
        'Unable to inspect the gateway policy inbox',
        { cause: error },
      );
    }
    if (isUnsafePolicyInboxMetadata(metadata, {
      maximumResponseBytes: this.#maximumResponseBytes,
      platform: this.#platform,
      effectiveUid: this.#effectiveUid,
    })) {
      throw new GatewayAgentError(
        'UNSAFE_POLICY_INBOX',
        'Gateway policy inbox must be a service-owned, non-symlink regular file without write access for other principals',
      );
    }
    let handle;
    try {
      handle = await open(
        this.#inboxFile,
        fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
      );
      const opened = await handle.stat();
      if (
        isUnsafePolicyInboxMetadata(opened, {
          maximumResponseBytes: this.#maximumResponseBytes,
          platform: this.#platform,
          effectiveUid: this.#effectiveUid,
        })
        || opened.dev !== metadata.dev
        || opened.ino !== metadata.ino
        || opened.size !== metadata.size
      ) {
        throw new GatewayAgentError(
          'UNSAFE_POLICY_INBOX',
          'Gateway policy inbox changed or became unsafe while opening it',
        );
      }
      if (expectedPayload !== null || requireCanonicalEnvelope) {
        const content = await handle.readFile({ encoding: 'utf8' });
        if (
          Buffer.byteLength(content, 'utf8') !== opened.size
          || content.includes('\u0000')
        ) {
          throw new GatewayAgentError(
            'UNSAFE_POLICY_INBOX',
            'Gateway policy inbox content must match the opened file size and contain text JSON only',
          );
        }
        if (expectedPayload !== null && content !== expectedPayload) {
          throw new GatewayAgentError(
            'POLICY_INBOX_WRITE_FAILED',
            'Gateway policy inbox final content did not match the delivered policy',
          );
        }
        if (requireCanonicalEnvelope) {
          let parsed;
          try {
            parsed = JSON.parse(content);
          } catch (error) {
            throw new GatewayAgentError(
              'UNSAFE_POLICY_INBOX',
              'Gateway policy inbox must contain a canonical gateway policy envelope',
              { cause: error },
            );
          }
          const canonical = JSON.stringify(
            validateGatewayPolicyEnvelope(parsed, this.#maximumResponseBytes),
          );
          if (canonical !== content) {
            throw new GatewayAgentError(
              'UNSAFE_POLICY_INBOX',
              'Gateway policy inbox must contain the canonical gateway policy envelope',
            );
          }
        }
      }
    } catch (error) {
      if (error instanceof GatewayAgentError || error instanceof BrokerError) throw error;
      throw new GatewayAgentError(
        'POLICY_INBOX_UNAVAILABLE',
        'Unable to open and verify the gateway policy inbox',
        { cause: error },
      );
    } finally {
      await handle?.close();
    }
  }

  async #writeAtomically(payload) {
    const before = await this.#verifyRuntimeDirectory();
    await this.#verifyExistingInbox();
    const temporary = join(
      this.#runtimeDirectory,
      `.${basename(this.#inboxFile)}.${process.pid}.${randomBytes(12).toString('hex')}.tmp`,
    );
    let handle;
    try {
      handle = await open(
        temporary,
        fsConstants.O_WRONLY
          | fsConstants.O_CREAT
          | fsConstants.O_EXCL
          | (fsConstants.O_NOFOLLOW ?? 0),
        0o600,
      );
      await handle.writeFile(payload, { encoding: 'utf8' });
      // The firewall watcher is placed in the service group by its systemd
      // drop-in. It receives read-only access; no non-owner may modify policy.
      if (this.#platform !== 'win32') await handle.chmod(0o640);
      await handle.sync();
      await handle.close();
      handle = null;

      const after = await this.#verifyRuntimeDirectory();
      if (before.dev !== after.dev || before.ino !== after.ino) {
        throw new GatewayAgentError(
          'UNSAFE_POLICY_RUNTIME_DIRECTORY',
          'Gateway policy runtime directory changed during delivery',
        );
      }
      await this.#verifyExistingInbox();
      await rename(temporary, this.#inboxFile);
      await this.#verifyExistingInbox({ expectedPayload: payload });
      if (this.#platform !== 'win32') {
        const directoryHandle = await open(
          this.#runtimeDirectory,
          fsConstants.O_RDONLY
            | (fsConstants.O_DIRECTORY ?? 0)
            | (fsConstants.O_NOFOLLOW ?? 0),
        );
        try {
          await directoryHandle.sync();
        } finally {
          await directoryHandle.close();
        }
      }
    } catch (error) {
      try {
        await unlink(temporary);
      } catch (cleanupError) {
        if (cleanupError?.code !== 'ENOENT') {
          throw new GatewayAgentError(
            'POLICY_INBOX_WRITE_FAILED',
            'Unable to clean up a failed gateway policy delivery',
            { cause: cleanupError },
          );
        }
      }
      if (error instanceof GatewayAgentError || error instanceof BrokerError) throw error;
      throw new GatewayAgentError(
        'POLICY_INBOX_WRITE_FAILED',
        'Unable to durably deliver the gateway policy',
        { cause: error },
      );
    } finally {
      await handle?.close();
    }
  }
}
