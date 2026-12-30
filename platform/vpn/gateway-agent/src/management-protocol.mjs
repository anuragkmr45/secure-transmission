import { GatewayAgentError } from './errors.mjs';
import { ipv4ToInteger, parseUint32 } from './validation.mjs';

const HEADER_PATTERN = /^>CLIENT:(CONNECT|REAUTH),([^,]+),([^,]+)$/u;
const SIMPLE_BLOCK_PATTERN = /^>CLIENT:(ESTABLISHED|DISCONNECT),([^,]+)$/u;
const ADDRESS_PATTERN = /^>CLIENT:ADDRESS,([^,]+),([^,]+),([01])$/u;
const ENV_PREFIX = '>CLIENT:ENV,';
const ENV_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/u;

export const MANAGEMENT_LIMITS = Object.freeze({
  maxChunkBytes: 65_536,
  maxBufferedBytes: 65_536,
  maxLineBytes: 16_384,
  maxBlockBytes: 65_536,
  maxEnvironmentEntries: 128,
  maxEnvironmentValueBytes: 8192,
});

function validateManagementLimits(value) {
  if (
    value === null
    || typeof value !== 'object'
    || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
  ) {
    throw new TypeError('management parser limits must be a plain object');
  }
  const actualKeys = Object.keys(value);
  for (const key of actualKeys) {
    if (!Object.hasOwn(MANAGEMENT_LIMITS, key)) {
      throw new TypeError(`unknown management parser limit: ${key}`);
    }
  }
  const limits = { ...MANAGEMENT_LIMITS };
  for (const [key, defaultValue] of Object.entries(MANAGEMENT_LIMITS)) {
    const override = value[key];
    if (override === undefined) continue;
    if (
      !Number.isSafeInteger(override)
      || override < 1
      || override > defaultValue
    ) {
      throw new TypeError(`${key} must be an integer from 1 through ${defaultValue}`);
    }
    limits[key] = override;
  }
  if (limits.maxBlockBytes < limits.maxLineBytes) {
    throw new TypeError('maxBlockBytes must be at least maxLineBytes');
  }
  return Object.freeze(limits);
}

function parseAddress(value) {
  const separator = value.indexOf('/');
  if (separator === -1) {
    ipv4ToInteger(value, 'CLIENT:ADDRESS address');
    return Object.freeze({ address: value, netmask: null });
  }
  if (value.indexOf('/', separator + 1) !== -1) {
    throw new GatewayAgentError('INVALID_MANAGEMENT_NOTIFICATION', 'CLIENT:ADDRESS contains multiple separators');
  }
  const address = value.slice(0, separator);
  const netmask = value.slice(separator + 1);
  ipv4ToInteger(address, 'CLIENT:ADDRESS address');
  ipv4ToInteger(netmask, 'CLIENT:ADDRESS netmask');
  return Object.freeze({ address, netmask });
}

export class ManagementNotificationParser {
  #buffer = Buffer.alloc(0);
  #block = null;
  #blockTimer = null;
  #failed = false;
  #onEvent;
  #onError;
  #onLine;
  #blockTimeoutMs;
  #limits;

  constructor({
    blockTimeoutMs = 5000,
    onEvent,
    onError,
    onLine = () => {},
    limits = {},
  }) {
    if (typeof onEvent !== 'function' || typeof onError !== 'function') {
      throw new TypeError('onEvent and onError callbacks are required');
    }
    if (!Number.isInteger(blockTimeoutMs) || blockTimeoutMs < 100 || blockTimeoutMs > 15_000) {
      throw new TypeError('blockTimeoutMs is invalid');
    }
    this.#blockTimeoutMs = blockTimeoutMs;
    this.#onEvent = onEvent;
    this.#onError = onError;
    this.#onLine = onLine;
    this.#limits = validateManagementLimits(limits);
  }

  feed(chunk) {
    if (this.#failed) return;
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (bytes.byteLength > this.#limits.maxChunkBytes) {
      this.#fail(new GatewayAgentError('MANAGEMENT_CHUNK_TOO_LARGE', 'Management socket chunk exceeded its limit'));
      return;
    }
    this.#buffer = Buffer.concat([this.#buffer, bytes]);
    while (!this.#failed) {
      const newline = this.#buffer.indexOf(0x0a);
      if (newline === -1) break;
      const raw = this.#buffer.subarray(0, newline);
      this.#buffer = this.#buffer.subarray(newline + 1);
      this.#consumeRawLine(raw);
    }
    if (!this.#failed && this.#buffer.byteLength > this.#limits.maxBufferedBytes) {
      this.#fail(new GatewayAgentError('MANAGEMENT_BUFFER_TOO_LARGE', 'Management socket line buffer exceeded its limit'));
    }
  }

  finish() {
    if (this.#failed) return;
    if (this.#buffer.byteLength !== 0 || this.#block !== null) {
      this.#fail(new GatewayAgentError('TRUNCATED_MANAGEMENT_NOTIFICATION', 'Management socket ended mid-notification'));
    }
  }

  close() {
    this.#clearTimer();
    this.#buffer = Buffer.alloc(0);
    this.#block = null;
  }

  #consumeRawLine(input) {
    let raw = input;
    if (raw.byteLength > 0 && raw[raw.byteLength - 1] === 0x0d) raw = raw.subarray(0, raw.byteLength - 1);
    if (raw.byteLength > this.#limits.maxLineBytes) {
      this.#fail(new GatewayAgentError('MANAGEMENT_LINE_TOO_LARGE', 'Management socket line exceeded its limit'));
      return;
    }
    if (raw.includes(0) || raw.includes(0x0d)) {
      this.#fail(new GatewayAgentError('INVALID_MANAGEMENT_LINE', 'Management socket line contains a control byte'));
      return;
    }
    let line;
    try {
      line = new TextDecoder('utf-8', { fatal: true }).decode(raw);
    } catch {
      this.#fail(new GatewayAgentError('INVALID_MANAGEMENT_UTF8', 'Management socket line is not valid UTF-8'));
      return;
    }
    try {
      this.#consumeLine(line, raw.byteLength + 1);
    } catch (error) {
      this.#fail(error instanceof GatewayAgentError
        ? error
        : new GatewayAgentError('INVALID_MANAGEMENT_NOTIFICATION', 'CLIENT notification parsing failed', {
            cause: error,
          }));
    }
  }

  #consumeLine(line, byteLength) {
    if (this.#block !== null) {
      this.#block.bytes += byteLength;
      if (this.#block.bytes > this.#limits.maxBlockBytes) {
        this.#fail(new GatewayAgentError('MANAGEMENT_BLOCK_TOO_LARGE', 'CLIENT notification exceeded its byte limit'));
        return;
      }
      if (!line.startsWith(ENV_PREFIX)) {
        this.#fail(new GatewayAgentError(
          'NON_ATOMIC_MANAGEMENT_NOTIFICATION',
          'A CLIENT notification was interleaved before ENV,END',
        ));
        return;
      }
      const field = line.slice(ENV_PREFIX.length);
      if (field === 'END') {
        const event = Object.freeze({
          type: this.#block.type,
          cid: this.#block.cid,
          kid: this.#block.kid,
          env: this.#block.env,
        });
        this.#block = null;
        this.#clearTimer();
        this.#onEvent(event);
        return;
      }
      const separator = field.indexOf('=');
      if (separator <= 0) {
        this.#fail(new GatewayAgentError('INVALID_MANAGEMENT_ENV', 'CLIENT environment entry is malformed'));
        return;
      }
      const name = field.slice(0, separator);
      const value = field.slice(separator + 1);
      if (
        !ENV_NAME_PATTERN.test(name)
        || this.#block.env.has(name)
        || Buffer.byteLength(value, 'utf8') > this.#limits.maxEnvironmentValueBytes
      ) {
        this.#fail(new GatewayAgentError(
          'INVALID_MANAGEMENT_ENV',
          'CLIENT environment entry has an invalid name, duplicate, or oversized value',
        ));
        return;
      }
      if (this.#block.env.size >= this.#limits.maxEnvironmentEntries) {
        this.#fail(new GatewayAgentError('TOO_MANY_MANAGEMENT_ENV', 'CLIENT notification has too many variables'));
        return;
      }
      this.#block.env.set(name, value);
      return;
    }

    if (line.startsWith(ENV_PREFIX)) {
      this.#fail(new GatewayAgentError('ORPHAN_MANAGEMENT_ENV', 'CLIENT ENV line appeared outside a notification'));
      return;
    }
    if (!line.startsWith('>CLIENT:')) {
      this.#onLine(line);
      return;
    }

    let match = HEADER_PATTERN.exec(line);
    if (match !== null) {
      this.#startBlock(match[1], parseUint32(match[2], 'CID'), parseUint32(match[3], 'KID'), byteLength);
      return;
    }
    match = SIMPLE_BLOCK_PATTERN.exec(line);
    if (match !== null) {
      this.#startBlock(match[1], parseUint32(match[2], 'CID'), null, byteLength);
      return;
    }
    match = ADDRESS_PATTERN.exec(line);
    if (match !== null) {
      const parsed = parseAddress(match[2]);
      this.#onEvent(Object.freeze({
        type: 'ADDRESS',
        cid: parseUint32(match[1], 'CID'),
        address: parsed.address,
        netmask: parsed.netmask,
        primary: match[3] === '1',
      }));
      return;
    }
    this.#fail(new GatewayAgentError(
      'UNKNOWN_MANAGEMENT_NOTIFICATION',
      'Unsupported or malformed CLIENT notification received',
    ));
  }

  #startBlock(type, cid, kid, initialBytes) {
    this.#block = {
      type,
      cid,
      kid,
      env: new Map(),
      bytes: initialBytes,
    };
    this.#blockTimer = setTimeout(() => {
      this.#fail(new GatewayAgentError('MANAGEMENT_BLOCK_TIMEOUT', 'CLIENT notification did not terminate in time'));
    }, this.#blockTimeoutMs);
    this.#blockTimer.unref?.();
  }

  #clearTimer() {
    if (this.#blockTimer !== null) clearTimeout(this.#blockTimer);
    this.#blockTimer = null;
  }

  #fail(error) {
    if (this.#failed) return;
    this.#failed = true;
    this.#clearTimer();
    this.#buffer = Buffer.alloc(0);
    this.#block = null;
    this.#onError(error);
  }
}
