import { constants as fsConstants } from 'node:fs';
import {
  lstat,
  open,
  rename,
  unlink,
} from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { GatewayAgentError } from './errors.mjs';
import {
  GATEWAY_ID_PATTERN,
  SHA256_PATTERN,
  isUsableHost,
  ipv4ToInteger,
  parseIpv4Cidr,
  requireExactKeys,
  requirePlainObject,
  requireUuid,
} from './validation.mjs';

const TERMINATION_REASONS = new Set([
  'client_disconnect',
  'gateway_shutdown',
  'transport_failure',
  'gateway_policy_rejected',
]);
const PHASES = new Set(['authorized', 'established', 'terminating']);
const CANONICAL_UTC_TIMESTAMP_PATTERN =
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u;
const STRONGSWAN_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const STRONGSWAN_SPI_PATTERN = /^[A-Fa-f0-9]{16}$/u;
const SECURITY_PROFILE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u;

export function emptyState(gatewayId, poolCidr) {
  return {
    version: 1,
    gatewayId,
    poolCidr,
    revocationCursor: 0,
    sessions: [],
    pendingTerminations: [],
  };
}

function validateLocalSession(value) {
  requirePlainObject(value, 'local session');
  const keys = [
    'cid',
    'kid',
    'brokerSessionId',
    'deviceId',
    'certificateThumbprint',
    'tunnelInstanceId',
    'clientNonceSha256',
    'reauthSessionSha256',
    'tunnelIp',
    'authorizationExpiresAt',
    'leaseExpiresAt',
    'nextHeartbeatAt',
    'establishmentDeadline',
    'phase',
    'brokerTerminationNeeded',
    'terminationReason',
  ];
  requireExactKeys(value, keys, ['applicationId', 'transport'], 'local session');
  if (
    !Number.isInteger(value.cid)
    || value.cid < 0
    || value.cid > 4_294_967_295
    || !Number.isInteger(value.kid)
    || value.kid < 0
    || value.kid > 4_294_967_295
  ) {
    throw new GatewayAgentError('INVALID_STATE', 'Local session CID/KID is invalid');
  }
  requireUuid(value.brokerSessionId, 'brokerSessionId');
  requireUuid(value.deviceId, 'deviceId');
  if (value.applicationId !== undefined) requireUuid(value.applicationId, 'applicationId');
  requireUuid(value.tunnelInstanceId, 'tunnelInstanceId');
  ipv4ToInteger(value.tunnelIp, 'tunnelIp');
  if (
    typeof value.certificateThumbprint !== 'string'
    || !SHA256_PATTERN.test(value.certificateThumbprint)
    || typeof value.clientNonceSha256 !== 'string'
    || !SHA256_PATTERN.test(value.clientNonceSha256)
    || (value.reauthSessionSha256 !== null
      && (typeof value.reauthSessionSha256 !== 'string' || !SHA256_PATTERN.test(value.reauthSessionSha256)))
    || !PHASES.has(value.phase)
    || typeof value.brokerTerminationNeeded !== 'boolean'
    || (value.terminationReason !== null && !TERMINATION_REASONS.has(value.terminationReason))
    || (value.phase !== 'terminating' && value.terminationReason !== null)
  ) {
    throw new GatewayAgentError('INVALID_STATE', 'Local session security binding is invalid');
  }
  const timestamps = new Map();
  for (const name of [
    'authorizationExpiresAt',
    'leaseExpiresAt',
    'nextHeartbeatAt',
    'establishmentDeadline',
  ]) {
    const milliseconds = validateCanonicalTimestamp(value[name], name);
    timestamps.set(name, milliseconds);
  }
  if (timestamps.get('leaseExpiresAt') > timestamps.get('authorizationExpiresAt')) {
    throw new GatewayAgentError(
      'INVALID_STATE',
      'Local session lease cannot exceed authorization',
    );
  }
  if (timestamps.get('nextHeartbeatAt') > timestamps.get('leaseExpiresAt')) {
    throw new GatewayAgentError(
      'INVALID_STATE',
      'Local session next heartbeat cannot exceed its broker lease',
    );
  }
  if (timestamps.get('establishmentDeadline') > timestamps.get('authorizationExpiresAt')) {
    throw new GatewayAgentError(
      'INVALID_STATE',
      'Local session establishment deadline cannot exceed authorization',
    );
  }
  return {
    ...value,
    ...(value.transport === undefined
      ? {}
      : { transport: validateTransportMetadata(value.transport) }),
  };
}

function validateTransportMetadata(value) {
  requirePlainObject(value, 'local session transport');
  requireExactKeys(value, [
    'childSaId',
    'ikeSaId',
    'ikeSpiI',
    'ikeSpiR',
    'negotiatedProposal',
    'pqc',
    'protocol',
    'securityProfileId',
    'xfrmInterfaceId',
    'xfrmInterfaceName',
  ], [], 'local session transport');
  requirePlainObject(value.pqc, 'local session transport PQC evidence');
  requireExactKeys(value.pqc, [
    'additionalKeyExchange',
    'downgradeRejected',
    'profile',
  ], [], 'local session transport PQC evidence');
  if (
    value.protocol !== 'strongswan-ikev2'
    || (value.ikeSaId !== null && (typeof value.ikeSaId !== 'string' || !STRONGSWAN_ID_PATTERN.test(value.ikeSaId)))
    || (value.childSaId !== null && (typeof value.childSaId !== 'string' || !STRONGSWAN_ID_PATTERN.test(value.childSaId)))
    || (value.ikeSpiI !== null && (typeof value.ikeSpiI !== 'string' || !STRONGSWAN_SPI_PATTERN.test(value.ikeSpiI)))
    || (value.ikeSpiR !== null && (typeof value.ikeSpiR !== 'string' || !STRONGSWAN_SPI_PATTERN.test(value.ikeSpiR)))
    || (value.xfrmInterfaceId !== null && (!Number.isSafeInteger(value.xfrmInterfaceId) || value.xfrmInterfaceId < 0 || value.xfrmInterfaceId > 4_294_967_295))
    || (value.xfrmInterfaceName !== null && (typeof value.xfrmInterfaceName !== 'string' || !/^[A-Za-z0-9_.:-]{1,15}$/u.test(value.xfrmInterfaceName)))
    || (value.negotiatedProposal !== null && (typeof value.negotiatedProposal !== 'string' || !/^[A-Za-z0-9+_,.-]{3,256}$/u.test(value.negotiatedProposal)))
    || typeof value.securityProfileId !== 'string'
    || !SECURITY_PROFILE_PATTERN.test(value.securityProfileId)
    || !['classical', 'hybrid-pqc'].includes(value.pqc.profile)
    || typeof value.pqc.downgradeRejected !== 'boolean'
    || (value.pqc.additionalKeyExchange !== null && (typeof value.pqc.additionalKeyExchange !== 'string' || !/^[A-Za-z0-9._:-]{3,64}$/u.test(value.pqc.additionalKeyExchange)))
    || (value.pqc.profile === 'hybrid-pqc' && value.pqc.additionalKeyExchange === null)
  ) {
    throw new GatewayAgentError('INVALID_STATE', 'Local session transport metadata is invalid');
  }
  return {
    protocol: value.protocol,
    ikeSaId: value.ikeSaId,
    childSaId: value.childSaId,
    ikeSpiI: value.ikeSpiI,
    ikeSpiR: value.ikeSpiR,
    xfrmInterfaceId: value.xfrmInterfaceId,
    xfrmInterfaceName: value.xfrmInterfaceName,
    negotiatedProposal: value.negotiatedProposal,
    securityProfileId: value.securityProfileId,
    pqc: {
      profile: value.pqc.profile,
      additionalKeyExchange: value.pqc.additionalKeyExchange,
      downgradeRejected: value.pqc.downgradeRejected,
    },
  };
}

function validateCanonicalTimestamp(value, name) {
  const milliseconds = typeof value === 'string' ? Date.parse(value) : Number.NaN;
  if (
    typeof value !== 'string'
    || value.length > 40
    || !CANONICAL_UTC_TIMESTAMP_PATTERN.test(value)
    || !Number.isFinite(milliseconds)
    || new Date(milliseconds).toISOString() !== value
  ) {
    throw new GatewayAgentError('INVALID_STATE', `Local session ${name} is invalid`);
  }
  return milliseconds;
}

function validatePendingTermination(value) {
  requirePlainObject(value, 'pending termination');
  requireExactKeys(value, ['sessionId', 'reason'], [], 'pending termination');
  requireUuid(value.sessionId, 'pending termination sessionId');
  if (!TERMINATION_REASONS.has(value.reason)) {
    throw new GatewayAgentError('INVALID_STATE', 'Pending termination reason is invalid');
  }
  return { sessionId: value.sessionId, reason: value.reason };
}

export function validateState(value, gatewayId, poolCidr) {
  requirePlainObject(value, 'state');
  requireExactKeys(
    value,
    ['version', 'gatewayId', 'poolCidr', 'revocationCursor', 'sessions', 'pendingTerminations'],
    [],
    'state',
  );
  if (
    value.version !== 1
    || value.gatewayId !== gatewayId
    || !GATEWAY_ID_PATTERN.test(value.gatewayId)
    || value.poolCidr !== poolCidr
    || !Number.isSafeInteger(value.revocationCursor)
    || value.revocationCursor < 0
    || !Array.isArray(value.sessions)
    || value.sessions.length > 2000
    || !Array.isArray(value.pendingTerminations)
    || value.pendingTerminations.length > 4000
  ) {
    throw new GatewayAgentError('INVALID_STATE', 'Gateway state metadata is invalid or belongs to another gateway');
  }
  const parsedPool = parseIpv4Cidr(poolCidr, 'Gateway state pool CIDR');
  const sessions = value.sessions.map(validateLocalSession);
  const cids = new Set();
  const brokerIds = new Set();
  const ips = new Set();
  const tunnelInstances = new Set();
  const clientNonces = new Set();
  const reauthSessions = new Set();
  for (const session of sessions) {
    if (!isUsableHost(session.tunnelIp, parsedPool)) {
      throw new GatewayAgentError(
        'INVALID_STATE',
        'Gateway state contains a tunnel IP outside the configured pool',
      );
    }
    if (
      cids.has(session.cid)
      || brokerIds.has(session.brokerSessionId)
      || ips.has(session.tunnelIp)
      || tunnelInstances.has(session.tunnelInstanceId)
      || clientNonces.has(session.clientNonceSha256)
      || (
        session.reauthSessionSha256 !== null
        && reauthSessions.has(session.reauthSessionSha256)
      )
    ) {
      throw new GatewayAgentError('INVALID_STATE', 'Gateway state contains duplicate session bindings');
    }
    cids.add(session.cid);
    brokerIds.add(session.brokerSessionId);
    ips.add(session.tunnelIp);
    tunnelInstances.add(session.tunnelInstanceId);
    clientNonces.add(session.clientNonceSha256);
    if (session.reauthSessionSha256 !== null) reauthSessions.add(session.reauthSessionSha256);
  }
  const pendingTerminations = value.pendingTerminations.map(validatePendingTermination);
  if (new Set(pendingTerminations.map((item) => item.sessionId)).size !== pendingTerminations.length) {
    throw new GatewayAgentError('INVALID_STATE', 'Gateway state contains duplicate pending terminations');
  }
  return {
    version: 1,
    gatewayId,
    poolCidr,
    revocationCursor: value.revocationCursor,
    sessions,
    pendingTerminations,
  };
}

export function isUnsafeStateFileMetadata(metadata, {
  platform,
  effectiveUid,
} = {}) {
  return (
    !metadata.isFile()
    || metadata.isSymbolicLink()
    || (platform !== 'win32'
      && (
        (metadata.mode & 0o077) !== 0
        || (
          effectiveUid !== null
          && metadata.uid !== 0
          && metadata.uid !== effectiveUid
        )
      ))
  );
}

export class JsonStateStore {
  #path;
  #gatewayId;
  #poolCidr;
  #platform;
  #effectiveUid;
  #writeTail = Promise.resolve();

  constructor({
    path,
    gatewayId,
    poolCidr,
    platform = process.platform,
    effectiveUid = typeof process.geteuid === 'function' ? process.geteuid() : null,
  }) {
    this.#path = path;
    this.#gatewayId = gatewayId;
    this.#poolCidr = poolCidr;
    this.#platform = platform;
    this.#effectiveUid = effectiveUid;
  }

  async load() {
    let stat;
    try {
      stat = await lstat(this.#path);
    } catch (error) {
      if (error?.code === 'ENOENT') return emptyState(this.#gatewayId, this.#poolCidr);
      throw new GatewayAgentError('STATE_READ_FAILED', 'Unable to inspect gateway state', { cause: error });
    }
    if (
      isUnsafeStateFileMetadata(stat, {
        platform: this.#platform,
        effectiveUid: this.#effectiveUid,
      })
    ) {
      throw new GatewayAgentError('UNSAFE_STATE_FILE', 'Gateway state must be a private regular file');
    }
    if (stat.size < 1 || stat.size > 2_097_152) {
      throw new GatewayAgentError('INVALID_STATE', 'Gateway state has an invalid size');
    }
    let handle;
    try {
      handle = await open(this.#path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
      const after = await handle.stat();
      if (
        isUnsafeStateFileMetadata(after, {
          platform: this.#platform,
          effectiveUid: this.#effectiveUid,
        })
        || after.dev !== stat.dev
        || after.ino !== stat.ino
        || after.size !== stat.size
        || after.size < 1
        || after.size > 2_097_152
      ) {
        throw new GatewayAgentError('UNSAFE_STATE_FILE', 'Gateway state changed or has unsafe metadata');
      }
      const text = await handle.readFile({ encoding: 'utf8' });
      if (
        Buffer.byteLength(text, 'utf8') !== after.size
        || text.includes('\0')
      ) {
        throw new GatewayAgentError('INVALID_STATE', 'Gateway state has invalid content');
      }
      const state = validateState(
        JSON.parse(text),
        this.#gatewayId,
        this.#poolCidr,
      );
      if (`${JSON.stringify(state)}\n` !== text) {
        throw new GatewayAgentError(
          'INVALID_STATE',
          'Gateway state is not in canonical on-disk representation',
        );
      }
      return state;
    } catch (error) {
      if (error instanceof GatewayAgentError) throw error;
      throw new GatewayAgentError('INVALID_STATE', 'Gateway state is unreadable or corrupt', { cause: error });
    } finally {
      await handle?.close();
    }
  }

  save(value) {
    const state = validateState(value, this.#gatewayId, this.#poolCidr);
    const payload = `${JSON.stringify(state)}\n`;
    const operation = this.#writeTail
      .catch(() => undefined)
      .then(() => this.#writeAtomically(payload));
    this.#writeTail = operation.catch(() => undefined);
    return operation;
  }

  async #writeAtomically(payload) {
    const directory = dirname(this.#path);
    const directoryStat = await lstat(directory);
    if (
      !directoryStat.isDirectory()
      || directoryStat.isSymbolicLink()
      || (this.#platform !== 'win32' && (directoryStat.mode & 0o022) !== 0)
      || (this.#platform !== 'win32'
        && this.#effectiveUid !== null
        && directoryStat.uid !== 0
        && directoryStat.uid !== this.#effectiveUid)
    ) {
      throw new GatewayAgentError('UNSAFE_STATE_DIRECTORY', 'Gateway state directory permissions are unsafe');
    }
    const temporary = join(
      directory,
      `.${basename(this.#path)}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`,
    );
    let handle;
    try {
      handle = await open(temporary, 'wx', 0o600);
      await handle.writeFile(payload, { encoding: 'utf8' });
      await handle.sync();
      await handle.close();
      handle = null;
      await rename(temporary, this.#path);
      if (this.#platform !== 'win32') {
        const directoryHandle = await open(directory, fsConstants.O_RDONLY);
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
          throw new GatewayAgentError('STATE_WRITE_FAILED', 'Unable to clean up failed gateway state write', {
            cause: cleanupError,
          });
        }
      }
      throw new GatewayAgentError('STATE_WRITE_FAILED', 'Unable to durably persist gateway state', { cause: error });
    } finally {
      await handle?.close();
    }
  }
}

export class MemoryStateStore {
  constructor(initial) {
    this.value = structuredClone(initial);
    this.saves = 0;
  }

  async load() {
    return structuredClone(this.value);
  }

  async save(value) {
    this.value = structuredClone(value);
    this.saves += 1;
  }
}
