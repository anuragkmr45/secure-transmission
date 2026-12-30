import { spawn } from 'node:child_process';
import { createConnection } from 'node:net';
import { lstat } from 'node:fs/promises';
import { GatewayAgentError } from './errors.mjs';
import {
  ipv4ToInteger,
  normalizeCertificateThumbprint,
  parseUint32,
} from './validation.mjs';
import { validateStrongSwanTransportEvidence } from './admission-cache.mjs';

const SAFE_TERMINATE_REASON_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/u;
const MAX_VICI_SEGMENT_BYTES = 512 * 1024;
const SAFE_VICI_NAME_PATTERN = /^[A-Za-z0-9_.:-]{1,127}$/u;
const VICI_EVENTS = Object.freeze(['child-updown', 'ike-updown', 'child-rekey', 'ike-rekey', 'list-sa']);
const DEFAULT_MAX_CORRELATED_IKE_SAS = 4096;
const MAX_ACTIVE_CHILD_SAS_PER_IKE = 8;
const MAX_RECENT_CHILD_SA_IDS_PER_IKE = 64;

export const VICI_PACKET = Object.freeze({
  CMD_REQUEST: 0,
  CMD_RESPONSE: 1,
  CMD_UNKNOWN: 2,
  EVENT_REGISTER: 3,
  EVENT_UNREGISTER: 4,
  EVENT_CONFIRM: 5,
  EVENT_UNKNOWN: 6,
  EVENT: 7,
});

const VICI_ELEMENT = Object.freeze({
  SECTION_START: 1,
  SECTION_END: 2,
  KEY_VALUE: 3,
  LIST_START: 4,
  LIST_ITEM: 5,
  LIST_END: 6,
});

export async function verifyViciSocket(path, expectedOwnerUid, platform = process.platform) {
  if (platform === 'win32') {
    throw new GatewayAgentError('UNSUPPORTED_PLATFORM', 'The gateway agent requires a Unix-domain strongSwan gateway');
  }
  let stat;
  try {
    stat = await lstat(path);
  } catch (error) {
    throw new GatewayAgentError('VICI_SOCKET_UNAVAILABLE', 'strongSwan VICI socket is unavailable', {
      cause: error,
    });
  }
  if (!stat.isSocket() || stat.isSymbolicLink()) {
    throw new GatewayAgentError('UNSAFE_VICI_SOCKET', 'strongSwan VICI endpoint is not a real Unix socket');
  }
  if (stat.uid !== expectedOwnerUid || (stat.mode & 0o007) !== 0) {
    throw new GatewayAgentError(
      'UNSAFE_VICI_SOCKET',
      'strongSwan VICI socket ownership or other-user permissions are unsafe',
    );
  }
}

function requireSafeSwanctlPath(value) {
  if (
    typeof value !== 'string'
    || !value.startsWith('/')
    || value.includes('/../')
    || value.endsWith('/..')
    || /[\0\r\n]/u.test(value)
  ) {
    throw new GatewayAgentError('INVALID_SWANCTL_PATH', 'Configured swanctl path is invalid');
  }
  return value;
}

function requireSafeViciName(value, field) {
  if (typeof value !== 'string' || !SAFE_VICI_NAME_PATTERN.test(value)) {
    throw new GatewayAgentError('INVALID_VICI_NAME', `${field} is not a safe VICI name`);
  }
  return value;
}

function isPlainObject(value) {
  return value !== null
    && typeof value === 'object'
    && !Array.isArray(value)
    && Object.getPrototypeOf(value) === Object.prototype;
}

function pushName(chunks, type, name) {
  const encoded = Buffer.from(requireSafeViciName(name, 'VICI element name'), 'ascii');
  chunks.push(Buffer.from([type, encoded.byteLength]), encoded);
}

function pushValue(chunks, value) {
  const encoded = Buffer.isBuffer(value)
    ? value
    : Buffer.from(String(value), 'utf8');
  if (encoded.byteLength > 65_535) {
    throw new GatewayAgentError('VICI_VALUE_TOO_LARGE', 'VICI value exceeds the 16-bit element length');
  }
  const length = Buffer.alloc(2);
  length.writeUInt16BE(encoded.byteLength, 0);
  chunks.push(length, encoded);
}

function encodeViciMessageSection(value, chunks) {
  for (const [key, child] of Object.entries(value)) {
    requireSafeViciName(key, 'VICI key');
    if (isPlainObject(child)) {
      pushName(chunks, VICI_ELEMENT.SECTION_START, key);
      encodeViciMessageSection(child, chunks);
      chunks.push(Buffer.from([VICI_ELEMENT.SECTION_END]));
    } else if (Array.isArray(child)) {
      pushName(chunks, VICI_ELEMENT.LIST_START, key);
      for (const item of child) {
        chunks.push(Buffer.from([VICI_ELEMENT.LIST_ITEM]));
        pushValue(chunks, item);
      }
      chunks.push(Buffer.from([VICI_ELEMENT.LIST_END]));
    } else if (
      typeof child === 'string'
      || typeof child === 'number'
      || typeof child === 'boolean'
      || Buffer.isBuffer(child)
    ) {
      pushName(chunks, VICI_ELEMENT.KEY_VALUE, key);
      pushValue(chunks, child);
    } else if (child !== null && child !== undefined) {
      throw new GatewayAgentError('INVALID_VICI_MESSAGE', 'VICI messages may contain only sections, lists, and scalar values');
    }
  }
}

export function encodeViciMessage(value = {}) {
  if (!isPlainObject(value)) {
    throw new GatewayAgentError('INVALID_VICI_MESSAGE', 'VICI message must be a plain object');
  }
  const chunks = [];
  encodeViciMessageSection(value, chunks);
  return Buffer.concat(chunks);
}

function readViciName(buffer, offset) {
  if (offset >= buffer.byteLength) {
    throw new GatewayAgentError('TRUNCATED_VICI_MESSAGE', 'VICI name length is missing');
  }
  const length = buffer.readUInt8(offset);
  const start = offset + 1;
  const end = start + length;
  if (length === 0 || end > buffer.byteLength) {
    throw new GatewayAgentError('TRUNCATED_VICI_MESSAGE', 'VICI name is truncated');
  }
  const name = buffer.subarray(start, end).toString('ascii');
  requireSafeViciName(name, 'VICI element name');
  return { name, offset: end };
}

function readViciValue(buffer, offset) {
  if (offset + 2 > buffer.byteLength) {
    throw new GatewayAgentError('TRUNCATED_VICI_MESSAGE', 'VICI value length is missing');
  }
  const length = buffer.readUInt16BE(offset);
  const start = offset + 2;
  const end = start + length;
  if (end > buffer.byteLength) {
    throw new GatewayAgentError('TRUNCATED_VICI_MESSAGE', 'VICI value is truncated');
  }
  return {
    value: buffer.subarray(start, end).toString('utf8'),
    offset: end,
  };
}

function assignUnique(object, key, value) {
  if (Object.hasOwn(object, key)) {
    throw new GatewayAgentError('DUPLICATE_VICI_KEY', 'VICI message contains a duplicate key in one section');
  }
  object[key] = value;
}

export function decodeViciMessage(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.byteLength > MAX_VICI_SEGMENT_BYTES) {
    throw new GatewayAgentError('INVALID_VICI_MESSAGE', 'VICI message buffer is invalid');
  }
  const root = {};
  const stack = [root];
  let currentList = null;
  let offset = 0;
  while (offset < buffer.byteLength) {
    const type = buffer.readUInt8(offset);
    offset += 1;
    if (
      currentList !== null
      && type !== VICI_ELEMENT.LIST_ITEM
      && type !== VICI_ELEMENT.LIST_END
    ) {
      throw new GatewayAgentError('INVALID_VICI_MESSAGE', 'VICI list contains an invalid nested element');
    }
    switch (type) {
      case VICI_ELEMENT.SECTION_START: {
        const name = readViciName(buffer, offset);
        offset = name.offset;
        const section = {};
        assignUnique(stack.at(-1), name.name, section);
        stack.push(section);
        break;
      }
      case VICI_ELEMENT.SECTION_END:
        if (stack.length === 1) {
          throw new GatewayAgentError('INVALID_VICI_MESSAGE', 'VICI section end has no matching start');
        }
        stack.pop();
        break;
      case VICI_ELEMENT.KEY_VALUE: {
        const name = readViciName(buffer, offset);
        const item = readViciValue(buffer, name.offset);
        offset = item.offset;
        assignUnique(stack.at(-1), name.name, item.value);
        break;
      }
      case VICI_ELEMENT.LIST_START: {
        const name = readViciName(buffer, offset);
        offset = name.offset;
        currentList = [];
        assignUnique(stack.at(-1), name.name, currentList);
        break;
      }
      case VICI_ELEMENT.LIST_ITEM: {
        if (currentList === null) {
          throw new GatewayAgentError('INVALID_VICI_MESSAGE', 'VICI list item appears outside a list');
        }
        const item = readViciValue(buffer, offset);
        offset = item.offset;
        currentList.push(item.value);
        break;
      }
      case VICI_ELEMENT.LIST_END:
        if (currentList === null) {
          throw new GatewayAgentError('INVALID_VICI_MESSAGE', 'VICI list end has no matching list start');
        }
        currentList = null;
        break;
      default:
        throw new GatewayAgentError('INVALID_VICI_MESSAGE', 'VICI message contains an unknown element type');
    }
  }
  if (stack.length !== 1 || currentList !== null) {
    throw new GatewayAgentError('INVALID_VICI_MESSAGE', 'VICI message ended with an open section or list');
  }
  return root;
}

export function encodeViciPacket(type, name = null, message = {}) {
  if (!Number.isInteger(type) || type < 0 || type > 255) {
    throw new GatewayAgentError('INVALID_VICI_PACKET', 'VICI packet type is invalid');
  }
  const messageBuffer = Buffer.isBuffer(message) ? message : encodeViciMessage(message);
  const named = type === VICI_PACKET.CMD_REQUEST
    || type === VICI_PACKET.EVENT_REGISTER
    || type === VICI_PACKET.EVENT_UNREGISTER
    || type === VICI_PACKET.EVENT;
  const chunks = [Buffer.from([type])];
  if (named) {
    const encodedName = Buffer.from(requireSafeViciName(name, 'VICI packet name'), 'ascii');
    chunks.push(Buffer.from([encodedName.byteLength]), encodedName);
  } else if (name !== null) {
    throw new GatewayAgentError('INVALID_VICI_PACKET', 'Unnamed VICI packet must not include a name');
  }
  chunks.push(messageBuffer);
  return Buffer.concat(chunks);
}

export function frameViciPacket(packet) {
  if (!Buffer.isBuffer(packet) || packet.byteLength > MAX_VICI_SEGMENT_BYTES) {
    throw new GatewayAgentError('INVALID_VICI_PACKET', 'VICI packet exceeds the maximum segment size');
  }
  const frame = Buffer.alloc(4);
  frame.writeUInt32BE(packet.byteLength, 0);
  return Buffer.concat([frame, packet]);
}

export function decodeViciPacket(segment) {
  if (!Buffer.isBuffer(segment) || segment.byteLength < 1) {
    throw new GatewayAgentError('INVALID_VICI_PACKET', 'VICI packet is empty');
  }
  const type = segment.readUInt8(0);
  let offset = 1;
  let name = null;
  if (
    type === VICI_PACKET.CMD_REQUEST
    || type === VICI_PACKET.EVENT_REGISTER
    || type === VICI_PACKET.EVENT_UNREGISTER
    || type === VICI_PACKET.EVENT
  ) {
    const decodedName = readViciName(segment, offset);
    name = decodedName.name;
    offset = decodedName.offset;
  }
  return {
    type,
    name,
    message: segment.subarray(offset),
  };
}

class ViciFrameDecoder {
  #buffer = Buffer.alloc(0);

  push(chunk) {
    if (!Buffer.isBuffer(chunk)) {
      throw new GatewayAgentError('INVALID_VICI_FRAME', 'VICI stream delivered non-buffer data');
    }
    this.#buffer = Buffer.concat([this.#buffer, chunk]);
    const frames = [];
    while (this.#buffer.byteLength >= 4) {
      const length = this.#buffer.readUInt32BE(0);
      if (length < 1 || length > MAX_VICI_SEGMENT_BYTES) {
        throw new GatewayAgentError('INVALID_VICI_FRAME', 'VICI frame length is invalid');
      }
      if (this.#buffer.byteLength < 4 + length) break;
      frames.push(this.#buffer.subarray(4, 4 + length));
      this.#buffer = this.#buffer.subarray(4 + length);
    }
    return frames;
  }
}

function runSwanctl(path, args, {
  spawnImplementation = spawn,
  timeoutMs = 5000,
} = {}) {
  return new Promise((resolve, reject) => {
    const child = spawnImplementation(path, args, {
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'ignore', 'pipe'],
      cwd: '/',
      env: {
        PATH: '/usr/sbin:/usr/bin:/sbin:/bin',
        LANG: 'C',
        LC_ALL: 'C',
        TZ: 'UTC',
      },
    });
    let stderrBytes = 0;
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new GatewayAgentError('SWANCTL_TIMEOUT', 'swanctl did not finish in time'));
    }, timeoutMs);
    timer.unref?.();
    child.stderr?.on('data', (chunk) => {
      stderrBytes += chunk.byteLength;
      if (stderrBytes > 4096) child.kill('SIGKILL');
    });
    child.once('error', (error) => {
      clearTimeout(timer);
      reject(new GatewayAgentError('SWANCTL_FAILED', 'Unable to execute swanctl', { cause: error }));
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      if (code === 0) {
        resolve();
      } else {
        reject(new GatewayAgentError('SWANCTL_REJECTED_COMMAND', 'swanctl rejected the VICI command'));
      }
    });
  });
}

function normalizeStrongSwanConnectEvent(value, config) {
  if (!isPlainObject(value)) {
    throw new GatewayAgentError('INVALID_STRONGSWAN_EVENT', 'strongSwan event must be a plain object');
  }
  const cid = parseUint32(String(value.ikeSaId), 'strongSwan IKE SA ID');
  const kid = value.childSaId === undefined || value.childSaId === null
    ? 0
    : parseUint32(String(value.childSaId), 'strongSwan Child SA ID');
  const observedIkeIdentity = String(value.remoteIdentity ?? '');
  if (
    observedIkeIdentity.length === 0
    || observedIkeIdentity.length > 512
    || observedIkeIdentity.trim() !== observedIkeIdentity
    || /[\0\r\n]/u.test(observedIkeIdentity)
  ) {
    throw new GatewayAgentError(
      'INVALID_STRONGSWAN_REMOTE_IDENTITY',
      'strongSwan did not report a safe authenticated IKE remote identity',
    );
  }
  if (
    value.xfrmInterfaceId !== undefined
    && value.xfrmInterfaceId !== null
    && config.strongSwan?.xfrmInterfaceId !== undefined
    && value.xfrmInterfaceId !== config.strongSwan.xfrmInterfaceId
  ) {
    throw new GatewayAgentError(
      'STRONGSWAN_XFRM_INTERFACE_MISMATCH',
      'Observed strongSwan XFRM interface does not match the commissioned interface',
    );
  }
  const transport = validateStrongSwanTransportEvidence({
    ikeSaId: String(value.ikeSaId),
    childSaId: value.childSaId === undefined || value.childSaId === null ? null : String(value.childSaId),
    ikeSpiI: value.ikeSpiI,
    ikeSpiR: value.ikeSpiR,
    xfrmInterfaceId: config.strongSwan?.xfrmInterfaceId ?? value.xfrmInterfaceId,
    xfrmInterfaceName: config.strongSwan?.xfrmInterfaceName ?? value.xfrmInterfaceName,
    negotiatedProposal: value.negotiatedProposal,
    securityProfileId: value.securityProfileId ?? config.strongSwan?.classicalSecurityProfileId,
    pqc: value.pqc,
  });
  return Object.freeze({
    cid,
    kid,
    observedIkeIdentity,
    ...(value.certificateThumbprint === undefined || value.certificateThumbprint === null
      ? {}
      : { certificateThumbprint: normalizeCertificateThumbprint(value.certificateThumbprint) }),
    ...(value.deviceId === undefined ? {} : { deviceId: value.deviceId }),
    ...(value.tunnelIp === undefined ? {} : { tunnelIp: value.tunnelIp }),
    transport,
  });
}

function connectEventFromNormalizedVici(normalized, admissionCache) {
  const admission = admissionCache.consume({
    remoteIdentity: normalized.observedIkeIdentity,
    ...(normalized.certificateThumbprint === undefined
      ? {}
      : { certificateThumbprint: normalized.certificateThumbprint }),
  });
  if (admission.deviceId !== normalized.deviceId && normalized.deviceId !== undefined) {
    admission.evidence.cancel();
    throw new GatewayAgentError('STRONGSWAN_ADMISSION_DEVICE_MISMATCH', 'strongSwan event does not match the cached admission device');
  }
  return Object.freeze({
    type: 'CONNECT',
    evidence: admission.evidence,
    cid: normalized.cid,
    kid: normalized.kid,
    ...(normalized.tunnelIp === undefined ? {} : { tunnelIp: normalized.tunnelIp }),
    env: new Map([
      // The broker username is the one-use assertion binding, not the IKE
      // remote ID selected by Windows. The VICI identity must uniquely match
      // an identity derived from the authenticated mTLS certificate before
      // the cached certificate digest and assertion can be forwarded.
      ['username', `${admission.tunnelInstanceId}.${admission.clientNonce}`],
      ['password', admission.assertion],
      ['tls_digest_sha256_0', admission.certificateThumbprint],
      ['ike_remote_identity', normalized.observedIkeIdentity],
      ['session_state', 'Initial'],
      ['session_id', `strongswan-ike-${normalized.cid}`],
    ]),
    transport: normalized.transport,
  });
}

export function strongSwanConnectEventFromVici(value, admissionCache, config) {
  return connectEventFromNormalizedVici(
    normalizeStrongSwanConnectEvent(value, config),
    admissionCache,
  );
}

function isTruthyViciFlag(value) {
  return value === 'yes' || value === 'true' || value === '1';
}

function firstString(...values) {
  for (const value of values) {
    if (typeof value === 'string' && value.length > 0) return value;
  }
  return null;
}

function firstObjectSection(value) {
  const sections = Object.entries(value)
    .filter(([key, child]) =>
      key !== 'up'
      && key !== 'local-host'
      && key !== 'local-port'
      && key !== 'remote-host'
      && key !== 'remote-port'
      && isPlainObject(child));
  if (sections.length !== 1) {
    throw new GatewayAgentError(
      'INVALID_STRONGSWAN_EVENT',
      'strongSwan event must contain exactly one IKE SA section',
    );
  }
  return sections[0][1];
}

function firstChildSa(ikeSa) {
  const childSas = ikeSa['child-sas'];
  if (!isPlainObject(childSas)) {
    throw new GatewayAgentError(
      'INVALID_STRONGSWAN_EVENT',
      'strongSwan child-updown event lacks child SA data',
    );
  }
  const children = Object.values(childSas).filter(isPlainObject);
  if (children.length !== 1) {
    throw new GatewayAgentError(
      'INVALID_STRONGSWAN_EVENT',
      'strongSwan child-updown event must contain exactly one child SA',
    );
  }
  return children[0];
}

function firstIpv4(values, field) {
  if (!Array.isArray(values)) {
    throw new GatewayAgentError('INVALID_STRONGSWAN_EVENT', `${field} is missing`);
  }
  for (const value of values) {
    if (typeof value !== 'string') continue;
    try {
      ipv4ToInteger(value, field);
      return value;
    } catch {
      // A dual-stack peer can include IPv6 VIPs; keep looking for IPv4.
    }
  }
  throw new GatewayAgentError('INVALID_STRONGSWAN_EVENT', `${field} has no IPv4 tunnel address`);
}

function hexInterfaceId(value) {
  if (typeof value !== 'string' || !/^[A-Fa-f0-9]{1,8}$/u.test(value)) return null;
  return Number.parseInt(value, 16);
}

function firstAdditionalKeyExchange(section) {
  for (let index = 1; index <= 7; index += 1) {
    const value = section[`ake${index}`];
    if (typeof value === 'string' && value.length > 0) return value;
  }
  return null;
}

function normalizeAdditionalKeyExchange(value) {
  if (value === null) return null;
  const normalized = value.toLowerCase().replaceAll('_', '').replaceAll('-', '');
  if (normalized === 'mlkem768') return 'ML-KEM-768';
  throw new GatewayAgentError('UNAPPROVED_ADDITIONAL_KEY_EXCHANGE', 'strongSwan negotiated an unknown additional key exchange');
}

function proposalFromVici(ikeSa, childSa) {
  const encryption = (section) => {
    const algorithm = section['encr-alg'];
    if (typeof algorithm !== 'string' || algorithm.length === 0) return null;
    const keySize = section['encr-keysize'];
    return typeof keySize === 'string' && /^\d{2,4}$/u.test(keySize)
      ? `${algorithm}_${keySize}`
      : algorithm;
  };
  const items = [
    encryption(ikeSa),
    ikeSa['prf-alg'],
    ikeSa['dh-group'],
    encryption(childSa),
    childSa['dh-group'],
  ]
    .filter((item) => typeof item === 'string' && item.length > 0)
    .map((item) => item.toLowerCase().replaceAll(/[^a-z0-9+_.-]/gu, '-'));
  return items.length === 0 ? null : items.join('-');
}

function optionalChildSaIdForDown(ikeSa) {
  if (ikeSa['child-sas'] === undefined) return 0;
  const childSa = firstChildSa(ikeSa);
  return parseUint32(String(childSa.uniqueid ?? ''), 'strongSwan Child SA ID');
}

function strongSwanLifecycleFromViciEvent(eventName, message, config) {
  requireSafeViciName(eventName, 'strongSwan event name');
  if (!isPlainObject(message)) {
    throw new GatewayAgentError('INVALID_STRONGSWAN_EVENT', 'strongSwan VICI message must be an object');
  }
  if (eventName !== 'child-updown' && eventName !== 'ike-updown') {
    return Object.freeze({ kind: 'ignored' });
  }
  const ikeSa = firstObjectSection(message);
  const cid = parseUint32(String(ikeSa.uniqueid ?? ''), 'strongSwan IKE SA ID');
  const isUp = isTruthyViciFlag(message.up);
  if (!isUp) {
    return Object.freeze({
      kind: eventName === 'child-updown' ? 'child-down' : 'ike-down',
      cid,
      kid: eventName === 'child-updown' ? optionalChildSaIdForDown(ikeSa) : 0,
    });
  }
  if (eventName !== 'child-updown') {
    return Object.freeze({ kind: 'ike-up', cid, kid: 0 });
  }
  if (String(ikeSa.version) !== '2') {
    throw new GatewayAgentError('INVALID_STRONGSWAN_EVENT', 'Only IKEv2 strongSwan sessions are accepted');
  }
  const childSa = firstChildSa(ikeSa);
  const additionalKeyExchange = normalizeAdditionalKeyExchange(
    firstAdditionalKeyExchange(ikeSa) ?? firstAdditionalKeyExchange(childSa),
  );
  const pqc = additionalKeyExchange === null
    ? {
        profile: 'classical',
        additionalKeyExchange: null,
        downgradeRejected: false,
      }
    : {
        profile: 'hybrid-pqc',
        additionalKeyExchange,
        // Negotiating a KEM proves neither classical-fallback rejection nor
        // the independent acceptance test. VICI supplies no such proof. The
        // strict hybrid validator therefore denies this path until a reviewed
        // proof provider is integrated instead of inventing an attestation.
        downgradeRejected: false,
      };
  const securityProfileId = pqc.profile === 'hybrid-pqc'
    ? config.strongSwan?.pqcSecurityProfileId
    : config.strongSwan?.classicalSecurityProfileId;
  return Object.freeze({
    kind: 'child-up',
    cid,
    kid: parseUint32(String(childSa.uniqueid ?? ''), 'strongSwan Child SA ID'),
    normalized: normalizeStrongSwanConnectEvent({
      ikeSaId: ikeSa.uniqueid,
      childSaId: childSa.uniqueid,
      remoteIdentity: firstString(
        ikeSa['remote-id'],
        ikeSa['remote-eap-id'],
        ikeSa['remote-xauth-id'],
      ),
      // Standard child-updown output does not guarantee a peer-certificate
      // digest. If a commissioned VICI listener plugin supplies this field,
      // it becomes an additional mandatory binding before cache consumption.
      certificateThumbprint: firstString(ikeSa['remote-cert-sha256']),
      tunnelIp: firstIpv4(ikeSa['remote-vips'], 'strongSwan remote-vips'),
      ikeSpiI: ikeSa['initiator-spi'],
      ikeSpiR: ikeSa['responder-spi'],
      xfrmInterfaceId: hexInterfaceId(childSa['if-id-in']) ?? hexInterfaceId(ikeSa['if-id-in']),
      negotiatedProposal: proposalFromVici(ikeSa, childSa),
      securityProfileId,
      pqc,
    }, config),
  });
}

function disconnectEvent(cid) {
  return Object.freeze({
    type: 'DISCONNECT',
    cid,
    kid: 0,
    env: new Map(),
  });
}

// Keep only the immutable assignment, selected transforms and selectors. VICI's
// mutable byte counters/lifetimes must not change the identity of a replacement.
function ikeProfile(ike) {
  return JSON.stringify([
    ike.version, ike['remote-id'], ike['local-id'], ike['remote-cert-sha256'],
    ike['remote-vips'], ike['local-vips'], ike['if-id-in'], ike['if-id-out'],
    ike['encr-alg'], ike['encr-keysize'], ike['integ-alg'], ike['prf-alg'], ike['dh-group'],
    firstAdditionalKeyExchange(ike),
  ]);
}

function childProfile(child) {
  return JSON.stringify([
    child.name, child.protocol, child.mode, child['if-id-in'], child['if-id-out'],
    child['local-ts'], child['remote-ts'], child['encr-alg'], child['encr-keysize'],
    child['integ-alg'], child['dh-group'], firstAdditionalKeyExchange(child),
  ]);
}

function spiBinding(sa, left, right, length) {
  const valid = value => typeof value === 'string' && value.length === length
    && /^[0-9a-f]+$/iu.test(value) && !/^0+$/u.test(value);
  if (!valid(sa[left]) || !valid(sa[right])) return null;
  return sa[left].toLowerCase() + ':' + sa[right].toLowerCase();
}

function ikeSpis(ike) {
  return spiBinding(ike, 'initiator-spi', 'responder-spi', 16);
}

function childSpis(child) {
  return spiBinding(child, 'spi-in', 'spi-out', 8);
}

function rekeyId(sa) {
  const id = parseUint32(String(sa?.uniqueid), 'strongSwan rekey identifier');
  if (!id) throw new GatewayAgentError('INVALID_STRONGSWAN_EVENT', 'Missing rekey identifier');
  return id;
}

function correlationBinding(normalized) {
  const transport = normalized.transport;
  return JSON.stringify([
    normalized.observedIkeIdentity,
    normalized.tunnelIp ?? null,
    transport.ikeSaId,
    transport.ikeSpiI,
    transport.ikeSpiR,
    transport.xfrmInterfaceId,
    transport.xfrmInterfaceName,
    transport.negotiatedProposal,
    transport.securityProfileId,
    transport.pqc.profile,
    transport.pqc.additionalKeyExchange,
    transport.pqc.downgradeRejected,
  ]);
}

function tryExtractViciIkeSaId(message) {
  try {
    const ikeSa = firstObjectSection(message);
    return parseUint32(String(ikeSa.uniqueid ?? ''), 'strongSwan IKE SA ID');
  } catch {
    return null;
  }
}

function denialReasonFor(error) {
  switch (error?.code) {
    case 'ADMISSION_NOT_FOUND':
      return 'admission_not_found';
    case 'STRONGSWAN_CHILD_EVENT_REPLAYED':
      return 'child_event_replayed';
    case 'STRONGSWAN_ESTABLISHED_SA_MISMATCH':
      return 'established_sa_mismatch';
    case 'STRONGSWAN_CORRELATION_CAPACITY_EXCEEDED':
      return 'correlation_capacity_exceeded';
    case 'STRONGSWAN_CHILD_SA_LIMIT_EXCEEDED':
      return 'child_sa_limit_exceeded';
    default:
      return 'invalid_child_event';
  }
}

export function strongSwanEventsFromViciEvent(eventName, message, admissionCache, config) {
  const lifecycle = strongSwanLifecycleFromViciEvent(eventName, message, config);
  if (lifecycle.kind === 'child-down' || lifecycle.kind === 'ike-down') {
    return [disconnectEvent(lifecycle.cid)];
  }
  if (lifecycle.kind !== 'child-up') return [];
  return [connectEventFromNormalizedVici(lifecycle.normalized, admissionCache)];
}

export class StrongSwanViciControl {
  #config;
  #onEvent;
  #onFatal;
  #onDenied;
  #admissionCache;
  #spawnImplementation;
  #createConnectionImplementation;
  #maximumCorrelatedIkeSas;
  #correlationsByCid = new Map();
  #rejectedTerminationsByCid = new Map();
  #socket = null;
  #decoder = new ViciFrameDecoder();
  #pendingRegistrations = [];
  #closed = false;
  #pendingCommand = null;
  #inventory = null;
  #inspected = false;
  #currentByGrant = new Map();
  #retiredIkeIds = new Set();

  constructor({
    config,
    admissionCache,
    onEvent,
    onFatal,
    onDenied = () => {},
    maximumCorrelatedIkeSas = DEFAULT_MAX_CORRELATED_IKE_SAS,
    spawnImplementation = spawn,
    createConnectionImplementation = createConnection,
  }) {
    if (
      typeof onEvent !== 'function'
      || typeof onFatal !== 'function'
      || typeof onDenied !== 'function'
      || !Number.isSafeInteger(maximumCorrelatedIkeSas)
      || maximumCorrelatedIkeSas < 1
      || maximumCorrelatedIkeSas > DEFAULT_MAX_CORRELATED_IKE_SAS
    ) {
      throw new GatewayAgentError('INVALID_STRONGSWAN_ADAPTER', 'strongSwan callbacks are required');
    }
    this.#config = config;
    this.#admissionCache = admissionCache;
    this.#onEvent = onEvent;
    this.#onFatal = onFatal;
    this.#onDenied = onDenied;
    this.#spawnImplementation = spawnImplementation;
    this.#createConnectionImplementation = createConnectionImplementation;
    this.#maximumCorrelatedIkeSas = maximumCorrelatedIkeSas;
    requireSafeSwanctlPath(config.swanctlPath);
  }

  async connect({ verifySocket = verifyViciSocket } = {}) {
    if (this.#closed || this.#socket) throw new GatewayAgentError('VICI_RECONNECT_REQUIRES_RESTART', 'Use a new control after socket loss');
    await verifySocket(this.#config.viciSocketPath, this.#config.viciSocketOwnerUid);
    this.#socket = await this.#openViciSocket();
    try {
      const { version, daemon } = await this.#command('version');
      if (!['charon', 'charon-systemd'].includes(daemon)
        || !/^(?:5\.9\.8|6\.0\.1)(?:-[a-zA-Z0-9.+_-]+)?$/u.test(version)) {
        throw new GatewayAgentError('VICI_VERSION_UNVERIFIED', 'Unverified strongSwan VICI dialect');
      }
      for (const eventName of VICI_EVENTS) await this.#registerEvent(eventName);
      await this.#inspectOrphans();
      this.#inspected = true;
    } catch (error) {
      this.close();
      throw error;
    }
  }

  get inventoryVerified() {
    return this.#inspected && !this.#closed;
  }

  async #inspectOrphans() {
    for (let round = 0; round < 2; round++) {
      this.#inventory = new Set();
      const response = await this.#command('list-sas');
      const ids = this.#inventory;
      this.#inventory = null;
      if (Object.keys(response).length !== 0 || this.#closed) {
        throw new GatewayAgentError('VICI_INSPECTION_FAILED', 'Incomplete strongSwan inventory');
      }
      if (ids.size === 0) return;
      if (round === 1) throw new GatewayAgentError('VICI_ORPHANS_REMAIN', 'Unbound strongSwan SAs remain');
      // Only a dedicated commissioned interface can establish ownership.
      for (const id of ids) await this.#terminate(id);
    }
  }

  #inspectSa(message) {
    const ike = firstObjectSection(message);
    const cid = parseUint32(String(ike.uniqueid), 'strongSwan inventory ID');
    const children = Object.values(ike['child-sas'] ?? {});
    if (!this.#inventory || !cid || this.#inventory.size >= this.#maximumCorrelatedIkeSas) {
      throw new GatewayAgentError('VICI_INSPECTION_FAILED', 'Unexpected or excessive strongSwan inventory');
    }
    const ownership = children.map(child => {
      const incoming = hexInterfaceId(child['if-id-in']);
      const outgoing = hexInterfaceId(child['if-id-out']);
      if (incoming === null || outgoing !== incoming || !this.#config.xfrmInterfaceId) {
        throw new GatewayAgentError('VICI_OWNERSHIP_AMBIGUOUS', 'Cannot prove exclusive XFRM ownership');
      }
      return incoming === this.#config.xfrmInterfaceId;
    });
    if (!ownership.includes(true)) return;
    if (ownership.includes(false)) throw new GatewayAgentError('VICI_OWNERSHIP_AMBIGUOUS', 'Mixed XFRM ownership');
    this.#inventory.add(cid);
  }

  #command(name) {
    if (this.#closed || this.#pendingCommand) throw new GatewayAgentError('VICI_COMMAND_INVALID', 'Invalid VICI command state');
    return new Promise((resolve, reject) => {
      const complete = (error, value) => {
        if (this.#pendingCommand !== complete) return;
        this.#pendingCommand = null;
        clearTimeout(timer);
        if (error) reject(error);
        else resolve(value);
      };
      const timer = setTimeout(() => complete(new GatewayAgentError('VICI_COMMAND_TIMEOUT', 'VICI query timed out')),
        this.#config.eventBlockTimeoutMs);
      this.#pendingCommand = complete;
      this.#socket.write(frameViciPacket(encodeViciPacket(VICI_PACKET.CMD_REQUEST, name)), error => {
        if (error) complete(new GatewayAgentError('VICI_COMMAND_FAILED', 'VICI query failed'));
      });
    });
  }

  async releaseHold() {
    // strongSwan admission is fail-closed by the local firewall and broker
    // redemption gate; there is no OpenVPN-style management-hold command.
  }

  async authorize(cid, kid, _ip, _netmask, isCurrent) {
    // A child-updown "up" event means charon already established the CHILD_SA.
    // Mark the broker-authorized session established only after firewall ACK.
    const ikeSaId = parseUint32(String(cid), 'strongSwan IKE SA ID');
    const childSaId = parseUint32(String(kid), 'strongSwan Child SA ID');
    const correlation = this.#correlationsByCid.get(ikeSaId);
    if (
      correlation === undefined
      || correlation.state !== 'pending'
      || !correlation.activeChildSaIds.has(childSaId)
      || (correlation.tunnelIp !== null && correlation.tunnelIp !== _ip)
    ) {
      throw new GatewayAgentError(
        'STRONGSWAN_PENDING_SA_MISMATCH',
        'Broker authorization does not match the pending strongSwan SA',
      );
    }
    await Promise.resolve(this.#onEvent(Object.freeze({
      type: 'ESTABLISHED',
      cid: ikeSaId,
      kid: childSaId,
      env: new Map(),
    })));
    if (this.#closed || this.#correlationsByCid.get(ikeSaId) !== correlation
      || !correlation.activeChildSaIds.has(childSaId)) {
      throw new GatewayAgentError('STRONGSWAN_PENDING_SA_MISMATCH', 'IKE binding ended during installation');
    }
    correlation.evidence.complete(isCurrent);
    correlation.state = 'established';
  }

  async deny(cid, _kid, reason = 'authorization_failed') {
    if (!SAFE_TERMINATE_REASON_PATTERN.test(reason)) {
      throw new GatewayAgentError('UNSAFE_STRONGSWAN_REASON', 'strongSwan denial reason is invalid');
    }
    await this.kill(cid);
  }

  #forget(cid) {
    const entry = this.#correlationsByCid.get(cid);
    if (entry) {
      entry.evidence.cancel();
      this.#currentByGrant.delete(entry.grantId);
    }
    this.#correlationsByCid.delete(cid);
  }

  async kill(cid) {
    const ikeSaId = parseUint32(String(cid), 'strongSwan IKE SA ID');
    const current = this.#currentByGrant.get(ikeSaId) ?? ikeSaId;
    const known = this.#correlationsByCid.get(current);
    this.#forget(current);
    try {
      await this.#terminate(current);
    } catch (error) {
      if (known) this.#handleSocketFailure(error);
      throw error;
    }
    if (known?.state === 'established') this.#dispatchEvent(disconnectEvent(known.grantId));
  }

  async #terminate(ikeSaId) {
    await runSwanctl(this.#config.swanctlPath, [
      '--terminate',
      '--ike-id',
      String(ikeSaId),
      '--uri',
      `unix://${this.#config.viciSocketPath}`,
    ], {
      spawnImplementation: this.#spawnImplementation,
      timeoutMs: this.#config.eventBlockTimeoutMs,
    });
  }

  handleViciEvent(value) {
    let normalized;
    try {
      normalized = normalizeStrongSwanConnectEvent(value, {
        strongSwan: this.#config,
      });
      const event = this.#connectOrCorrelateChildUp(normalized);
      if (event !== null) this.#dispatchEvent(event);
    } catch (error) {
      const cid = normalized?.cid ?? (() => {
        try {
          return parseUint32(String(value?.ikeSaId ?? ''), 'strongSwan IKE SA ID');
        } catch {
          return null;
        }
      })();
      if (cid === null) {
        this.#onFatal(error);
      } else {
        this.#rejectChildUp(cid, normalized?.kid ?? 0, error);
      }
    }
  }

  #connectOrCorrelateChildUp(normalized, ike = null) {
    const child = ike && firstChildSa(ike);
    if (this.#retiredIkeIds.has(normalized.cid)
      || this.#rejectedTerminationsByCid.has(normalized.cid)
      || (this.#currentByGrant.has(normalized.cid) && this.#currentByGrant.get(normalized.cid) !== normalized.cid)) {
      throw new GatewayAgentError('STRONGSWAN_CHILD_EVENT_REPLAYED', 'Retired IKE identifier');
    }
    const existing = this.#correlationsByCid.get(normalized.cid);
    if (existing !== undefined) {
      if (existing.binding !== correlationBinding(normalized)
        || (ike && (existing.ikeProfile !== ikeProfile(ike) || existing.childProfile !== childProfile(child)))) {
        throw new GatewayAgentError(
          'STRONGSWAN_ESTABLISHED_SA_MISMATCH',
          'Subsequent CHILD_SA does not match its admitted IKE SA binding',
        );
      }
      if (
        existing.state !== 'established'
        || existing.activeChildSaIds.has(normalized.kid)
        || existing.recentChildSaIdSet.has(normalized.kid)
      ) {
        throw new GatewayAgentError(
          'STRONGSWAN_CHILD_EVENT_REPLAYED',
          'strongSwan repeated a CHILD_SA up event outside an established rekey',
        );
      }
      if (existing.activeChildSaIds.size >= MAX_ACTIVE_CHILD_SAS_PER_IKE) {
        throw new GatewayAgentError(
          'STRONGSWAN_CHILD_SA_LIMIT_EXCEEDED',
          'Established IKE SA exceeded the bounded CHILD_SA overlap limit',
        );
      }
      this.#rememberChild(existing, normalized.kid, child && childSpis(child));
      return null;
    }

    if (this.#correlationsByCid.size >= this.#maximumCorrelatedIkeSas) {
      throw new GatewayAgentError(
        'STRONGSWAN_CORRELATION_CAPACITY_EXCEEDED',
        'The bounded established-SA correlation map is full',
      );
    }
    const event = connectEventFromNormalizedVici(normalized, this.#admissionCache);
    this.#currentByGrant.set(normalized.cid, normalized.cid);
    this.#correlationsByCid.set(normalized.cid, {
      grantId: normalized.cid,
      normalized,
      ikeProfile: ike && ikeProfile(ike),
      ikeSpis: ike && ikeSpis(ike),
      childProfile: child && childProfile(child),
      childSpis: new Map([[normalized.kid, child && childSpis(child)]]),
      evidence: event.evidence,
      cid: normalized.cid,
      binding: correlationBinding(normalized),
      tunnelIp: normalized.tunnelIp ?? null,
      state: 'pending',
      activeChildSaIds: new Set([normalized.kid]),
      recentChildSaIds: [normalized.kid],
      recentChildSaIdSet: new Set([normalized.kid]),
    });
    return event;
  }

  #handleRekey(eventName, message) {
    const ike = firstObjectSection(message);
    const rotateIke = eventName === 'ike-rekey';
    const pair = rotateIke ? ike : firstChildSa(ike);
    const from = rekeyId(pair.old);
    const to = rekeyId(pair.new);
    const cid = rotateIke ? from : rekeyId(ike);
    const entry = this.#correlationsByCid.get(cid);
    const invalid = new GatewayAgentError('STRONGSWAN_ESTABLISHED_SA_MISMATCH', 'Unbound strongSwan rekey');
    if (!entry) {
      const replacement = rotateIke && this.#correlationsByCid.get(to);
      if (replacement?.previousCid === from && replacement.ikeSpis === ikeSpis(pair.new)
        && replacement.ikeProfile === ikeProfile(pair.new)) return;
      // A stale event must never disconnect the grant now using a different ID.
      if (this.#retiredIkeIds.has(cid)) return;
      if (rotateIke && !replacement) this.#rejectChildUp(to, 0, invalid);
      this.#rejectChildUp(cid, 0, invalid);
      return;
    }
    const validIke = source => entry.ikeProfile === ikeProfile(source)
      && entry.ikeSpis !== null && entry.ikeSpis === ikeSpis(source);
    if (entry.state !== 'established' || from === to || !validIke(rotateIke ? pair.old : ike)) {
      this.#rejectChildUp(cid, 0, invalid);
      if (rotateIke && to !== cid && !this.#correlationsByCid.has(to)) this.#rejectChildUp(to, 0, invalid);
      return;
    }
    if (rotateIke) {
      const nextSpis = ikeSpis(pair.new);
      if (this.#correlationsByCid.has(to) || this.#currentByGrant.has(to)
        || this.#retiredIkeIds.has(to) || !nextSpis || nextSpis === entry.ikeSpis
        || entry.ikeProfile !== ikeProfile(pair.new)) {
        this.#rejectChildUp(cid, 0, invalid);
        if (!this.#correlationsByCid.has(to)) this.#rejectChildUp(to, 0, invalid);
        return;
      }
      this.#correlationsByCid.delete(cid);
      this.#retiredIkeIds.add(cid);
      if (this.#retiredIkeIds.size > this.#maximumCorrelatedIkeSas * 2) {
        this.#retiredIkeIds.delete(this.#retiredIkeIds.values().next().value);
      }
      entry.previousCid = cid;
      entry.cid = to;
      entry.ikeSpis = nextSpis;
      const [ikeSpiI, ikeSpiR] = nextSpis.split(':');
      entry.binding = correlationBinding({ ...entry.normalized, transport: {
        ...entry.normalized.transport, ikeSaId: String(to), ikeSpiI, ikeSpiR,
      } });
      this.#currentByGrant.set(entry.grantId, to);
      this.#correlationsByCid.set(to, entry);
      return;
    }

    const nextSpis = childSpis(pair.new);
    if (!entry.activeChildSaIds.has(from) && entry.recentChildSaIdSet.has(from)) return;
    if (!entry.activeChildSaIds.has(from) || entry.recentChildSaIdSet.has(to)
      || !nextSpis || nextSpis === childSpis(pair.old)
      || !entry.childSpis.get(from) || entry.childSpis.get(from) !== childSpis(pair.old)
      || entry.childProfile !== childProfile(pair.old) || entry.childProfile !== childProfile(pair.new)) {
      this.#rejectChildUp(cid, to, invalid);
      return;
    }
    // Explicit old/new is the cutover. Old-down can follow or be omitted.
    entry.activeChildSaIds.delete(from);
    entry.childSpis.delete(from);
    this.#rememberChild(entry, to, nextSpis);
  }

  #rememberChild(entry, kid, spis) {
    entry.activeChildSaIds.add(kid);
    entry.childSpis.set(kid, spis);
    entry.recentChildSaIds.push(kid);
    entry.recentChildSaIdSet.add(kid);
    while (entry.recentChildSaIds.length > MAX_RECENT_CHILD_SA_IDS_PER_IKE) {
      const expired = entry.recentChildSaIds.shift();
      if (!entry.activeChildSaIds.has(expired)) entry.recentChildSaIdSet.delete(expired);
    }
  }

  #handleLifecyclePacket(eventName, message) {
    if (eventName === 'ike-rekey' || eventName === 'child-rekey') return this.#handleRekey(eventName, message);
    let lifecycle;
    try {
      lifecycle = strongSwanLifecycleFromViciEvent(
        eventName,
        message,
        { strongSwan: this.#config },
      );
    } catch (error) {
      const cid = eventName === 'child-updown' && isTruthyViciFlag(message.up)
        ? tryExtractViciIkeSaId(message)
        : null;
      if (cid === null) throw error;
      this.#rejectChildUp(cid, 0, error);
      return;
    }

    if (lifecycle.kind === 'ignored' || lifecycle.kind === 'ike-up') return;
    if (lifecycle.kind === 'ike-down' || lifecycle.kind === 'child-down') {
      const correlation = this.#correlationsByCid.get(lifecycle.cid);
      if (!correlation) return;
      if (lifecycle.kind === 'ike-down' || lifecycle.kid === 0) {
        this.#forget(lifecycle.cid);
        this.#dispatchEvent(disconnectEvent(correlation.grantId));
        return;
      }
      // A rekey brings the replacement CHILD_SA up before the old child goes
      // down. Do not tear down the broker/firewall session while another
      // exactly correlated child remains active.
      if (!correlation.activeChildSaIds.delete(lifecycle.kid)) return;
      correlation.childSpis.delete(lifecycle.kid);
      if (!correlation.recentChildSaIds.includes(lifecycle.kid)) correlation.recentChildSaIdSet.delete(lifecycle.kid);
      if (correlation.activeChildSaIds.size > 0) return;
      this.#forget(lifecycle.cid);
      this.#dispatchEvent(disconnectEvent(correlation.grantId));
      return;
    }

    try {
      const event = this.#connectOrCorrelateChildUp(lifecycle.normalized, firstObjectSection(message));
      if (event !== null) this.#dispatchEvent(event);
    } catch (error) {
      this.#rejectChildUp(lifecycle.cid, lifecycle.kid, error);
    }
  }

  #dispatchEvent(event) {
    let pending;
    try {
      pending = this.#onEvent(event);
    } catch (error) {
      this.#handleSocketFailure(error);
      return;
    }
    void Promise.resolve(pending).catch((error) => {
      this.#handleSocketFailure(error);
    });
  }

  #notifyDenied(value) {
    try {
      void Promise.resolve(this.#onDenied(Object.freeze(value))).catch(() => undefined);
    } catch {
      // A logging/export failure must not let an unadmitted peer restart the
      // VICI adapter. The kernel firewall remains without an allow tuple.
    }
  }

  #rejectChildUp(cid, kid, error) {
    const entry = this.#correlationsByCid.get(cid);
    this.#forget(cid);
    if (entry?.state === 'established') this.#dispatchEvent(disconnectEvent(entry.grantId));
    const fields = {
      type: 'STRONGSWAN_CHILD_UP_DENIED',
      cid,
      kid,
      reason: denialReasonFor(error),
      errorCode: typeof error?.code === 'string' ? error.code : 'UNCLASSIFIED_ERROR',
    };
    this.#notifyDenied({
      ...fields,
      terminationStatus: 'requested',
    });
    if (this.#rejectedTerminationsByCid.has(cid)) return;
    if (this.#rejectedTerminationsByCid.size >= DEFAULT_MAX_CORRELATED_IKE_SAS) {
      this.#handleSocketFailure(new GatewayAgentError('VICI_TERMINATION_LIMIT', 'Too many outstanding terminations'));
      return;
    }
    const termination = this.#terminate(cid)
      .then(() => {
        this.#notifyDenied({
          ...fields,
          terminationStatus: 'completed',
        });
      })
      .catch((terminationError) => {
        if (entry) this.#handleSocketFailure(terminationError);
        this.#notifyDenied({
          ...fields,
          terminationStatus: 'failed',
          terminationErrorCode: typeof terminationError?.code === 'string'
            ? terminationError.code
            : 'UNCLASSIFIED_ERROR',
        });
      })
      .finally(() => {
        this.#rejectedTerminationsByCid.delete(cid);
      });
    this.#rejectedTerminationsByCid.set(cid, termination);
  }

  snapshotForTest() {
    return {
      correlationCount: this.#correlationsByCid.size,
      correlations: [...this.#correlationsByCid.values()].map((item) => ({
        cid: item.cid,
        state: item.state,
        tunnelIp: item.tunnelIp,
        activeChildSaIds: [...item.activeChildSaIds],
        recentChildSaIds: [...item.recentChildSaIds],
      })),
      rejectedTerminationCount: this.#rejectedTerminationsByCid.size,
    };
  }

  #openViciSocket() {
    return new Promise((resolve, reject) => {
      const socket = this.#createConnectionImplementation({
        path: this.#config.viciSocketPath,
      });
      let settled = false;
      const fail = (error) => {
        if (settled) return;
        settled = true;
        socket.destroy?.();
        reject(new GatewayAgentError('VICI_SOCKET_CONNECT_FAILED', 'Unable to connect to strongSwan VICI', { cause: error }));
      };
      socket.once('error', fail);
      socket.once('connect', () => {
        if (settled) return;
        settled = true;
        socket.off?.('error', fail);
        socket.on('error', (error) => this.#handleSocketFailure(error));
        socket.on('close', () => {
          if (!this.#closed) {
            this.#handleSocketFailure(new GatewayAgentError(
              'VICI_SOCKET_CLOSED',
              'strongSwan VICI socket closed unexpectedly',
            ));
          }
        });
        socket.on('data', (chunk) => this.#handleSocketData(chunk));
        resolve(socket);
      });
    });
  }

  #registerEvent(eventName) {
    if (this.#socket === null) {
      throw new GatewayAgentError('VICI_SOCKET_NOT_CONNECTED', 'strongSwan VICI socket is not connected');
    }
    const packet = frameViciPacket(
      encodeViciPacket(VICI_PACKET.EVENT_REGISTER, eventName),
    );
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new GatewayAgentError('VICI_EVENT_REGISTER_TIMEOUT', 'strongSwan VICI event registration timed out'));
      }, this.#config.eventBlockTimeoutMs);
      timer.unref?.();
      this.#pendingRegistrations.push({
        eventName,
        resolve: () => {
          clearTimeout(timer);
          resolve();
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      });
      this.#socket.write(packet, (error) => {
        if (error) {
          const pending = this.#pendingRegistrations.shift();
          pending?.reject(new GatewayAgentError(
            'VICI_EVENT_REGISTER_FAILED',
            'Unable to write strongSwan VICI event registration',
            { cause: error },
          ));
        }
      });
    });
  }

  #handleSocketData(chunk) {
    try {
      for (const segment of this.#decoder.push(chunk)) {
        this.#handleViciPacket(decodeViciPacket(segment));
      }
    } catch (error) {
      this.#handleSocketFailure(error);
    }
  }

  #handleViciPacket(packet) {
    if (this.#closed) return;
    if (packet.type === VICI_PACKET.CMD_RESPONSE || packet.type === VICI_PACKET.CMD_UNKNOWN) {
      if (!this.#pendingCommand || packet.type !== VICI_PACKET.CMD_RESPONSE) {
        throw new GatewayAgentError('VICI_COMMAND_FAILED', 'Unexpected VICI response');
      }
      this.#pendingCommand(null, decodeViciMessage(packet.message));
      return;
    }
    if (packet.type === VICI_PACKET.EVENT_CONFIRM) {
      const pending = this.#pendingRegistrations.shift();
      pending?.resolve();
      return;
    }
    if (packet.type === VICI_PACKET.EVENT_UNKNOWN) {
      const pending = this.#pendingRegistrations.shift();
      pending?.reject(new GatewayAgentError(
        'VICI_EVENT_UNKNOWN',
        `strongSwan VICI does not support event ${pending?.eventName ?? '<unknown>'}`,
      ));
      return;
    }
    if (packet.type !== VICI_PACKET.EVENT) return;
    const decoded = decodeViciMessage(packet.message);
    if (packet.name === 'list-sa') return this.#inspectSa(decoded);
    if (!this.#inspected) {
      // Down events during orphan cleanup are expected. Never consume a
      // pending authorization across an incomplete inventory or concurrent up.
      if (packet.name.endsWith('-updown') && !isTruthyViciFlag(decoded.up)) return;
      throw new GatewayAgentError('VICI_INVENTORY_CHANGED', 'SA changed during startup inspection');
    }
    this.#handleLifecyclePacket(packet.name, decoded);
  }

  #handleSocketFailure(error) {
    if (this.#closed) return;
    this.#closed = true;
    this.#pendingCommand?.(error);
    for (const cid of this.#correlationsByCid.keys()) this.#forget(cid);
    for (const pending of this.#pendingRegistrations.splice(0)) {
      pending.reject(error);
    }
    this.#socket?.destroy?.();
    this.#onFatal(error);
  }

  close() {
    this.#closed = true;
    this.#pendingCommand?.(new GatewayAgentError('VICI_SOCKET_CLOSED', 'VICI socket closed'));
    for (const cid of this.#correlationsByCid.keys()) this.#forget(cid);
    for (const pending of this.#pendingRegistrations.splice(0)) {
      pending.reject(new GatewayAgentError('VICI_SOCKET_CLOSED', 'strongSwan VICI socket closed'));
    }
    this.#socket?.destroy?.();
    this.#socket = null;
  }
}
