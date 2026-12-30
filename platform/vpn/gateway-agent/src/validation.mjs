import { GatewayAgentError } from './errors.mjs';

export const UINT32_MAX = 4_294_967_295;
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
export const GATEWAY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u;
export const SHA256_PATTERN = /^[a-f0-9]{64}$/u;
const BASE64URL_32_PATTERN = /^[A-Za-z0-9_-]{43}$/u;

export function requirePlainObject(value, name) {
  if (
    value === null
    || typeof value !== 'object'
    || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
  ) {
    throw new GatewayAgentError('INVALID_INPUT', `${name} must be a plain object`);
  }
  return value;
}

export function requireExactKeys(value, required, optional, name) {
  const allowed = new Set([...required, ...optional]);
  const keys = Object.keys(value);
  for (const key of required) {
    if (!Object.hasOwn(value, key)) {
      throw new GatewayAgentError('INVALID_CONFIG', `${name}.${key} is required`);
    }
  }
  for (const key of keys) {
    if (!allowed.has(key)) {
      throw new GatewayAgentError('INVALID_CONFIG', `${name}.${key} is not supported`);
    }
  }
}

export function requireInteger(value, name, minimum, maximum) {
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    throw new GatewayAgentError('INVALID_CONFIG', `${name} must be an integer from ${minimum} through ${maximum}`);
  }
  return value;
}

export function requireString(value, name, { min = 1, max = 4096, pattern = null } = {}) {
  if (
    typeof value !== 'string'
    || value.length < min
    || value.length > max
    || value.includes('\0')
    || value.includes('\r')
    || value.includes('\n')
    || (pattern !== null && !pattern.test(value))
  ) {
    throw new GatewayAgentError('INVALID_CONFIG', `${name} is invalid`);
  }
  return value;
}

export function requireAbsolutePosixPath(value, name, maxBytes = 4096) {
  requireString(value, name, { max: maxBytes });
  if (!value.startsWith('/') || value.includes('/../') || value.endsWith('/..') || Buffer.byteLength(value) > maxBytes) {
    throw new GatewayAgentError('INVALID_CONFIG', `${name} must be an absolute normalized POSIX path`);
  }
  return value;
}

export function parseUint32(value, name) {
  if (!/^(?:0|[1-9][0-9]{0,9})$/u.test(value)) {
    throw new GatewayAgentError('INVALID_MANAGEMENT_NOTIFICATION', `${name} is not a canonical uint32`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > UINT32_MAX) {
    throw new GatewayAgentError('INVALID_MANAGEMENT_NOTIFICATION', `${name} is outside uint32 range`);
  }
  return parsed;
}

export function ipv4ToInteger(value, name = 'IPv4 address') {
  if (typeof value !== 'string' || value.length < 7 || value.length > 15) {
    throw new GatewayAgentError('INVALID_IPV4', `${name} is invalid`);
  }
  const parts = value.split('.');
  if (parts.length !== 4) throw new GatewayAgentError('INVALID_IPV4', `${name} is invalid`);
  let result = 0n;
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/u.test(part)) {
      throw new GatewayAgentError('INVALID_IPV4', `${name} is invalid`);
    }
    const octet = Number(part);
    if (octet > 255) throw new GatewayAgentError('INVALID_IPV4', `${name} is invalid`);
    result = (result << 8n) | BigInt(octet);
  }
  return result;
}

export function integerToIpv4(value) {
  if (typeof value !== 'bigint' || value < 0n || value > 0xffff_ffffn) {
    throw new GatewayAgentError('INVALID_IPV4', 'IPv4 integer is invalid');
  }
  return [
    Number((value >> 24n) & 0xffn),
    Number((value >> 16n) & 0xffn),
    Number((value >> 8n) & 0xffn),
    Number(value & 0xffn),
  ].join('.');
}

export function parseIpv4Cidr(value, name = 'IPv4 CIDR') {
  if (typeof value !== 'string') throw new GatewayAgentError('INVALID_CIDR', `${name} is invalid`);
  const separator = value.lastIndexOf('/');
  if (separator <= 0) throw new GatewayAgentError('INVALID_CIDR', `${name} is invalid`);
  const addressText = value.slice(0, separator);
  const prefixText = value.slice(separator + 1);
  if (!/^(?:1[6-9]|2[0-4])$/u.test(prefixText)) {
    throw new GatewayAgentError('INVALID_CIDR', `${name} prefix must be from /16 through /24`);
  }
  const prefix = Number(prefixText);
  const address = ipv4ToInteger(addressText, name);
  const hostBits = BigInt(32 - prefix);
  const hostMask = (1n << hostBits) - 1n;
  const network = address & (~hostMask & 0xffff_ffffn);
  if (address !== network) {
    throw new GatewayAgentError('INVALID_CIDR', `${name} must use its canonical network address`);
  }
  const broadcast = network | hostMask;
  const mask = ~hostMask & 0xffff_ffffn;
  return Object.freeze({
    text: `${integerToIpv4(network)}/${prefix}`,
    prefix,
    network,
    broadcast,
    netmask: integerToIpv4(mask),
  });
}

export function isUsableHost(ip, cidr) {
  const value = typeof ip === 'bigint' ? ip : ipv4ToInteger(ip);
  return value > cidr.network && value < cidr.broadcast;
}

export function normalizeCertificateThumbprint(value) {
  if (typeof value !== 'string') {
    throw new GatewayAgentError('INVALID_CLIENT_CERTIFICATE', 'Client certificate SHA-256 fingerprint is missing');
  }
  const normalized = value.replaceAll(':', '').toLowerCase();
  if (!SHA256_PATTERN.test(normalized)) {
    throw new GatewayAgentError(
      'INVALID_CLIENT_CERTIFICATE',
      'Client certificate SHA-256 fingerprint must contain exactly 32 bytes',
    );
  }
  return normalized;
}

export function parseClientUsername(value) {
  if (typeof value !== 'string' || value.length !== 80) {
    throw new GatewayAgentError('INVALID_CLIENT_USERNAME', 'Client username does not match the tunnel binding contract');
  }
  const separator = value.indexOf('.');
  if (separator !== 36 || value.indexOf('.', separator + 1) !== -1) {
    throw new GatewayAgentError('INVALID_CLIENT_USERNAME', 'Client username does not match the tunnel binding contract');
  }
  const tunnelInstanceId = value.slice(0, separator);
  const clientNonce = value.slice(separator + 1);
  if (!UUID_PATTERN.test(tunnelInstanceId) || !BASE64URL_32_PATTERN.test(clientNonce)) {
    throw new GatewayAgentError('INVALID_CLIENT_USERNAME', 'Client username does not match the tunnel binding contract');
  }
  const nonceBytes = Buffer.from(clientNonce, 'base64url');
  if (nonceBytes.byteLength !== 32 || nonceBytes.toString('base64url') !== clientNonce) {
    throw new GatewayAgentError('INVALID_CLIENT_USERNAME', 'Client nonce must be exactly 32 canonical base64url bytes');
  }
  return Object.freeze({ tunnelInstanceId, clientNonce });
}

export function requireUuid(value, name) {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value)) {
    throw new GatewayAgentError('INVALID_UUID', `${name} must be a canonical UUID`);
  }
  return value;
}

export function requireGatewayId(value, name = 'gatewayId') {
  if (typeof value !== 'string' || !GATEWAY_ID_PATTERN.test(value)) {
    throw new GatewayAgentError('INVALID_CONFIG', `${name} is invalid`);
  }
  return value;
}
