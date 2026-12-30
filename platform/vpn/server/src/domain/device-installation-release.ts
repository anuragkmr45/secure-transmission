import {
  createHash,
  pbkdf2Sync,
  randomBytes,
  randomInt,
  timingSafeEqual,
} from 'node:crypto';
import { canonicalJson } from '../audit/canonical.js';
import { DomainError } from '../errors.js';
import type { Device } from '../types.js';

export const DEVICE_INSTALLATION_RELEASE_KIND =
  'secure-transmission.local-windows-device-bootstrap.v2';
export const DEVICE_UNINSTALL_VERIFIER_FORMAT = 'pbkdf2-sha256.v1';
export const DEVICE_UNINSTALL_VERIFIER_ITERATIONS = 310_000;

const DeviceIdPattern =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const UninstallKeyPattern = /^\d{6}$/u;
const MacAddressPattern = /^(?:[A-F0-9]{2}:){5}[A-F0-9]{2}$/u;
const Ipv4Pattern = /^(?:\d{1,3}\.){3}\d{1,3}$/u;

export interface DeviceUninstallKeyVerifier {
  format: typeof DEVICE_UNINSTALL_VERIFIER_FORMAT;
  iterations: number;
  salt_base64url: string;
  verifier_base64url: string;
  device_id: string;
  version: number;
}

export interface DeviceBinding {
  device_id: string;
  hostname: string;
  ipv4_address: string;
  mac_address: string;
  digest_sha256: string;
}

export interface DeviceInstallationCommissioningRecord {
  kind: typeof DEVICE_INSTALLATION_RELEASE_KIND;
  release_id: string;
  device_id: string;
  device_dns_name: string;
  bootstrap_authorization: string;
  expires_at: string;
  device_binding: DeviceBinding;
  uninstall_key_verifier: DeviceUninstallKeyVerifier;
}

export function generateDeviceUninstallKey(): string {
  return randomInt(0, 1_000_000).toString().padStart(6, '0');
}

export function createDeviceUninstallKeyVerifier(
  uninstallKey: string,
  deviceId: string,
  version = 1,
  salt = randomBytes(16),
): DeviceUninstallKeyVerifier {
  validateUninstallKeyInput(uninstallKey, deviceId, version);
  if (salt.length !== 16) throw new Error('Device uninstall verifier salt must contain 16 bytes');
  return {
    format: DEVICE_UNINSTALL_VERIFIER_FORMAT,
    iterations: DEVICE_UNINSTALL_VERIFIER_ITERATIONS,
    salt_base64url: salt.toString('base64url'),
    verifier_base64url: deriveUninstallVerifier(uninstallKey, deviceId, salt).toString('base64url'),
    device_id: deviceId,
    version,
  };
}

export function verifyDeviceUninstallKey(
  uninstallKey: string,
  verifier: DeviceUninstallKeyVerifier,
): boolean {
  try {
    validateUninstallKeyInput(uninstallKey, verifier.device_id, verifier.version);
    if (
      verifier.format !== DEVICE_UNINSTALL_VERIFIER_FORMAT
      || verifier.iterations !== DEVICE_UNINSTALL_VERIFIER_ITERATIONS
      || !/^[A-Za-z0-9_-]{22}$/u.test(verifier.salt_base64url)
      || !/^[A-Za-z0-9_-]{43}$/u.test(verifier.verifier_base64url)
    ) return false;
    const salt = Buffer.from(verifier.salt_base64url, 'base64url');
    const expected = Buffer.from(verifier.verifier_base64url, 'base64url');
    const actual = deriveUninstallVerifier(uninstallKey, verifier.device_id, salt);
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

export function createDeviceBinding(device: Device): DeviceBinding {
  const ipv4Address = device.attributes.ipv4_address;
  const macAddress = device.attributes.mac_address;
  const hostname = device.hostname.trim().toLowerCase();
  const normalizedMac = typeof macAddress === 'string' ? macAddress.toUpperCase() : '';
  if (
    !DeviceIdPattern.test(device.id)
    || hostname.length < 1
    || hostname.length > 253
    || typeof ipv4Address !== 'string'
    || !validIpv4(ipv4Address)
    || typeof macAddress !== 'string'
    || !MacAddressPattern.test(normalizedMac)
    || normalizedMac === '00:00:00:00:00:00'
    || (Number.parseInt(normalizedMac.slice(0, 2), 16) & 1) !== 0
    || hostname.endsWith('.')
  ) {
    throw new DomainError(
      'DEVICE_INSTALLATION_BINDING_INVALID',
      'Device installation binding inventory is invalid.',
      422,
    );
  }
  const material = {
    device_id: device.id,
    hostname,
    ipv4_address: ipv4Address,
    mac_address: normalizedMac,
  };
  return {
    ...material,
    digest_sha256: createHash('sha256').update(canonicalJson(material), 'utf8').digest('hex'),
  };
}

export function createDeviceInstallationCommissioningRecord(input: {
  releaseId: string;
  device: Device;
  bootstrapAuthorization: string;
  expiresAt: string;
  uninstallKeyVerifier: DeviceUninstallKeyVerifier;
}): DeviceInstallationCommissioningRecord {
  const binding = createDeviceBinding(input.device);
  if (
    !DeviceIdPattern.test(input.releaseId)
    ||
    input.uninstallKeyVerifier.device_id !== input.device.id
    || !Number.isFinite(Date.parse(input.expiresAt))
    || !/^stb1\.[A-Za-z0-9._-]+$/u.test(input.bootstrapAuthorization)
  ) {
    throw new Error('Device installation commissioning input is invalid');
  }
  return {
    kind: DEVICE_INSTALLATION_RELEASE_KIND,
    release_id: input.releaseId,
    device_id: input.device.id,
    device_dns_name: binding.hostname,
    bootstrap_authorization: input.bootstrapAuthorization,
    expires_at: input.expiresAt,
    device_binding: binding,
    uninstall_key_verifier: input.uninstallKeyVerifier,
  };
}

function deriveUninstallVerifier(key: string, deviceId: string, salt: Buffer): Buffer {
  return pbkdf2Sync(
    Buffer.from(`secure-transmission.device-uninstall.v1\0${deviceId}\0${key}`, 'utf8'),
    salt,
    DEVICE_UNINSTALL_VERIFIER_ITERATIONS,
    32,
    'sha256',
  );
}

function validateUninstallKeyInput(key: string, deviceId: string, version: number): void {
  if (
    !UninstallKeyPattern.test(key)
    || !DeviceIdPattern.test(deviceId)
    || !Number.isInteger(version)
    || version < 1
    || version > 2_147_483_647
  ) {
    throw new Error('Device uninstall verifier input is invalid');
  }
}

function validIpv4(value: string): boolean {
  if (!Ipv4Pattern.test(value)) return false;
  const octets = value.split('.').map(Number);
  return octets.length === 4
    && octets.every((octet) => Number.isInteger(octet) && octet >= 0 && octet <= 255)
    && octets.join('.') === value;
}
