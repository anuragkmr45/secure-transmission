import {
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import { DomainError } from '../errors.js';

export interface DeviceBootstrapAuthorizationConfiguration {
  hmacSecret: string;
  maximumLifetimeSeconds: number;
}

export interface VerifiedDeviceBootstrapAuthorization {
  authorizationHash: string;
  deviceId: string;
  issuedAt: string;
  expiresAt: string;
}

interface DeviceBootstrapAuthorizationPayload {
  deviceId: string;
  issuedAtSeconds: number;
  expiresAtSeconds: number;
}

const CanonicalDeviceIdPattern =
  /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const Base64UrlPattern = /^[A-Za-z0-9_-]+$/u;
const MaximumClockSkewSeconds = 60;

export function createDeviceBootstrapAuthorization(
  configuration: DeviceBootstrapAuthorizationConfiguration,
  deviceId: string,
  lifetimeSeconds: number,
  now = new Date(),
): { authorization: string; expiresAt: string } {
  validateConfiguration(configuration);
  if (
    !CanonicalDeviceIdPattern.test(deviceId)
    || !Number.isInteger(lifetimeSeconds)
    || lifetimeSeconds < 60
    || lifetimeSeconds > configuration.maximumLifetimeSeconds
  ) {
    throw new Error('Device bootstrap authorization input is invalid');
  }

  const issuedAtSeconds = Math.floor(now.getTime() / 1000);
  const expiresAtSeconds = issuedAtSeconds + lifetimeSeconds;
  const unsigned = [
    'stb1',
    deviceId,
    String(issuedAtSeconds),
    String(expiresAtSeconds),
    randomBytes(16).toString('base64url'),
  ].join('.');
  const signature = sign(configuration.hmacSecret, unsigned);
  return {
    authorization: `${unsigned}.${signature}`,
    expiresAt: new Date(expiresAtSeconds * 1000).toISOString(),
  };
}

export function verifyDeviceBootstrapAuthorization(
  configuration: DeviceBootstrapAuthorizationConfiguration | null,
  authorizationHeader: string | string[] | undefined,
  expectedDeviceId: string,
  now = new Date(),
): VerifiedDeviceBootstrapAuthorization {
  try {
    if (
      !configuration
      || typeof authorizationHeader !== 'string'
      || !authorizationHeader.startsWith('Bearer ')
      || !CanonicalDeviceIdPattern.test(expectedDeviceId)
    ) {
      throw new Error('invalid');
    }
    validateConfiguration(configuration);

    const token = authorizationHeader.slice('Bearer '.length);
    const parts = token.split('.');
    if (
      parts.length !== 6
      || parts[0] !== 'stb1'
      || parts[1] !== expectedDeviceId
      || !CanonicalDeviceIdPattern.test(parts[1] ?? '')
      || !/^[1-9][0-9]{9}$/u.test(parts[2] ?? '')
      || !/^[1-9][0-9]{9}$/u.test(parts[3] ?? '')
      || !Base64UrlPattern.test(parts[4] ?? '')
      || (parts[4]?.length ?? 0) !== 22
      || !Base64UrlPattern.test(parts[5] ?? '')
      || (parts[5]?.length ?? 0) !== 43
      || Buffer.from(parts[4]!, 'base64url').toString('base64url') !== parts[4]
      || Buffer.from(parts[5]!, 'base64url').toString('base64url') !== parts[5]
    ) {
      throw new Error('invalid');
    }

    const payload: DeviceBootstrapAuthorizationPayload = {
      deviceId: parts[1]!,
      issuedAtSeconds: Number(parts[2]),
      expiresAtSeconds: Number(parts[3]),
    };
    const nowSeconds = Math.floor(now.getTime() / 1000);
    if (
      !Number.isSafeInteger(payload.issuedAtSeconds)
      || !Number.isSafeInteger(payload.expiresAtSeconds)
      || payload.issuedAtSeconds > nowSeconds + MaximumClockSkewSeconds
      || payload.expiresAtSeconds <= nowSeconds
      || payload.expiresAtSeconds <= payload.issuedAtSeconds
      || payload.expiresAtSeconds - payload.issuedAtSeconds
        > configuration.maximumLifetimeSeconds
    ) {
      throw new Error('invalid');
    }

    const unsigned = parts.slice(0, 5).join('.');
    const expectedSignature = Buffer.from(
      sign(configuration.hmacSecret, unsigned),
      'base64url',
    );
    const actualSignature = Buffer.from(parts[5]!, 'base64url');
    if (
      actualSignature.length !== expectedSignature.length
      || !timingSafeEqual(actualSignature, expectedSignature)
    ) {
      throw new Error('invalid');
    }
    return {
      authorizationHash: redemptionHash(configuration.hmacSecret, token),
      deviceId: payload.deviceId,
      issuedAt: new Date(payload.issuedAtSeconds * 1_000).toISOString(),
      expiresAt: new Date(payload.expiresAtSeconds * 1_000).toISOString(),
    };
  } catch {
    throw new DomainError(
      'BOOTSTRAP_AUTHORIZATION_REQUIRED',
      'Device certificate enrollment requires a valid commissioned bootstrap bearer.',
      401,
    );
  }
}

function redemptionHash(secret: string, token: string): string {
  return createHmac('sha256', secret)
    .update('secure-transmission.device-bootstrap-redemption.v1\0', 'utf8')
    .update(token, 'utf8')
    .digest('hex');
}

function validateConfiguration(
  configuration: DeviceBootstrapAuthorizationConfiguration,
): void {
  if (
    Buffer.byteLength(configuration.hmacSecret, 'utf8') < 32
    || !Number.isInteger(configuration.maximumLifetimeSeconds)
    || configuration.maximumLifetimeSeconds < 60
    || configuration.maximumLifetimeSeconds > 86_400
  ) {
    throw new Error('Device bootstrap authorization configuration is invalid');
  }
}

function sign(secret: string, unsigned: string): string {
  return createHmac('sha256', secret)
    .update('secure-transmission.device-bootstrap.v1\0', 'utf8')
    .update(unsigned, 'utf8')
    .digest('base64url');
}
