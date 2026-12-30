import { describe, expect, it } from 'vitest';
import {
  createDeviceBootstrapAuthorization,
  verifyDeviceBootstrapAuthorization,
  type DeviceBootstrapAuthorizationConfiguration,
} from '../src/domain/device-bootstrap-authorization.js';

const configuration: DeviceBootstrapAuthorizationConfiguration = {
  hmacSecret: 'device-bootstrap-test-secret-with-at-least-thirty-two-bytes',
  maximumLifetimeSeconds: 3600,
};
const deviceId = '22222222-2222-4222-8222-222222222222';
const otherDeviceId = '33333333-3333-4333-8333-333333333333';
const now = new Date('2026-07-30T08:00:00.000Z');

describe('device bootstrap authorization', () => {
  it('accepts an untampered device-bound token inside its lifetime', () => {
    const token = createDeviceBootstrapAuthorization(
      configuration,
      deviceId,
      300,
      now,
    );

    const verified = verifyDeviceBootstrapAuthorization(
      configuration,
      `Bearer ${token.authorization}`,
      deviceId,
      new Date(now.getTime() + 120_000),
    );
    expect(verified).toMatchObject({
      deviceId,
      issuedAt: now.toISOString(),
      expiresAt: token.expiresAt,
    });
    expect(verified.authorizationHash).toMatch(/^[a-f0-9]{64}$/u);
    expect(verifyDeviceBootstrapAuthorization(
      configuration,
      `Bearer ${token.authorization}`,
      deviceId,
      new Date(now.getTime() + 120_000),
    ).authorizationHash).toBe(verified.authorizationHash);
    expect(verified.authorizationHash).not.toContain(token.authorization);
  });

  it('rejects a token presented for another device', () => {
    const token = createDeviceBootstrapAuthorization(
      configuration,
      deviceId,
      300,
      now,
    );

    expect(() => verifyDeviceBootstrapAuthorization(
      configuration,
      `Bearer ${token.authorization}`,
      otherDeviceId,
      now,
    )).toThrow(/valid commissioned bootstrap bearer/u);
  });

  it('rejects tampering without exposing verification details', () => {
    const token = createDeviceBootstrapAuthorization(
      configuration,
      deviceId,
      300,
      now,
    );
    const parts = token.authorization.split('.');
    const signature = parts.at(-1)!;
    parts[parts.length - 1] =
      `${signature.startsWith('A') ? 'B' : 'A'}${signature.slice(1)}`;
    const tampered = parts.join('.');

    expect(() => verifyDeviceBootstrapAuthorization(
      configuration,
      `Bearer ${tampered}`,
      deviceId,
      now,
    )).toThrow(/valid commissioned bootstrap bearer/u);
  });

  it('rejects equivalent noncanonical signatures so token aliases cannot evade one-use redemption', () => {
    const token = createDeviceBootstrapAuthorization(configuration, deviceId, 300, now);
    const parts = token.authorization.split('.');
    const signature = parts[5]!;
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const lastIndex = alphabet.indexOf(signature.at(-1)!);
    // A 32-byte HMAC leaves two unused low bits in its final base64url character.
    for (let unusedBits = 1; unusedBits <= 3; unusedBits += 1) {
      const alias = `${signature.slice(0, -1)}${alphabet[lastIndex + unusedBits]}`;
      expect(Buffer.from(alias, 'base64url')).toEqual(Buffer.from(signature, 'base64url'));
      const alternateToken = [...parts.slice(0, 5), alias].join('.');
      expect(() => verifyDeviceBootstrapAuthorization(
        configuration, `Bearer ${alternateToken}`, deviceId, now,
      )).toThrow(/valid commissioned bootstrap bearer/u);
    }
    expect(verifyDeviceBootstrapAuthorization(
      configuration, `Bearer ${token.authorization}`, deviceId, now,
    ).deviceId).toBe(deviceId);
  });

  it('rejects expired and overlong tokens', () => {
    const expired = createDeviceBootstrapAuthorization(
      configuration,
      deviceId,
      300,
      now,
    );
    expect(() => verifyDeviceBootstrapAuthorization(
      configuration,
      `Bearer ${expired.authorization}`,
      deviceId,
      new Date(now.getTime() + 301_000),
    )).toThrow(/valid commissioned bootstrap bearer/u);

    expect(() => createDeviceBootstrapAuthorization(
      configuration,
      deviceId,
      3601,
      now,
    )).toThrow(/input is invalid/u);
  });
});
