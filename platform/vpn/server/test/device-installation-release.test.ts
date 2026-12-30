import { describe, expect, it } from 'vitest';
import {
  createDeviceBinding,
  createDeviceInstallationCommissioningRecord,
  createDeviceUninstallKeyVerifier,
  generateDeviceUninstallKey,
  verifyDeviceUninstallKey,
} from '../src/domain/device-installation-release.js';
import type { Device } from '../src/types.js';

const device: Device = {
  id: '11111111-1111-4111-8111-111111111111',
  external_id: 'lan-aabbccddeeff',
  hostname: 'DEMO-PC-01',
  serial_number: null,
  owner_identity_id: null,
  device_group: 'demo-onboarding',
  certificate_serial: 'aabbccddeeff',
  certificate_status: 'valid',
  certificate_not_before: '2026-08-04T00:00:00.000Z',
  certificate_not_after: '2026-08-05T00:00:00.000Z',
  certificate_revoked_at: null,
  posture_state: 'compliant',
  status: 'active',
  attributes: {
    ipv4_address: '192.168.50.20',
    mac_address: 'aa:bb:cc:dd:ee:fe',
    onboarding_workflow: 'lan-demo',
  },
  last_seen_at: null,
  version: 2,
  created_at: '2026-08-04T00:00:00.000Z',
  updated_at: '2026-08-04T00:00:00.000Z',
};

describe('device-bound installation release', () => {
  it('generates exactly six decimal digits without dropping leading zeros', () => {
    for (let count = 0; count < 100; count += 1) {
      expect(generateDeviceUninstallKey()).toMatch(/^\d{6}$/u);
    }
  });

  it('binds a slow salted uninstall verifier to one exact device', () => {
    const verifier = createDeviceUninstallKeyVerifier(
      '004219',
      device.id,
      3,
      Buffer.from('00112233445566778899aabbccddeeff', 'hex'),
    );
    expect(verifier).toMatchObject({
      format: 'pbkdf2-sha256.v1',
      iterations: 310_000,
      device_id: device.id,
      version: 3,
      salt_base64url: 'ABEiM0RVZneImaq7zN3u_w',
      verifier_base64url: '8t7jlojA9QkmoNp_wMee0S7IZx0USpSPWdW5pYup_o0',
    });
    expect(verifyDeviceUninstallKey('004219', verifier)).toBe(true);
    expect(verifyDeviceUninstallKey('004218', verifier)).toBe(false);
    expect(verifyDeviceUninstallKey('004219', { ...verifier, device_id: '22222222-2222-4222-8222-222222222222' })).toBe(false);
  });

  it('canonicalizes binding fields exactly and includes no plaintext uninstall key', () => {
    const binding = createDeviceBinding(device);
    expect(binding).toEqual({
      device_id: device.id,
      hostname: 'demo-pc-01',
      ipv4_address: '192.168.50.20',
      mac_address: 'AA:BB:CC:DD:EE:FE',
      digest_sha256: 'aa6060c45409600d6c6ae9092c1d52c52e0560b727d65b5594ba76eae460eaab',
    });
    const verifier = createDeviceUninstallKeyVerifier(
      '123456',
      device.id,
      1,
      Buffer.alloc(16, 7),
    );
    const record = createDeviceInstallationCommissioningRecord({
      releaseId: '44444444-4444-4444-8444-444444444444',
      device,
      bootstrapAuthorization: `stb1.${device.id}.1785801600.1785802200.AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB`,
      expiresAt: '2026-08-04T00:10:00.000Z',
      uninstallKeyVerifier: verifier,
    });
    expect(record.kind).toBe('secure-transmission.local-windows-device-bootstrap.v2');
    expect(record.release_id).toBe('44444444-4444-4444-8444-444444444444');
    expect(record.device_binding).toEqual(binding);
    expect(record.uninstall_key_verifier).toEqual(verifier);
    expect(JSON.stringify(record)).not.toContain('123456');
  });

  it('rejects all-zero or multicast MAC and non-canonical IPv4 binding evidence', () => {
    expect(() => createDeviceBinding({
      ...device,
      attributes: { ...device.attributes, mac_address: '00:00:00:00:00:00' },
    })).toThrowError(expect.objectContaining({
      code: 'DEVICE_INSTALLATION_BINDING_INVALID',
      statusCode: 422,
    }));
    expect(() => createDeviceBinding({
      ...device,
      attributes: { ...device.attributes, mac_address: '01:00:5e:00:00:01' },
    })).toThrow(/binding inventory/u);
    expect(() => createDeviceBinding({
      ...device,
      attributes: { ...device.attributes, ipv4_address: '192.168.050.20' },
    })).toThrow(/binding inventory/u);
  });
});
