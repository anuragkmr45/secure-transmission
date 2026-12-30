import { describe, expect, it } from 'vitest';
import { deviceCertificateIkeIdentity } from '../src/domain/device-ike-identity.js';

describe('device certificate IKE identity', () => {
  it('binds the canonical device UUID and full certificate generation serial', () => {
    const identity = deviceCertificateIkeIdentity(
      '33333333-3333-4333-8333-333333333333',
      '00112233445566778899aabbccddeeff',
    );
    expect(identity.ikeIdentity).toBe(
      'st-33333333333343338333333333333333-aaisem2ekvthpcezvk54zxpo74',
    );
    expect(identity.subjectCommonName).toBe(identity.ikeIdentity);
    expect(identity.credentialUri).toBe(
      'urn:secure-transmission:device:33333333-3333-4333-8333-333333333333:certificate:00112233445566778899aabbccddeeff',
    );
  });

  it('does not collide for duplicate hostnames, another device, or a renewed certificate', () => {
    const first = deviceCertificateIkeIdentity(
      '33333333-3333-4333-8333-333333333333',
      '11111111111111111111111111111111',
    ).ikeIdentity;
    const anotherDeviceWithTheSameHostname = deviceCertificateIkeIdentity(
      '55555555-5555-4555-8555-555555555555',
      '11111111111111111111111111111111',
    ).ikeIdentity;
    const renewedCertificate = deviceCertificateIkeIdentity(
      '33333333-3333-4333-8333-333333333333',
      '22222222222222222222222222222222',
    ).ikeIdentity;
    expect(new Set([first, anotherDeviceWithTheSameHostname, renewedCertificate]).size).toBe(3);
  });
});
