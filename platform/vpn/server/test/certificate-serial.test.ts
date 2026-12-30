import { describe, expect, it } from 'vitest';
import {
  createRandomCertificateSerialNumber,
  normalizeCertificateSerialNumber,
} from '../src/domain/certificate-serial.js';

describe('certificate serial generation', () => {
  it('creates positive 128-bit hexadecimal serials with collision resistance', () => {
    const serials = Array.from(
      { length: 1_000 },
      createRandomCertificateSerialNumber,
    );

    for (const serial of serials) {
      expect(serial).toMatch(/^[0-7][0-9a-f]{31}$/u);
      expect(serial).not.toBe('00000000000000000000000000000000');
    }
    expect(new Set(serials).size).toBe(serials.length);
  });
});

describe('certificate serial normalization', () => {
  it.each([
    ['00:AB:CD', 'abcd'],
    ['ab-cd', 'abcd'],
    ['  0001  ', '1'],
    ['0000', '0'],
  ])('canonicalizes %s', (input, expected) => {
    expect(normalizeCertificateSerialNumber(input)).toBe(expected);
  });

  it.each([undefined, null, '', ':', 'serial-01', '0x1234'])('rejects %o', (input) => {
    expect(normalizeCertificateSerialNumber(input)).toBeNull();
  });
});
