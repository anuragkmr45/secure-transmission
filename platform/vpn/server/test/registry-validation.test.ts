import { describe, expect, it } from 'vitest';
import { validateCertificate } from '../src/routes/registry.js';
import { DomainError } from '../src/errors.js';
import type { Device } from '../src/types.js';

const validCertificateState: Pick<Device,
  'certificate_status'
  | 'certificate_not_before'
  | 'certificate_not_after'
  | 'certificate_revoked_at'
> = {
  certificate_status: 'valid',
  certificate_not_before: '2026-07-24T00:00:00.000Z',
  certificate_not_after: '2026-08-24T00:00:00.000Z',
  certificate_revoked_at: null,
};

describe('registry device certificate validation', () => {
  it('fails closed on malformed certificate validity timestamps before device writes', () => {
    for (const malformed of [
      { certificate_not_before: 'not-a-timestamp' },
      { certificate_not_after: 'not-a-timestamp' },
      { certificate_status: 'revoked' as const, certificate_revoked_at: 'not-a-timestamp' },
    ]) {
      expect(() => validateCertificate({
        ...validCertificateState,
        ...malformed,
      })).toThrowError(DomainError);
      expect(() => validateCertificate({
        ...validCertificateState,
        ...malformed,
      })).toThrowError(/well-formed finite instants/u);
    }
  });

  it('requires expiry after not-before and consistent revocation state', () => {
    expect(() => validateCertificate({
      ...validCertificateState,
      certificate_not_after: validCertificateState.certificate_not_before,
    })).toThrowError(/expiry must be after/u);
    expect(() => validateCertificate({
      ...validCertificateState,
      certificate_status: 'revoked',
      certificate_revoked_at: null,
    })).toThrowError(/Revoked certificates require/u);
    expect(() => validateCertificate({
      ...validCertificateState,
      certificate_revoked_at: '2026-07-25T00:00:00.000Z',
    })).toThrowError(/valid certificates must not set it/u);
  });
});
