import { describe, expect, it } from 'vitest';
import {
  MAX_SERVICE_TOKEN_LIFETIME_DAYS,
  MAX_SERVICE_TOKEN_LIFETIME_MS,
  validateServiceTokenExpiry,
} from '../src/domain/service-tokens.js';
import { CreateServiceTokenBodySchema } from '../src/schemas.js';

describe('service-token expiry', () => {
  it('requires a non-null date-time in the API request schema', () => {
    expect(CreateServiceTokenBodySchema.required).toContain('expires_at');
    expect(CreateServiceTokenBodySchema.properties.expires_at).toMatchObject({ type: 'string', format: 'date-time' });
    expect(CreateServiceTokenBodySchema.properties.expires_at).not.toHaveProperty('anyOf');
  });

  it('accepts a finite future expiry up to and including 365 days', () => {
    const now = Date.parse('2026-07-13T00:00:00.000Z');
    const maximum = new Date(now + MAX_SERVICE_TOKEN_LIFETIME_MS).toISOString();
    expect(MAX_SERVICE_TOKEN_LIFETIME_DAYS).toBe(365);
    expect(validateServiceTokenExpiry(maximum, now)).toBe(maximum);
  });

  it('rejects invalid, elapsed, and over-limit expiries', () => {
    const now = Date.parse('2026-07-13T00:00:00.000Z');
    expect(() => validateServiceTokenExpiry('not-a-date', now)).toThrow(/valid finite timestamp/u);
    expect(() => validateServiceTokenExpiry(new Date(now).toISOString(), now)).toThrow(/must be in the future/u);
    expect(() => validateServiceTokenExpiry(new Date(now + MAX_SERVICE_TOKEN_LIFETIME_MS + 1).toISOString(), now)).toThrow(/cannot exceed 365 days/u);
  });
});
