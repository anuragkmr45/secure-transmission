import { DomainError } from '../errors.js';

export const MAX_SERVICE_TOKEN_LIFETIME_DAYS = 365;
export const MAX_SERVICE_TOKEN_LIFETIME_MS = MAX_SERVICE_TOKEN_LIFETIME_DAYS * 24 * 60 * 60 * 1000;

/** Validates and normalizes the mandatory finite expiry for a service token. */
export function validateServiceTokenExpiry(expiresAt: string, nowMs = Date.now()): string {
  const expiresAtMs = Date.parse(expiresAt);
  if (!Number.isFinite(expiresAtMs)) {
    throw new DomainError('INVALID_EXPIRY', 'Token expiry must be a valid finite timestamp', 422);
  }
  if (expiresAtMs <= nowMs) {
    throw new DomainError('INVALID_EXPIRY', 'Token expiry must be in the future', 422);
  }
  if (expiresAtMs > nowMs + MAX_SERVICE_TOKEN_LIFETIME_MS) {
    throw new DomainError('INVALID_EXPIRY', `Token expiry cannot exceed ${MAX_SERVICE_TOKEN_LIFETIME_DAYS} days`, 422);
  }
  return new Date(expiresAtMs).toISOString();
}
