import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AuditService } from '../src/audit/service.js';
import { buildApp } from '../src/app.js';
import type { AppConfig } from '../src/config.js';
import type { ControlPlaneStore } from '../src/store/types.js';

function dependencies(trustProxy: AppConfig['trustProxy'] = false) {
  const store = {
    close: async () => undefined,
    ping: async () => true,
    getAppliedMigrations: async () => ({}),
  } as unknown as ControlPlaneStore;
  const config: AppConfig = {
    env: 'test', host: '127.0.0.1', port: 3000, logLevel: 'silent', trustProxy, cookieSecure: false,
    sessionTtlSeconds: 3600, sessionSecret: 'session-secret-with-at-least-32-bytes', fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
    migrationsDir: join(process.cwd(), 'migrations'), publicBaseUrl: new URL('http://localhost:3000'), policySigning: null,
    releaseArtifactSigning: { format: 'legacy' },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
  return { config, store, audit: new AuditService(store, config.fieldEncryptionKey) };
}

describe('HTTP hardening', () => {
  it('keeps liveness dependency-free and emits correlation/cache headers', async () => {
    const app = await buildApp(dependencies());
    const response = await app.inject({ method: 'GET', url: '/api/v1/health/live' });
    expect(response.statusCode).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.headers['x-request-id']).toMatch(/^[a-f0-9]{32}$/u);
    await app.close();
  });

  it('rejects spoofed forwarding headers when no proxy is trusted', async () => {
    const app = await buildApp(dependencies(false));
    const response = await app.inject({ method: 'GET', url: '/api/v1/health/live', headers: { 'x-forwarded-for': '203.0.113.5' } });
    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('UNTRUSTED_FORWARDED_HEADERS');
    await app.close();
  });

  it('accepts only a strict edge request ID when a fixed proxy hop is trusted', async () => {
    const app = await buildApp(dependencies(1));
    const accepted = await app.inject({ method: 'GET', url: '/api/v1/health/live', headers: { 'x-request-id': 'a'.repeat(32) } });
    const rejected = await app.inject({ method: 'GET', url: '/api/v1/health/live', headers: { 'x-request-id': 'not-safe' } });
    expect(accepted.headers['x-request-id']).toBe('a'.repeat(32));
    expect(rejected.headers['x-request-id']).toMatch(/^[a-f0-9]{32}$/u);
    await app.close();
  });

  it('returns a client error for malformed JSON without exposing parser details', async () => {
    const app = await buildApp(dependencies());
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      headers: { 'content-type': 'application/json' },
      payload: '{',
    });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: { code: 'INVALID_JSON', message: 'Request body must be valid JSON' } });
    await app.close();
  });

  it('returns 413 for an oversized body without echoing its contents', async () => {
    const app = await buildApp(dependencies());
    try {
      const response = await app.inject({
        method: 'POST', url: '/api/v1/auth/login',
        headers: { 'content-type': 'application/json' },
        payload: JSON.stringify({ password: 'x'.repeat(1024 * 1024) }),
      });
      expect(response.statusCode).toBe(413);
      expect(response.json()).toEqual({ error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds the allowed size' } });
    } finally {
      await app.close();
    }
  });

  it('preserves rate limiting and retry headers at the HTTP boundary', async () => {
    const app = await buildApp(dependencies());
    try {
      for (let attempt = 0; attempt < 300; attempt += 1) {
        const response = await app.inject({ method: 'GET', url: '/api/v1/health/live' });
        expect(response.statusCode).toBe(200);
      }
      const limited = await app.inject({ method: 'GET', url: '/api/v1/health/live' });
      expect(limited.statusCode).toBe(429);
      expect(limited.headers['retry-after']).toBeDefined();
      expect(limited.json().error.code).toBe('RATE_LIMITED');
    } finally {
      await app.close();
    }
  });

  it('returns 415 for an unsupported content type', async () => {
    const app = await buildApp(dependencies());
    try {
      const response = await app.inject({
        method: 'POST', url: '/api/v1/auth/login',
        headers: { 'content-type': 'application/xml' }, payload: '<private-input/>',
      });
      expect(response.statusCode).toBe(415);
      expect(response.json().error.code).toBe('UNSUPPORTED_MEDIA_TYPE');
      expect(response.body).not.toContain('private-input');
    } finally {
      await app.close();
    }
  });
});
