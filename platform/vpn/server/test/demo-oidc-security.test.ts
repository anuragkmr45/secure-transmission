import cookie from '@fastify/cookie';
import { createHash, generateKeyPairSync } from 'node:crypto';
import Fastify from 'fastify';
import { decodeJwt } from 'jose';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { hashOpaqueToken } from '../src/auth/crypto.js';
import type { AppConfig } from '../src/config.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDemoOidcRoutes } from '../src/routes/demo-oidc.js';
import type {
  ConsumeDemoOidcAuthorizationCodeInput,
  CreateDemoOidcAuthorizationCodeInput,
  ControlPlaneStore,
} from '../src/store/types.js';
import type {
  DemoOidcAuthorizationCode,
  Device,
  IdentityWithCredential,
  Principal,
} from '../src/types.js';

const sessionSecret = 'demo-oidc-session-secret-at-least-thirty-two-bytes';
const clientId = 'secure-transmission-windows';
const redirectUri = 'http://127.0.0.1:48731/callback';
const verifier = 'v'.repeat(64);
const challenge = createHash('sha256').update(verifier, 'ascii').digest('base64url');
const onboardingCookie = `st_onboarding_${'a'.repeat(43)}`;
const identityId = '11111111-1111-4111-8111-111111111111';
const deviceId = '22222222-2222-4222-8222-222222222222';
const sessionId = '33333333-3333-4333-8333-333333333333';

const signing = generateKeyPairSync('ed25519');

function providerConfig(env: AppConfig['env'] = 'test'): AppConfig {
  return {
    env,
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',
    demoBootstrapEnabled: true,
    demoOidcProvider: {
      issuer: 'http://localhost:3000/api/v1/oidc',
      clientId,
      accessTokenAudience: 'secure-transmission-tunnel-broker',
      redirectUris: [redirectUri],
      signing: {
        privateKeyPem: signing.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        publicKeyPem: signing.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        keyId: 'demo-oidc-key-01',
      },
    },
    trustProxy: false,
    cookieSecure: false,
    sessionTtlSeconds: 600,
    sessionSecret,
    fieldEncryptionKey: 'demo-oidc-field-key-at-least-thirty-two-bytes',
    migrationsDir: '',
    publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null,
    releaseArtifactSigning: { format: 'legacy' },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
}

const identity: IdentityWithCredential = {
  id: identityId,
  username: 'demo.user',
  display_name: 'Demo User',
  kind: 'user',
  status: 'active',
  groups: [],
  roles: [],
  attributes: {},
  password_hash: 'unused',
  locked_until: null,
  auth_epoch: 1,
  version: 1,
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

const device: Device = {
  id: deviceId,
  external_id: 'demo-device',
  hostname: 'demo-device',
  serial_number: null,
  owner_identity_id: null,
  device_group: 'demo-onboarding',
  certificate_serial: 'aabbccdd',
  certificate_status: 'valid',
  certificate_not_before: new Date(Date.now() - 60_000).toISOString(),
  certificate_not_after: new Date(Date.now() + 86_400_000).toISOString(),
  certificate_revoked_at: null,
  posture_state: 'compliant',
  status: 'active',
  attributes: {},
  last_seen_at: null,
  version: 1,
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

function principal(authenticatedAt: string): Principal {
  return {
    auth_type: 'session',
    id: identityId,
    subject: identityId,
    roles: [],
    permissions: [],
    session_id: sessionId,
    auth_epoch: 1,
    authentication_methods: ['pwd', 'totp'],
    authenticated_at: authenticatedAt,
    mfa_authenticated_at: authenticatedAt,
  };
}

function authorizeUrl(overrides: Record<string, string> = {}): string {
  const query = new URLSearchParams({
    response_type: 'code',
    response_mode: 'query',
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: 'openid profile',
    state: 'state-value-at-least-16',
    nonce: 'nonce-value-at-least-16',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    prompt: 'login',
    ...overrides,
  });
  return `/oidc/authorize?${query}`;
}

async function fixture(appConfig = providerConfig()) {
  const app = Fastify({ logger: false });
  await app.register(cookie);
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message, details: error.details } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });
  let currentPrincipal = principal(new Date(Date.now() - 60_000).toISOString());
  let storedCode: (DemoOidcAuthorizationCode & { code_hash: string }) | null = null;
  let codeIssues = 0;

  const store = {
    findDemoOnboardingSessionByTokenHash: async () => ({
      id: '44444444-4444-4444-8444-444444444444',
      activation_code_id: '55555555-5555-4555-8555-555555555555',
      device_id: deviceId,
      identity_id: identityId,
      source_ip: '127.0.0.1',
      state: 'authenticated',
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    }),
    getDevice: async (id: string) => id === deviceId ? device : null,
    createDemoOidcAuthorizationCode: async (input: CreateDemoOidcAuthorizationCodeInput) => {
      codeIssues += 1;
      storedCode = {
        id: '66666666-6666-4666-8666-666666666666',
        code_hash: input.code_hash,
        provider_session_id: input.provider_session_id,
        identity_id: input.identity_id,
        device_id: input.device_id,
        client_id: input.client_id,
        redirect_uri: input.redirect_uri,
        code_challenge: input.code_challenge,
        nonce: input.nonce,
        mfa_authenticated_at: input.mfa_authenticated_at,
        expires_at: input.expires_at,
        consumed_at: null,
        created_at: new Date().toISOString(),
      };
      return storedCode;
    },
    consumeDemoOidcAuthorizationCode: async (input: ConsumeDemoOidcAuthorizationCodeInput) => {
      if (
        !storedCode
        || storedCode.consumed_at
        || Date.parse(storedCode.expires_at) <= Date.now()
        || storedCode.code_hash !== input.code_hash
        || storedCode.client_id !== input.client_id
        || storedCode.redirect_uri !== input.redirect_uri
        || storedCode.code_challenge !== input.code_challenge
      ) return null;
      storedCode.consumed_at = new Date().toISOString();
      return storedCode;
    },
    findIdentityCredentialById: async (id: string) => id === identityId ? identity : null,
    createDemoOidcAccessToken: async (input: { provider_session_id: string; identity_id: string; device_id: string | null; client_id: string; expires_at: string }) => ({
      provider_session_id: input.provider_session_id,
      client_session_id: null,
      identity_id: input.identity_id,
      device_id: input.device_id,
      client_id: input.client_id,
      expires_at: input.expires_at,
      revoked_at: null,
      created_at: new Date().toISOString(),
    }),
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(_principal: unknown, _input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => operation(store),
    mutate: async <T>(_input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => operation(store),
  } as unknown as AuditService;
  const guard = {
    authenticate: async (request: { principal: Principal | null }) => { request.principal = currentPrincipal; },
  } as unknown as AuthGuard;
  await registerDemoOidcRoutes(app, { config: appConfig, store, audit, guard });
  return {
    app,
    setPrincipal: (value: Principal) => { currentPrincipal = value; },
    codeIssues: () => codeIssues,
    expireCode: () => { if (storedCode) storedCode.expires_at = new Date(Date.now() - 1).toISOString(); },
  };
}

function continuationFrom(location: string): string {
  const access = new URL(location, 'http://localhost');
  const encoded = access.searchParams.get('continue');
  if (!encoded) throw new Error('OIDC continuation was not returned');
  return Buffer.from(encoded, 'base64url').toString('utf8');
}

describe('demo OIDC authorization code flow', () => {
  it('accepts the portal-issued continuation without adding a caller-controlled reauthentication marker', async () => {
    const value = await fixture();
    const target = new URL(authorizeUrl(), 'http://localhost');
    target.searchParams.delete('prompt');

    const response = await value.app.inject({
      method: 'GET',
      url: `${target.pathname}${target.search}`,
      headers: { cookie: `st_onboarding=${onboardingCookie}` },
    });

    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toMatch(/^http:\/\/127\.0\.0\.1:48731\/callback\?/u);
    expect(new URL(response.headers.location!).searchParams.get('code')).toBeTruthy();
    expect(value.codeIssues()).toBe(1);
    await value.app.close();
  });

  it('requires an integrity-bound fresh reauthentication challenge', async () => {
    const value = await fixture();
    const cookieHeader = { cookie: `st_onboarding=${onboardingCookie}` };
    const initial = await value.app.inject({ method: 'GET', url: authorizeUrl(), headers: cookieHeader });
    expect(initial.statusCode).toBe(303);
    expect(initial.headers.location).toContain('/access/?prompt=login');
    expect(value.codeIssues()).toBe(0);

    const issued = Date.now();
    const forgedProof = `${issued}.${issued + 120_000}.${'A'.repeat(43)}`;
    const forged = await value.app.inject({
      method: 'GET', url: authorizeUrl({ st_reauth: forgedProof }), headers: cookieHeader,
    });
    expect(forged.statusCode).toBe(303);
    expect(forged.headers.location).toContain('/access/?prompt=login');
    expect(value.codeIssues()).toBe(0);

    const continuation = continuationFrom(initial.headers.location!);
    const mfaAuthenticatedAt = new Date().toISOString();
    value.setPrincipal(principal(mfaAuthenticatedAt));
    const authorized = await value.app.inject({ method: 'GET', url: continuation, headers: cookieHeader });
    expect(authorized.statusCode).toBe(303);
    expect(authorized.headers.location).toMatch(/^http:\/\/127\.0\.0\.1:48731\/callback\?/u);
    expect(value.codeIssues()).toBe(1);
    await value.app.close();
  });

  it('enforces S256 PKCE, exact redirect binding, expiration, and single use', async () => {
    const value = await fixture();
    const initial = await value.app.inject({
      method: 'GET', url: authorizeUrl(), headers: { cookie: `st_onboarding=${onboardingCookie}` },
    });
    const continuation = continuationFrom(initial.headers.location!);
    const mfaAuthenticatedAt = new Date().toISOString();
    value.setPrincipal(principal(mfaAuthenticatedAt));
    const authorized = await value.app.inject({
      method: 'GET', url: continuation, headers: { cookie: `st_onboarding=${onboardingCookie}` },
    });
    const code = new URL(authorized.headers.location!).searchParams.get('code');
    expect(code).toBeTruthy();

    const tokenRequest = (codeVerifier: string, redirect = redirectUri) => ({
      grant_type: 'authorization_code',
      code: code!,
      client_id: clientId,
      redirect_uri: redirect,
      code_verifier: codeVerifier,
    });
    const wrongVerifier = await value.app.inject({ method: 'POST', url: '/oidc/token', payload: tokenRequest('x'.repeat(64)) });
    expect(wrongVerifier.statusCode).toBe(400);
    expect(wrongVerifier.json().error.code).toBe('INVALID_GRANT');

    const wrongRedirect = await value.app.inject({ method: 'POST', url: '/oidc/token', payload: tokenRequest(verifier, 'http://127.0.0.1:48731/other') });
    expect(wrongRedirect.statusCode).toBe(400);
    expect(wrongRedirect.json().error.code).toBe('INVALID_GRANT');

    const accepted = await value.app.inject({ method: 'POST', url: '/oidc/token', payload: tokenRequest(verifier) });
    expect(accepted.statusCode).toBe(200);
    expect(accepted.json()).toMatchObject({ token_type: 'Bearer', scope: 'openid profile' });
    expect(accepted.json().expires_in).toBeGreaterThan(0);
    expect(accepted.json().expires_in).toBeLessThanOrEqual(600);
    expect(accepted.json()).not.toHaveProperty('refresh_token');
    expect(accepted.headers['cache-control']).toBe('no-store');
    const idClaims = decodeJwt(accepted.json().id_token);
    expect(idClaims.auth_time).toBe(Math.floor(Date.parse(mfaAuthenticatedAt) / 1_000));
    expect(Number(idClaims.exp) - Number(idClaims.auth_time)).toBeLessThanOrEqual(600);

    const replay = await value.app.inject({ method: 'POST', url: '/oidc/token', payload: tokenRequest(verifier) });
    expect(replay.statusCode).toBe(400);
    expect(replay.json().error.code).toBe('INVALID_GRANT');
    await value.app.close();

    const expired = await fixture();
    const start = await expired.app.inject({
      method: 'GET', url: authorizeUrl(), headers: { cookie: `st_onboarding=${onboardingCookie}` },
    });
    const resume = continuationFrom(start.headers.location!);
    expired.setPrincipal(principal(new Date().toISOString()));
    const callback = await expired.app.inject({
      method: 'GET', url: resume, headers: { cookie: `st_onboarding=${onboardingCookie}` },
    });
    const expiredCode = new URL(callback.headers.location!).searchParams.get('code')!;
    expired.expireCode();
    const expiredResponse = await expired.app.inject({
      method: 'POST', url: '/oidc/token', payload: { ...tokenRequest(verifier), code: expiredCode },
    });
    expect(expiredResponse.statusCode).toBe(400);
    expect(expiredResponse.json().error.code).toBe('INVALID_GRANT');
    await expired.app.close();
  });

  it('does not refresh stale MFA time when issuing tokens', async () => {
    const value = await fixture();
    value.setPrincipal(principal(new Date(Date.now() - 601_000).toISOString()));
    const target = new URL(authorizeUrl(), 'http://localhost');
    target.searchParams.delete('prompt');
    const authorized = await value.app.inject({
      method: 'GET',
      url: `${target.pathname}${target.search}`,
      headers: { cookie: `st_onboarding=${onboardingCookie}` },
    });
    const code = new URL(authorized.headers.location!).searchParams.get('code');
    const response = await value.app.inject({
      method: 'POST',
      url: '/oidc/token',
      payload: {
        grant_type: 'authorization_code',
        code,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      },
    });
    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('INVALID_GRANT');
    await value.app.close();
  });

  it('stays disabled in production even if provider material is supplied', async () => {
    const value = await fixture(providerConfig('production'));
    const response = await value.app.inject({ method: 'GET', url: '/oidc/.well-known/openid-configuration' });
    expect(response.statusCode).toBe(404);
    expect(response.json().error.code).toBe('DEMO_OIDC_DISABLED');
    await value.app.close();
  });
});
