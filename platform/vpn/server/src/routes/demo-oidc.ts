import { createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual } from 'node:crypto';
import { Type, type Static } from '@sinclair/typebox';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { exportJWK, importPKCS8, SignJWT } from 'jose';
import type { AuditService } from '../audit/service.js';
import { hashOpaqueToken } from '../auth/crypto.js';
import type { AppConfig } from '../config.js';
import { DomainError } from '../errors.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { requireDemoAccessDevice } from './demo-onboarding.js';
import type { ControlPlaneStore } from '../store/types.js';
import type { Principal } from '../types.js';

const AuthorizeQuerySchema = Type.Object({
  response_type: Type.Literal('code'),
  response_mode: Type.Literal('query'),
  client_id: Type.String({ minLength: 1, maxLength: 128 }),
  redirect_uri: Type.String({ minLength: 12, maxLength: 2048 }),
  scope: Type.String({ minLength: 6, maxLength: 200 }),
  state: Type.String({ minLength: 16, maxLength: 512, pattern: '^[A-Za-z0-9._~-]+$' }),
  nonce: Type.String({ minLength: 16, maxLength: 256, pattern: '^[A-Za-z0-9._~-]+$' }),
  code_challenge: Type.String({ minLength: 43, maxLength: 128, pattern: '^[A-Za-z0-9_-]+$' }),
  code_challenge_method: Type.Literal('S256'),
  prompt: Type.Optional(Type.Union([Type.Literal('login'), Type.Literal('select_account')])),
  st_reauth: Type.Optional(Type.String({
    minLength: 71,
    maxLength: 71,
    pattern: '^\\d{13}\\.\\d{13}\\.[A-Za-z0-9_-]{43}$',
  })),
}, { additionalProperties: false });
type AuthorizeQuery = Static<typeof AuthorizeQuerySchema>;

const TokenBodySchema = Type.Object({
  grant_type: Type.Literal('authorization_code'),
  code: Type.String({ minLength: 32, maxLength: 128, pattern: '^[A-Za-z0-9_-]+$' }),
  client_id: Type.String({ minLength: 1, maxLength: 128 }),
  redirect_uri: Type.String({ minLength: 12, maxLength: 2048 }),
  code_verifier: Type.String({ minLength: 43, maxLength: 128, pattern: '^[A-Za-z0-9._~-]+$' }),
}, { additionalProperties: false });
type TokenBody = Static<typeof TokenBodySchema>;

interface Dependencies {
  config: AppConfig;
  store: ControlPlaneStore;
  audit: AuditService;
  guard: AuthGuard;
}

export async function registerDemoOidcRoutes(
  app: FastifyInstance,
  deps: Dependencies,
): Promise<void> {
  const provider = deps.config.demoBootstrapEnabled && deps.config.env !== 'production'
    ? deps.config.demoOidcProvider
    : undefined;
  const privateKey = provider
    ? await importPKCS8(provider.signing.privateKeyPem, 'EdDSA')
    : null;
  const publicJwk = provider
    ? await exportJWK(createPublicKey(provider.signing.publicKeyPem))
    : null;
  if (publicJwk && provider) {
    publicJwk.kid = provider.signing.keyId;
    publicJwk.alg = 'EdDSA';
    publicJwk.use = 'sig';
  }

  app.addContentTypeParser(
    'application/x-www-form-urlencoded',
    { parseAs: 'string' },
    (_request, body, done) => {
      try {
        const encoded = typeof body === 'string' ? body : body.toString('utf8');
        done(null, Object.fromEntries(new URLSearchParams(encoded)));
      }
      catch (error) { done(error as Error); }
    },
  );

  app.get('/oidc/.well-known/openid-configuration', async () => {
    const active = requireProvider(provider);
    return {
      issuer: active.issuer,
      authorization_endpoint: `${active.issuer}/authorize`,
      token_endpoint: `${active.issuer}/token`,
      jwks_uri: `${active.issuer}/jwks`,
      end_session_endpoint: `${active.issuer}/end-session`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['EdDSA'],
      token_endpoint_auth_methods_supported: ['none'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: ['openid', 'profile'],
      claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'amr', 'auth_epoch'],
    };
  });

  app.get('/oidc/jwks', async () => {
    requireProvider(provider);
    if (!publicJwk) throw disabled();
    return { keys: [publicJwk] };
  });

  app.get<{ Querystring: AuthorizeQuery }>('/oidc/authorize', {
    schema: { querystring: AuthorizeQuerySchema },
  }, async (request, reply) => {
    const active = requireProvider(provider);
    validateAuthorizationRequest(request.query, active);
    let principal: Principal | null = null;
    try {
      await deps.guard.authenticate(request, reply);
      principal = request.principal;
    } catch (error) {
      if (!(error instanceof DomainError) || error.statusCode !== 401) throw error;
    }
    const reauthenticationIssuedAt = request.query.prompt
      ? verifyReauthenticationProof(request.query, deps.config.sessionSecret)
      : null;
    const reauthenticationSatisfied = !request.query.prompt || Boolean(
      principal
      && reauthenticationIssuedAt !== null
      && authenticationOccurredAfter(principal, reauthenticationIssuedAt)
    );
    if (
      !principal
      || principal.auth_type !== 'session'
      || !principal.session_id
      || !principal.mfa_authenticated_at
      || !reauthenticationSatisfied
    ) {
      const continuation = authorizationContinuation(request, deps.config.sessionSecret);
      return reply.redirect(`/access/?prompt=login&continue=${encodeURIComponent(continuation)}`, 303);
    }
    const device = await requireDemoAccessDevice(request, deps.config, deps.store);
    const code = opaqueCode();
    const expiresAt = new Date(Date.now() + 60_000).toISOString();
    await deps.audit.mutateForPrincipal(principal, {
      action: 'demo.oidc.authorization_code.issue',
      resource_type: 'oidc_authorization_code',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { client_id: active.clientId, device_id: device.id, expires_at: expiresAt },
    }, (transaction) => transaction.createDemoOidcAuthorizationCode({
      code_hash: hashOpaqueToken(code, deps.config.sessionSecret),
      provider_session_id: principal.session_id!,
      identity_id: principal.subject,
      device_id: device.id,
      client_id: active.clientId,
      redirect_uri: request.query.redirect_uri,
      code_challenge: request.query.code_challenge,
      nonce: request.query.nonce,
      mfa_authenticated_at: principal.mfa_authenticated_at!,
      expires_at: expiresAt,
    }));
    const redirect = new URL(request.query.redirect_uri);
    redirect.searchParams.set('code', code);
    redirect.searchParams.set('state', request.query.state);
    return reply.redirect(redirect.toString(), 303);
  });

  app.post<{ Body: TokenBody }>('/oidc/token', {
    schema: { body: TokenBodySchema },
    config: { rateLimit: { max: 30, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    const active = requireProvider(provider);
    if (!privateKey) throw disabled();
    if (request.body.client_id !== active.clientId || !active.redirectUris.includes(request.body.redirect_uri)) {
      throw oidcError('invalid_grant', 'Authorization code binding is invalid.');
    }
    const code = await deps.store.consumeDemoOidcAuthorizationCode({
      code_hash: hashOpaqueToken(request.body.code, deps.config.sessionSecret),
      client_id: request.body.client_id,
      redirect_uri: request.body.redirect_uri,
      code_challenge: pkceChallenge(request.body.code_verifier),
    });
    if (!code) {
      throw oidcError('invalid_grant', 'Authorization code is invalid, expired, replayed, or not bound to this verifier.');
    }
    const identity = await deps.store.findIdentityCredentialById(code.identity_id);
    if (!identity || identity.kind !== 'user' || identity.status !== 'active') {
      throw oidcError('invalid_grant', 'Authorization identity is no longer active.');
    }
    const issuedAt = Math.floor(Date.now() / 1_000);
    const authenticatedAt = Math.floor(Date.parse(code.mfa_authenticated_at) / 1_000);
    if (!Number.isSafeInteger(authenticatedAt) || authenticatedAt > issuedAt || issuedAt - authenticatedAt >= 600) {
      throw oidcError('invalid_grant', 'Authorization MFA evidence is no longer current.');
    }
    const expiresAtSeconds = Math.min(issuedAt + 600, authenticatedAt + 600);
    const expiresIn = expiresAtSeconds - issuedAt;
    const common = {
      iss: active.issuer,
      sub: identity.id,
      iat: issuedAt,
      exp: expiresAtSeconds,
      auth_time: authenticatedAt,
      amr: ['pwd', 'totp'],
      acr: 'urn:secure-transmission:acr:mfa',
      auth_epoch: identity.auth_epoch,
      st_device_id: code.device_id,
    };
    const [accessToken, idToken] = await Promise.all([
      new SignJWT({ ...common, scope: 'openid profile' })
        .setProtectedHeader({ alg: 'EdDSA', kid: active.signing.keyId, typ: 'JWT' })
        .setAudience(active.accessTokenAudience)
        .setJti(randomBytes(16).toString('base64url'))
        .sign(privateKey),
      new SignJWT({ ...common, nonce: code.nonce, name: identity.display_name, preferred_username: identity.username })
        .setProtectedHeader({ alg: 'EdDSA', kid: active.signing.keyId, typ: 'JWT' })
        .setAudience(active.clientId)
        .setJti(randomBytes(16).toString('base64url'))
        .sign(privateKey),
    ]);
    await deps.audit.mutate({
      actor_type: 'identity',
      actor_id: identity.id,
      action: 'demo.oidc.token.issue',
      resource_type: 'oidc_access_token',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { client_id: active.clientId, device_id: code.device_id, expires_in: expiresIn },
    }, (transaction) => transaction.createDemoOidcAccessToken({
      token_hash: hashOpaqueToken(accessToken, deps.config.sessionSecret),
      provider_session_id: code.provider_session_id,
      identity_id: identity.id,
      device_id: code.device_id,
      client_id: active.clientId,
      expires_at: new Date(expiresAtSeconds * 1_000).toISOString(),
    }));
    reply.header('pragma', 'no-cache');
    reply.header('cache-control', 'no-store');
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: expiresIn,
      id_token: idToken,
      scope: 'openid profile',
    };
  });

  app.get('/oidc/end-session', async (request, reply) => {
    requireProvider(provider);
    try {
      await deps.guard.authenticate(request, reply);
      const principal = request.principal;
      if (principal?.auth_type === 'session' && principal.session_id) {
        await deps.audit.mutateForPrincipal(principal, {
          action: 'demo.oidc.end_session',
          resource_type: 'session',
          resource_id: principal.session_id,
          result: 'success',
          source_ip: request.ip,
          request_id: request.id,
        }, (transaction) => transaction.revokeSession(principal.session_id!));
      }
    } catch (error) {
      if (!(error instanceof DomainError) || error.statusCode !== 401) throw error;
    }
    return reply.redirect('/access/?prompt=login', 303);
  });
}

function requireProvider(value: AppConfig['demoOidcProvider']): NonNullable<AppConfig['demoOidcProvider']> {
  if (!value) throw disabled();
  return value;
}

function disabled(): DomainError {
  return new DomainError('DEMO_OIDC_DISABLED', 'Demo OIDC provider is disabled.', 404);
}

function validateAuthorizationRequest(
  query: AuthorizeQuery,
  provider: NonNullable<AppConfig['demoOidcProvider']>,
): void {
  const scopes = query.scope.split(/\s+/u);
  if (
    query.client_id !== provider.clientId
    || !provider.redirectUris.includes(query.redirect_uri)
    || !scopes.includes('openid')
    || scopes.some((scope) => !['openid', 'profile'].includes(scope))
  ) {
    throw new DomainError('OIDC_AUTHORIZATION_REQUEST_REJECTED', 'OIDC client, redirect, or scope is not registered.', 400);
  }
}

function authorizationContinuation(
  request: FastifyRequest<{ Querystring: AuthorizeQuery }>,
  secret: string,
): string {
  const target = new URL(request.raw.url ?? '/api/v1/oidc/authorize', 'https://demo.invalid');
  target.searchParams.delete('st_reauth');
  target.searchParams.set('st_reauth', createReauthenticationProof(request.query, secret));
  return Buffer.from(`${target.pathname}${target.search}`, 'utf8').toString('base64url');
}

function createReauthenticationProof(query: AuthorizeQuery, secret: string, now = new Date()): string {
  const issuedAt = now.getTime();
  const expiresAt = issuedAt + 2 * 60 * 1_000;
  const message = reauthenticationMessage(query, issuedAt, expiresAt);
  const signature = createHmac('sha256', secret).update(message).digest('base64url');
  return `${issuedAt}.${expiresAt}.${signature}`;
}

function verifyReauthenticationProof(
  query: AuthorizeQuery,
  secret: string,
  now = new Date(),
): number | null {
  const match = /^(\d{13})\.(\d{13})\.([A-Za-z0-9_-]{43})$/u.exec(query.st_reauth ?? '');
  if (!match?.[1] || !match[2] || !match[3]) return null;
  const issuedAt = Number(match[1]);
  const expiresAt = Number(match[2]);
  const nowMs = now.getTime();
  if (
    !Number.isFinite(nowMs)
    || !Number.isSafeInteger(issuedAt)
    || !Number.isSafeInteger(expiresAt)
    || issuedAt > nowMs + 5_000
    || expiresAt <= nowMs
    || expiresAt - issuedAt !== 2 * 60 * 1_000
  ) return null;
  const expected = Buffer.from(
    createHmac('sha256', secret)
      .update(reauthenticationMessage(query, issuedAt, expiresAt))
      .digest('base64url'),
  );
  const supplied = Buffer.from(match[3]);
  return supplied.length === expected.length && timingSafeEqual(supplied, expected) ? issuedAt : null;
}

function reauthenticationMessage(query: AuthorizeQuery, issuedAt: number, expiresAt: number): string {
  const bound = new URLSearchParams({
    response_type: query.response_type,
    client_id: query.client_id,
    redirect_uri: query.redirect_uri,
    scope: query.scope,
    state: query.state,
    nonce: query.nonce,
    code_challenge: query.code_challenge,
    code_challenge_method: query.code_challenge_method,
    ...(query.prompt ? { prompt: query.prompt } : {}),
  });
  return `${issuedAt}.${expiresAt}.${bound.toString()}`;
}

function authenticationOccurredAfter(principal: Principal, issuedAt: number): boolean {
  const authenticatedAt = Date.parse(principal.authenticated_at ?? '');
  const mfaAuthenticatedAt = Date.parse(principal.mfa_authenticated_at ?? '');
  return Number.isFinite(authenticatedAt)
    && Number.isFinite(mfaAuthenticatedAt)
    && authenticatedAt >= issuedAt - 1_000
    && mfaAuthenticatedAt >= issuedAt - 1_000;
}

function opaqueCode(): string {
  return `st_code_${randomBytes(32).toString('base64url')}`;
}

function pkceChallenge(verifier: string): string {
  return createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

function oidcError(code: string, description: string): DomainError {
  return new DomainError(code.toUpperCase(), description, 400, { error: code });
}
