import { createPublicKey } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { createLocalJWKSet, jwtVerify, type JWTPayload, type JSONWebKeySet } from 'jose';
import type { AppConfig } from '../config.js';
import { deriveCsrfToken, generateOpaqueToken, hashOpaqueToken, hashPassword, verifyPassword } from '../auth/crypto.js';
import { areKnownRoles, permissions, requiresAdminDeviceBoundSession } from '../auth/rbac.js';
import {
  decryptMfaSecret,
  encryptMfaSecret,
  generateTotpSecret,
  roleRequiresMfa,
  verifyTotpCode,
} from '../auth/mfa.js';
import { oneTimeTotpEnrollment } from '../auth/totp-enrollment.js';
import { DomainError } from '../errors.js';
import { validateServiceTokenExpiry } from '../domain/service-tokens.js';
import { normalizeCertificateThumbprintSha256 } from '../domain/tunnel-assertion.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { SESSION_COOKIE } from '../http/auth-guard.js';
import {
  CreateServiceTokenBodySchema,
  IdParamsSchema,
  LoginBodySchema,
  MfaCodeBodySchema,
  MfaResetBodySchema,
  OidcSessionExchangeBodySchema,
  PageQuerySchema,
  pageRequest,
  type CreateServiceTokenBody,
  type IdParams,
  type LoginBody,
  type MfaCodeBody,
  type MfaResetBody,
  type OidcSessionExchangeBody,
  type PageQuery,
} from '../schemas.js';
import type { ControlPlaneStore } from '../store/types.js';
import type { AuditService } from '../audit/service.js';
import type { Identity, Principal } from '../types.js';
import { requireDemoMtlsDevice } from './demo-onboarding.js';

interface Dependencies {
  config: AppConfig;
  store: ControlPlaneStore;
  audit: AuditService;
  guard: AuthGuard;
}

function publicIdentity(identity: Identity) {
  return {
    id: identity.id,
    username: identity.username,
    display_name: identity.display_name,
    kind: identity.kind,
    status: identity.status,
    groups: identity.groups,
    roles: identity.roles,
  };
}

function requirePrincipal(principal: Principal | null): Principal {
  if (!principal) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
  return principal;
}

function requireAdminSession(principal: Principal | null): Principal {
  const value = requirePrincipal(principal);
  if (value.auth_type !== 'session' || !value.roles.includes('admin')) {
    throw new DomainError('ADMIN_SESSION_REQUIRED', 'A named administrator session is required', 403);
  }
  return value;
}

const OIDC_ALLOWED_ALGORITHMS = ['RS256', 'PS256', 'ES256', 'EdDSA'];
const UUID_PATTERN = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/u;
const AUTHENTICATION_METHOD_PATTERN = /^[a-z0-9][a-z0-9_-]{1,31}$/u;

function stringArrayClaim(payload: JWTPayload, name: string): string[] {
  const value = payload[name];
  if (!Array.isArray(value)) return [];
  const strings = value.filter((item): item is string => typeof item === 'string');
  const unique = [...new Set(strings)];
  if (
    strings.length !== value.length
    || strings.length < 1
    || strings.length > 8
    || unique.length !== strings.length
    || strings.some((item) => !AUTHENTICATION_METHOD_PATTERN.test(item))
  ) {
    throw new DomainError('OIDC_AMR_INVALID', 'OIDC authentication method evidence is malformed', 401);
  }
  return unique;
}

function numericDateClaim(payload: JWTPayload, name: string): number | null {
  const value = payload[name];
  return Number.isSafeInteger(value) ? value as number : null;
}

function sameStringSet(left: readonly string[], right: readonly string[]): boolean {
  const leftSet = new Set(left);
  const rightSet = new Set(right);
  return leftSet.size === rightSet.size && [...leftSet].every((item) => rightSet.has(item));
}

function requireFreshMfa(
  idToken: JWTPayload,
  accessToken: JWTPayload,
  allowedMethods: readonly string[],
  maxAgeSeconds: number,
): { authenticationMethods: string[]; mfaAuthenticatedAt: string; authenticatedAt: string } {
  const idAuthenticationMethods = stringArrayClaim(idToken, 'amr');
  const accessAuthenticationMethods = stringArrayClaim(accessToken, 'amr');
  if (
    !idAuthenticationMethods.some((method) => allowedMethods.includes(method))
    || !accessAuthenticationMethods.some((method) => allowedMethods.includes(method))
  ) {
    throw new DomainError('OIDC_MFA_REQUIRED', 'OIDC token does not contain approved MFA evidence', 401);
  }
  if (!sameStringSet(idAuthenticationMethods, accessAuthenticationMethods)) {
    throw new DomainError('OIDC_MFA_METHOD_MISMATCH', 'OIDC token pair MFA methods are inconsistent', 401);
  }
  // Token issue time can advance during refresh without a new MFA ceremony.
  // Only the explicit authentication time can establish MFA freshness.
  const idAuthTime = numericDateClaim(idToken, 'auth_time');
  const accessAuthTime = numericDateClaim(accessToken, 'auth_time');
  if (idAuthTime === null || accessAuthTime === null) {
    throw new DomainError('OIDC_AUTH_TIME_REQUIRED', 'OIDC token is missing authentication time evidence', 401);
  }
  if (idAuthTime !== accessAuthTime) {
    throw new DomainError('OIDC_AUTH_TIME_MISMATCH', 'OIDC token pair authentication times are inconsistent', 401);
  }
  const issuedAt = numericDateClaim(idToken, 'iat') ?? numericDateClaim(accessToken, 'iat');
  const mfaTime = idAuthTime;
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (mfaTime > nowSeconds + 300 || nowSeconds - mfaTime > maxAgeSeconds) {
    throw new DomainError('OIDC_MFA_FRESHNESS_REQUIRED', 'OIDC MFA evidence is outside the accepted freshness window', 401);
  }
  return {
    authenticationMethods: idAuthenticationMethods,
    mfaAuthenticatedAt: new Date(mfaTime * 1000).toISOString(),
    authenticatedAt: new Date((issuedAt ?? mfaTime) * 1000).toISOString(),
  };
}

const ADMIN_DEVICE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u;

function stringClaim(payload: JWTPayload, claimName: string): string | null {
  const value = payload[claimName];
  return typeof value === 'string' ? value : null;
}

function resolveAdminDeviceId(
  idToken: JWTPayload,
  accessToken: JWTPayload,
  bridge: NonNullable<AppConfig['oidcSessionBridge']>,
  identity: Identity,
): string | null {
  const binding = bridge.adminDeviceBinding;
  const idTokenDevice = stringClaim(idToken, binding.claimName);
  const accessTokenDevice = stringClaim(accessToken, binding.claimName);
  if (
    (idTokenDevice && !accessTokenDevice)
    || (!idTokenDevice && accessTokenDevice)
    || (idTokenDevice && accessTokenDevice && idTokenDevice !== accessTokenDevice)
  ) {
    throw new DomainError('OIDC_ADMIN_DEVICE_MISMATCH', 'OIDC administrator-device claims are inconsistent', 401);
  }
  const adminDeviceId = idTokenDevice;
  if (adminDeviceId && !ADMIN_DEVICE_ID_PATTERN.test(adminDeviceId)) {
    throw new DomainError('OIDC_ADMIN_DEVICE_REJECTED', 'OIDC administrator-device claim is invalid', 401);
  }
  const requiresAdminDevice = requiresAdminDeviceBoundSession(identity.roles);
  if (requiresAdminDevice && binding.requiredForAdminSessions && !adminDeviceId) {
    throw new DomainError('OIDC_ADMIN_DEVICE_REQUIRED', 'OIDC administrator sessions require a commissioned administrator-device claim', 401);
  }
  if (
    requiresAdminDevice
    && adminDeviceId
    && binding.allowedDeviceIds.length > 0
    && !binding.allowedDeviceIds.includes(adminDeviceId)
  ) {
    throw new DomainError('OIDC_ADMIN_DEVICE_NOT_COMMISSIONED', 'OIDC administrator-device claim is not commissioned', 401);
  }
  return requiresAdminDevice ? adminDeviceId : null;
}

function resolveDemoSessionDeviceId(
  idToken: JWTPayload,
  accessToken: JWTPayload,
  config: AppConfig,
  issuer: string,
): string | null {
  if (!config.demoOidcProvider || config.demoOidcProvider.issuer !== issuer) return null;
  const idTokenDevice = stringClaim(idToken, 'st_device_id');
  const accessTokenDevice = stringClaim(accessToken, 'st_device_id');
  if (
    !idTokenDevice
    || !accessTokenDevice
    || idTokenDevice !== accessTokenDevice
    || !UUID_PATTERN.test(idTokenDevice)
  ) {
    throw new DomainError(
      'OIDC_DEVICE_BINDING_REJECTED',
      'Demo OIDC tokens must carry one consistent enrolled-device binding',
      401,
    );
  }
  return idTokenDevice;
}

function tokenExpiryCeiling(idToken: JWTPayload, accessToken: JWTPayload, sessionTtlSeconds: number): string {
  const idTokenExpiresAt = idToken.exp;
  const accessTokenExpiresAt = accessToken.exp;
  if (
    typeof idTokenExpiresAt !== 'number'
    || typeof accessTokenExpiresAt !== 'number'
    || !Number.isSafeInteger(idTokenExpiresAt)
    || !Number.isSafeInteger(accessTokenExpiresAt)
  ) {
    throw new DomainError('OIDC_EXPIRY_REQUIRED', 'OIDC tokens must contain expiration times', 401);
  }
  const now = Date.now();
  const expiresAtMs = Math.min(
    idTokenExpiresAt * 1000,
    accessTokenExpiresAt * 1000,
    now + sessionTtlSeconds * 1000,
  );
  if (expiresAtMs <= now) {
    throw new DomainError('OIDC_TOKEN_EXPIRED', 'OIDC tokens are expired', 401);
  }
  return new Date(expiresAtMs).toISOString();
}

function requireBoundSecurityEpoch(
  idToken: JWTPayload,
  accessToken: JWTPayload,
  claimName: string,
  expectedEpoch: number,
): void {
  const idTokenEpoch = numericDateClaim(idToken, claimName);
  const accessTokenEpoch = numericDateClaim(accessToken, claimName);
  if (idTokenEpoch === null || accessTokenEpoch === null) {
    throw new DomainError('OIDC_SECURITY_EPOCH_REQUIRED', 'OIDC tokens must contain bounded security epoch evidence', 401);
  }
  if (
    idTokenEpoch <= 0
    || accessTokenEpoch <= 0
    || idTokenEpoch !== accessTokenEpoch
    || idTokenEpoch !== expectedEpoch
  ) {
    throw new DomainError('OIDC_SECURITY_EPOCH_MISMATCH', 'OIDC token security epoch does not match current identity state', 401);
  }
}

function demoOidcSessionBridge(config: AppConfig): AppConfig['oidcSessionBridge'] {
  const provider = config.demoOidcProvider;
  if (!provider) return null;
  const publicJwk = createPublicKey(provider.signing.publicKeyPem).export({ format: 'jwk' });
  return {
    issuer: provider.issuer,
    idTokenAudience: provider.clientId,
    accessTokenAudience: provider.accessTokenAudience,
    jwks: {
      keys: [{ ...publicJwk, kid: provider.signing.keyId, alg: 'EdDSA', use: 'sig' }],
    },
    mfaMethods: ['totp'],
    securityEpochClaim: 'auth_epoch',
    maxMfaAgeSeconds: 600,
    clockToleranceSeconds: 30,
    adminDeviceBinding: {
      requiredForAdminSessions: false,
      claimName: 'st_admin_device_id',
      allowedDeviceIds: [],
    },
  };
}

export async function registerAuthRoutes(app: FastifyInstance, deps: Dependencies): Promise<void> {
  const effectiveOidcBridge = deps.config.oidcSessionBridge ?? demoOidcSessionBridge(deps.config);
  const oidcVerifier = effectiveOidcBridge
    ? createLocalJWKSet(effectiveOidcBridge.jwks as JSONWebKeySet)
    : null;

  app.post<{ Body: LoginBody }>('/auth/login', {
    schema: { body: LoginBodySchema },
    config: { rateLimit: { max: 10, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    const identity = await deps.store.findIdentityByUsername(request.body.username);
    const locked = identity?.locked_until ? new Date(identity.locked_until) > new Date() : false;
    const passwordValid = identity?.password_hash ? await verifyPassword(request.body.password, identity.password_hash) : false;
    if (!identity) await hashPassword(request.body.password);
    if (!identity || identity.status !== 'active' || locked || !passwordValid) {
      if (identity) {
        await deps.audit.mutate({
          actor_type: 'anonymous', actor_id: 'anonymous', action: 'auth.login', resource_type: 'session', result: 'failure',
          source_ip: request.ip, request_id: request.id, details: { username: request.body.username },
        }, (transaction) => transaction.recordLoginFailure(identity.id));
      } else {
        await deps.audit.record({
          actor_type: 'anonymous', actor_id: 'anonymous', action: 'auth.login', resource_type: 'session', result: 'failure',
          source_ip: request.ip, request_id: request.id, details: { username: request.body.username },
        });
      }
      throw new DomainError('INVALID_CREDENTIALS', 'Invalid credentials', 401);
    }

    if (
      requiresAdminDeviceBoundSession(identity.roles)
      && deps.config.oidcSessionBridge?.adminDeviceBinding.requiredForAdminSessions
    ) {
      await deps.audit.record({
        actor_type: 'identity',
        actor_id: identity.id,
        action: 'auth.login',
        resource_type: 'session',
        result: 'denied',
        source_ip: request.ip,
        request_id: request.id,
        details: { reason: 'admin_device_binding_required' },
      });
      throw new DomainError(
        'ADMIN_DEVICE_SESSION_REQUIRED',
        'Administrator sessions require OIDC admin-device binding; password login cannot satisfy this production control',
        403,
      );
    }

    const mfa = await deps.store.getIdentityMfa(identity.id);
    const requiresMfa = deps.config.env === 'production' || roleRequiresMfa(identity.roles);
    let usedMfaStep: number | null = null;
    if (mfa?.confirmed_at) {
      if (!request.body.mfa_code) throw new DomainError('MFA_REQUIRED', 'Multi-factor authentication required', 401);
      try {
        usedMfaStep = verifyTotpCode(decryptMfaSecret(mfa.encrypted_secret, deps.config.fieldEncryptionKey), request.body.mfa_code);
      } catch {
        usedMfaStep = null;
      }
      if (usedMfaStep === null) {
        await deps.audit.mutate({
          actor_type: 'identity', actor_id: identity.id, action: 'auth.login.mfa', resource_type: 'session', result: 'failure',
          source_ip: request.ip, request_id: request.id,
        }, (transaction) => transaction.recordLoginFailure(identity.id));
        throw new DomainError('MFA_REQUIRED', 'Multi-factor authentication required', 401);
      }
    } else if (requiresMfa) {
      throw new DomainError('MFA_REQUIRED', 'Multi-factor authentication required', 401);
    }

    const rawToken = generateOpaqueToken('st_session');
    const authenticatedAt = new Date();
    const authenticatedAtIso = authenticatedAt.toISOString();
    const authenticationMethods = usedMfaStep === null ? ['pwd'] : ['pwd', 'totp'];
    const expiresAt = new Date(authenticatedAt.getTime() + deps.config.sessionTtlSeconds * 1000).toISOString();
    const loginPrincipal: Principal = { auth_type: 'session', id: identity.id, subject: identity.id, roles: identity.roles, permissions: [] };
    const session = await deps.audit.mutateForPrincipal(loginPrincipal, {
      action: 'auth.login', resource_type: 'session', result: 'success', source_ip: request.ip, request_id: request.id,
      details: { mfa: usedMfaStep !== null },
    }, async (transaction) => {
      if (usedMfaStep !== null && !await transaction.consumeIdentityMfaStep(identity.id, usedMfaStep)) {
        throw new DomainError('MFA_REQUIRED', 'Multi-factor authentication required', 401);
      }
      await transaction.clearLoginFailures(identity.id);
      const created = await transaction.createSession({
        identity_id: identity.id,
        auth_epoch: identity.auth_epoch,
        token_hash: hashOpaqueToken(rawToken, deps.config.sessionSecret),
        roles: identity.roles,
        authentication_methods: authenticationMethods,
        authenticated_at: authenticatedAtIso,
        mfa_authenticated_at: usedMfaStep === null ? null : authenticatedAtIso,
        expires_at: expiresAt,
        created_ip: request.ip,
        user_agent: typeof request.headers['user-agent'] === 'string' ? request.headers['user-agent'].slice(0, 500) : null,
      });
      if (!created) throw new DomainError('AUTHENTICATION_STATE_CHANGED', 'Identity security state changed during login; authenticate again', 401);
      return created;
    });
    reply.setCookie(SESSION_COOKIE, rawToken, {
      httpOnly: true, secure: deps.config.cookieSecure, sameSite: 'strict', path: '/api/v1',
      maxAge: deps.config.sessionTtlSeconds,
    });
    return {
      identity: publicIdentity(identity), roles: session.roles,
      mfa: usedMfaStep !== null,
      authentication_methods: session.authentication_methods,
      authenticated_at: session.authenticated_at,
      csrf_token: deriveCsrfToken(session.id, deps.config.sessionSecret),
      expires_at: session.expires_at,
    };
  });

  app.post<{ Body: OidcSessionExchangeBody }>('/auth/oidc/session', {
    schema: { body: OidcSessionExchangeBodySchema },
    config: { rateLimit: { max: 20, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    const bridge = effectiveOidcBridge;
    if (!bridge || !oidcVerifier) {
      throw new DomainError('OIDC_SESSION_BRIDGE_DISABLED', 'OIDC session bridge is not configured', 404);
    }
    if (request.headers.authorization || request.cookies[SESSION_COOKIE]) {
      throw new DomainError('AMBIGUOUS_AUTH', 'OIDC session exchange must not include an existing credential', 400);
    }
    try {
      const [idVerification, accessVerification] = await Promise.all([
        jwtVerify(request.body.id_token, oidcVerifier, {
          issuer: bridge.issuer,
          audience: bridge.idTokenAudience,
          algorithms: OIDC_ALLOWED_ALGORITHMS,
          clockTolerance: bridge.clockToleranceSeconds,
        }),
        jwtVerify(request.body.access_token, oidcVerifier, {
          issuer: bridge.issuer,
          audience: bridge.accessTokenAudience,
          algorithms: OIDC_ALLOWED_ALGORITHMS,
          clockTolerance: bridge.clockToleranceSeconds,
        }),
      ]);
      const subject = idVerification.payload.sub;
      if (!subject || !UUID_PATTERN.test(subject) || accessVerification.payload.sub !== subject) {
        throw new DomainError('OIDC_SUBJECT_MISMATCH', 'OIDC token subject is missing, invalid, or inconsistent', 401);
      }
      const mfa = requireFreshMfa(
        idVerification.payload,
        accessVerification.payload,
        bridge.mfaMethods,
        bridge.maxMfaAgeSeconds,
      );
      const expiresAt = tokenExpiryCeiling(
        idVerification.payload,
        accessVerification.payload,
        deps.config.sessionTtlSeconds,
      );
      const identity = await deps.store.findIdentityCredentialById(subject);
      if (!identity || identity.kind !== 'user' || identity.status !== 'active') {
        throw new DomainError('OIDC_IDENTITY_NOT_ACTIVE', 'OIDC identity is not registered and active', 401);
      }
      requireBoundSecurityEpoch(
        idVerification.payload,
        accessVerification.payload,
        bridge.securityEpochClaim,
        identity.auth_epoch,
      );
      const adminDeviceId = resolveAdminDeviceId(
        idVerification.payload,
        accessVerification.payload,
        bridge,
        identity,
      );
      const demoSessionDeviceId = resolveDemoSessionDeviceId(
        idVerification.payload,
        accessVerification.payload,
        deps.config,
        bridge.issuer,
      );
      if (demoSessionDeviceId) {
        const certificateDevice = await requireDemoMtlsDevice(request, deps.config, deps.store);
        if (certificateDevice.id !== demoSessionDeviceId) {
          throw new DomainError(
            'OIDC_DEVICE_CERTIFICATE_MISMATCH',
            'The OIDC session is bound to a different enrolled device certificate',
            403,
          );
        }
      }
      const boundSessionDeviceId = demoSessionDeviceId ?? adminDeviceId;
      const rawToken = generateOpaqueToken('st_session');
      const loginPrincipal: Principal = {
        auth_type: 'session',
        id: identity.id,
        subject: identity.id,
        roles: identity.roles,
        permissions: [],
      };
      const session = await deps.audit.mutateForPrincipal(loginPrincipal, {
        action: 'auth.oidc.session_exchange',
        resource_type: 'session',
        result: 'success',
        source_ip: request.ip,
        request_id: request.id,
        details: {
          issuer: bridge.issuer,
          id_token_audience: bridge.idTokenAudience,
          access_token_audience: bridge.accessTokenAudience,
          authentication_methods: mfa.authenticationMethods,
          admin_device_id: boundSessionDeviceId,
          demo_device_id: demoSessionDeviceId,
        },
      }, async (transaction) => {
        const created = await transaction.createSession({
          identity_id: identity.id,
          auth_epoch: identity.auth_epoch,
          token_hash: hashOpaqueToken(rawToken, deps.config.sessionSecret),
          roles: identity.roles,
          authentication_methods: mfa.authenticationMethods,
          authenticated_at: mfa.authenticatedAt,
          mfa_authenticated_at: mfa.mfaAuthenticatedAt,
          admin_device_id: boundSessionDeviceId,
          expires_at: expiresAt,
          created_ip: request.ip,
          user_agent: typeof request.headers['user-agent'] === 'string'
            ? request.headers['user-agent'].slice(0, 500)
            : null,
        });
        if (
          created
          && deps.config.demoOidcProvider
          && bridge.issuer === deps.config.demoOidcProvider.issuer
          && !await transaction.bindDemoOidcAccessToken(
            hashOpaqueToken(request.body.access_token, deps.config.sessionSecret),
            created.id,
          )
        ) {
          throw new DomainError('OIDC_ACCESS_TOKEN_BINDING_REJECTED', 'OIDC access token was not issued for this demo client session', 401);
        }
        return created;
      });
      if (!session) {
        throw new DomainError('OIDC_AUTHENTICATION_STATE_CHANGED', 'Identity security state changed during OIDC exchange', 401);
      }
      reply.setCookie(SESSION_COOKIE, rawToken, {
        httpOnly: true,
        secure: deps.config.cookieSecure,
        sameSite: 'strict',
        path: '/api/v1',
        maxAge: Math.max(1, Math.floor((Date.parse(session.expires_at) - Date.now()) / 1000)),
      });
      return {
        auth_type: 'session',
        identity: publicIdentity(identity),
        roles: session.roles,
        authentication_methods: session.authentication_methods,
        authenticated_at: session.authenticated_at,
        mfa_authenticated_at: session.mfa_authenticated_at,
        admin_device_id: session.admin_device_id,
        csrf_token: deriveCsrfToken(session.id, deps.config.sessionSecret),
        expires_at: session.expires_at,
      };
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw new DomainError('OIDC_TOKEN_REJECTED', 'OIDC token verification failed', 401);
    }
  });

  app.get('/auth/me', { preHandler: deps.guard.authenticate }, async (request) => {
    const principal = requirePrincipal(request.principal);
    if (principal.auth_type === 'service') {
      return { auth_type: 'service', id: principal.id, roles: principal.roles, permissions: principal.permissions, csrf_token: null };
    }
    const identity = await deps.store.getIdentity(principal.subject);
    if (!identity || !principal.session_id) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
    return {
      auth_type: 'session', identity: publicIdentity(identity), roles: principal.roles,
      authentication_methods: principal.authentication_methods ?? [],
      authenticated_at: principal.authenticated_at ?? null,
      mfa_authenticated_at: principal.mfa_authenticated_at ?? null,
      admin_device_id: principal.admin_device_id ?? null,
      csrf_token: deriveCsrfToken(principal.session_id, deps.config.sessionSecret),
    };
  });

  app.post('/auth/logout', { preHandler: deps.guard.authenticate }, async (request, reply) => {
    const principal = requirePrincipal(request.principal);
    if (principal.auth_type !== 'session' || !principal.session_id) throw new DomainError('SESSION_REQUIRED', 'Session authentication required', 400);
    await deps.audit.mutateForPrincipal(principal, {
      action: 'auth.logout', resource_type: 'session', resource_id: principal.session_id, result: 'success', source_ip: request.ip, request_id: request.id,
    }, (transaction) => transaction.revokeSession(principal.session_id!));
    reply.clearCookie(SESSION_COOKIE, { path: '/api/v1', secure: deps.config.cookieSecure, sameSite: 'strict' });
    return { success: true };
  });

  app.post('/auth/mfa/setup', { preHandler: deps.guard.authenticate }, async (request) => {
    const principal = requirePrincipal(request.principal);
    if (principal.auth_type !== 'session') throw new DomainError('SESSION_REQUIRED', 'Session authentication required', 400);
    const identity = await deps.store.getIdentity(principal.subject);
    if (!identity) throw new DomainError('NOT_FOUND', 'Identity not found', 404);
    if (await deps.store.getIdentityMfa(identity.id)) throw new DomainError('MFA_ALREADY_CONFIGURED', 'MFA is already configured; an audited administrator reset is required', 409);
    const secret = generateTotpSecret();
    await deps.audit.mutateForPrincipal(principal, {
      action: 'identity.mfa.setup', resource_type: 'identity', resource_id: identity.id, result: 'success', source_ip: request.ip, request_id: request.id,
    }, (transaction) => transaction.upsertIdentityMfa(identity.id, encryptMfaSecret(secret, deps.config.fieldEncryptionKey)));
    return oneTimeTotpEnrollment(secret, identity.username);
  });

  app.post<{ Body: MfaCodeBody }>('/auth/mfa/confirm', {
    preHandler: deps.guard.authenticate, schema: { body: MfaCodeBodySchema },
  }, async (request) => {
    const principal = requirePrincipal(request.principal);
    if (principal.auth_type !== 'session') throw new DomainError('SESSION_REQUIRED', 'Session authentication required', 400);
    const mfa = await deps.store.getIdentityMfa(principal.subject);
    if (!mfa) throw new DomainError('MFA_REQUIRED', 'Multi-factor authentication required', 401);
    let step: number | null = null;
    try { step = verifyTotpCode(decryptMfaSecret(mfa.encrypted_secret, deps.config.fieldEncryptionKey), request.body.mfa_code); } catch { step = null; }
    if (step === null) throw new DomainError('MFA_REQUIRED', 'Multi-factor authentication required', 401);
    const confirmed = await deps.audit.mutateForPrincipal(principal, {
      action: 'identity.mfa.confirm', resource_type: 'identity', resource_id: principal.subject, result: 'success', source_ip: request.ip, request_id: request.id,
    }, (transaction) => transaction.confirmIdentityMfa(principal.subject, step!));
    if (!confirmed) throw new DomainError('MFA_REQUIRED', 'Multi-factor authentication required', 401);
    return { confirmed: true };
  });

  app.post<{ Params: IdParams; Body: MfaResetBody }>('/identities/:id/mfa/reset', {
    preHandler: deps.guard.authenticate, schema: { params: IdParamsSchema, body: MfaResetBodySchema },
  }, async (request) => {
    const actor = requireAdminSession(request.principal);
    const [actorIdentity, target] = await Promise.all([deps.store.getIdentity(actor.subject), deps.store.getIdentity(request.params.id)]);
    if (!actorIdentity || !target) throw new DomainError('NOT_FOUND', 'Identity not found', 404);
    const credential = await deps.store.findIdentityByUsername(actorIdentity.username);
    const actorMfa = await deps.store.getIdentityMfa(actor.subject);
    if (!credential?.password_hash || !await verifyPassword(request.body.password, credential.password_hash) || !actorMfa?.confirmed_at) {
      throw new DomainError('REAUTHENTICATION_REQUIRED', 'Administrator reauthentication failed', 401);
    }
    let actorStep: number | null = null;
    try { actorStep = verifyTotpCode(decryptMfaSecret(actorMfa.encrypted_secret, deps.config.fieldEncryptionKey), request.body.mfa_code); } catch { actorStep = null; }
    if (actorStep === null) throw new DomainError('REAUTHENTICATION_REQUIRED', 'Administrator reauthentication failed', 401);
    const targetSecret = generateTotpSecret();
    await deps.audit.mutateForPrincipal(actor, {
      action: 'identity.mfa.reset', resource_type: 'identity', resource_id: target.id, result: 'success', source_ip: request.ip, request_id: request.id,
    }, async (transaction) => {
      if (!await transaction.consumeIdentityMfaStep(actor.subject, actorStep!)) throw new DomainError('REAUTHENTICATION_REQUIRED', 'Administrator reauthentication failed', 401);
      await transaction.upsertIdentityMfa(target.id, encryptMfaSecret(targetSecret, deps.config.fieldEncryptionKey));
      await transaction.confirmIdentityMfa(target.id, Math.floor(Date.now() / 1000 / 30) - 1);
      await transaction.bumpIdentityAuthEpoch(target.id);
      await transaction.revokeAllIdentitySessions(target.id);
    });
    return {
      identity_id: target.id,
      mfa_enrollment: await oneTimeTotpEnrollment(targetSecret, target.username),
    };
  });

  app.get<{ Querystring: PageQuery }>('/service-tokens', {
    preHandler: deps.guard.require('tokens:manage'), schema: { querystring: PageQuerySchema },
  }, (request) => {
    requireAdminSession(request.principal);
    return deps.store.listServiceTokens(pageRequest(request.query));
  });

  app.post<{ Body: CreateServiceTokenBody }>('/service-tokens', {
    preHandler: deps.guard.require('tokens:manage'), schema: { body: CreateServiceTokenBodySchema },
  }, async (request) => {
    const principal = requireAdminSession(request.principal);
    if (!areKnownRoles(request.body.roles)) throw new DomainError('INVALID_ROLES', 'One or more roles are not recognized', 422);
    const explicit = request.body.permissions ?? [];
    if (!explicit.every((item) => (permissions as readonly string[]).includes(item))) throw new DomainError('INVALID_PERMISSIONS', 'One or more permissions are not recognized', 422);
    if (request.body.roles.length === 0 && explicit.length === 0) throw new DomainError('EMPTY_TOKEN_SCOPE', 'A service token requires at least one role or explicit permission', 422);
    const hasTunnelGatewayPermission = explicit.some((item) => [
      'tunnel:redeem',
      'tunnel:heartbeat',
      'tunnel:events',
      'tunnel:policy',
      'tunnel:terminate',
    ].includes(item));
    if (hasTunnelGatewayPermission && !request.body.gateway_id) {
      throw new DomainError('GATEWAY_BINDING_REQUIRED', 'Tunnel gateway permissions require gateway_id', 422);
    }
    if (request.body.gateway_id && (request.body.roles.length > 0 || !hasTunnelGatewayPermission)) {
      throw new DomainError(
        'INVALID_GATEWAY_TOKEN_SCOPE',
        'Gateway-bound tokens require explicit tunnel permissions and cannot inherit roles',
        422,
      );
    }
    if (request.body.gateway_id && !request.body.mtls_certificate_thumbprint_sha256) {
      throw new DomainError(
        'GATEWAY_MTLS_BINDING_REQUIRED',
        'Gateway-bound tokens require the commissioned gateway client-certificate SHA-256 thumbprint',
        422,
      );
    }
    if (!request.body.gateway_id && request.body.mtls_certificate_thumbprint_sha256) {
      throw new DomainError(
        'INVALID_GATEWAY_MTLS_BINDING',
        'An mTLS certificate thumbprint is valid only for a gateway-bound token',
        422,
      );
    }
    const gatewayCertificateThumbprint = request.body.mtls_certificate_thumbprint_sha256
      ? normalizeCertificateThumbprintSha256(request.body.mtls_certificate_thumbprint_sha256)
      : null;
    const expiresAt = validateServiceTokenExpiry(request.body.expires_at);
    const token = generateOpaqueToken('st_service');
    const record = await deps.audit.mutateForPrincipal(principal, {
      action: 'service_token.create', resource_type: 'service_token', result: 'success', source_ip: request.ip, request_id: request.id,
      details: {
        name: request.body.name,
        roles: request.body.roles,
        gateway_id: request.body.gateway_id ?? null,
        gateway_certificate_thumbprint_suffix: gatewayCertificateThumbprint?.slice(-12) ?? null,
      },
    }, (transaction) => transaction.createServiceToken({
      name: request.body.name,
      token_hash: hashOpaqueToken(token, deps.config.sessionSecret),
      roles: request.body.roles,
      permissions: explicit,
      gateway_id: request.body.gateway_id ?? null,
      mtls_certificate_thumbprint_sha256: gatewayCertificateThumbprint,
      expires_at: expiresAt,
      created_by: principal.auth_type === 'session' ? principal.subject : null,
    }));
    return { ...record, token };
  });

  app.delete<{ Params: IdParams }>('/service-tokens/:id', {
    preHandler: deps.guard.require('tokens:manage'), schema: { params: IdParamsSchema },
  }, async (request) => {
    const principal = requireAdminSession(request.principal);
    const revoked = await deps.audit.mutateForPrincipal(principal, {
      action: 'service_token.revoke', resource_type: 'service_token', resource_id: request.params.id, result: 'success', source_ip: request.ip, request_id: request.id,
    }, (transaction) => transaction.revokeServiceToken(request.params.id));
    if (!revoked) throw new DomainError('NOT_FOUND', 'Service token not found or already revoked', 404);
    return { success: true };
  });
}
