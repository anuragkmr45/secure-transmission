import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AppConfig } from '../config.js';
import { deriveCsrfToken, hashOpaqueToken, safeEqualText } from '../auth/crypto.js';
import { hasPermission, requiresAdminDeviceBoundSession, type Permission } from '../auth/rbac.js';
import { DomainError } from '../errors.js';
import type { ControlPlaneStore } from '../store/types.js';
import type { Principal } from '../types.js';

export const SESSION_COOKIE = 'st_session';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export class AuthGuard {
  constructor(
    private readonly store: ControlPlaneStore,
    private readonly config: AppConfig,
  ) {}

  authenticate = async (request: FastifyRequest, _reply: FastifyReply): Promise<void> => {
    const authorization = request.headers.authorization;
    const cookieToken = request.cookies[SESSION_COOKIE];
    if (authorization && cookieToken) throw new DomainError('AMBIGUOUS_AUTH', 'Use either session or service-token authentication', 400);

    let principal: Principal | null = null;
    if (authorization) {
      const match = /^Bearer ([A-Za-z0-9_-]{32,256})$/u.exec(authorization);
      if (!match?.[1]) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
      const record = await this.store.findServiceTokenByHash(hashOpaqueToken(match[1], this.config.sessionSecret));
      const serviceTokenExpiresAtMs = record ? Date.parse(record.expires_at) : NaN;
      if (
        !record?.active
        || record.revoked_at !== null
        || !Number.isFinite(serviceTokenExpiresAtMs)
        || serviceTokenExpiresAtMs <= Date.now()
      ) {
        throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
      }
      principal = {
        auth_type: 'service',
        id: record.id,
        subject: record.id,
        roles: record.roles,
        permissions: record.permissions,
        gateway_id: record.gateway_id,
        mtls_certificate_thumbprint_sha256: record.mtls_certificate_thumbprint_sha256,
        service_token_expires_at: record.expires_at,
      };
      await this.store.touchServiceToken(record.id);
    } else if (cookieToken) {
      const record = await this.store.findSessionByTokenHash(hashOpaqueToken(cookieToken, this.config.sessionSecret));
      if (!record) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
      const sessionExpiresAtMs = Date.parse(record.session.expires_at);
      if (
        record.session.identity_id !== record.identity.id
        || record.session.auth_epoch !== record.identity_auth_epoch
        || record.identity.status !== 'active'
        || record.session.revoked_at !== null
        || !Number.isFinite(sessionExpiresAtMs)
        || sessionExpiresAtMs <= Date.now()
      ) {
        throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
      }
      principal = {
        auth_type: 'session', id: record.identity.id, subject: record.identity.id, roles: record.session.roles,
        permissions: [],
        session_id: record.session.id,
        auth_epoch: record.session.auth_epoch,
        authentication_methods: record.session.authentication_methods,
        authenticated_at: record.session.authenticated_at,
        mfa_authenticated_at: record.session.mfa_authenticated_at,
        admin_device_id: record.session.admin_device_id,
      };
      if (
        requiresAdminDeviceBoundSession(principal.roles)
        && this.config.oidcSessionBridge?.adminDeviceBinding.requiredForAdminSessions
      ) {
        const binding = this.config.oidcSessionBridge.adminDeviceBinding;
        if (!principal.admin_device_id) {
          throw new DomainError(
            'ADMIN_DEVICE_SESSION_REQUIRED',
            'Administrator sessions require a commissioned administrator-device binding',
            403,
          );
        }
        if (
          binding.allowedDeviceIds.length > 0
          && !binding.allowedDeviceIds.includes(principal.admin_device_id)
        ) {
          throw new DomainError(
            'ADMIN_DEVICE_SESSION_NOT_COMMISSIONED',
            'Administrator session device is no longer commissioned',
            403,
          );
        }
      }
      if (!SAFE_METHODS.has(request.method)) this.validateBrowserMutation(request, record.session.id);
    }
    if (!principal) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
    request.principal = principal;
  };

  require(permission: Permission) {
    return async (request: FastifyRequest, reply: FastifyReply): Promise<void> => {
      await this.authenticate(request, reply);
      if (!request.principal || !hasPermission(request.principal, permission)) {
        throw new DomainError('FORBIDDEN', 'Permission denied', 403);
      }
    };
  }

  private validateBrowserMutation(request: FastifyRequest, sessionId: string): void {
    const origin = request.headers.origin;
    if (!origin) throw new DomainError('INVALID_ORIGIN', 'Origin header is required', 403);
    let parsedOrigin: string;
    try { parsedOrigin = new URL(origin).origin; } catch { throw new DomainError('INVALID_ORIGIN', 'Origin is invalid', 403); }
    const requestPath = request.raw.url?.split('?', 1)[0];
    const exactBrokerAssertionOrigin = (
      request.method === 'POST'
      && requestPath === '/api/v1/tunnel/assertions'
      && this.config.tunnelBroker
      && parsedOrigin === this.config.tunnelBroker.publicOrigin.origin
    );
    const exactAdminPortalOrigin = parsedOrigin === this.config.adminPortalBaseUrl?.origin;
    if (
      parsedOrigin !== this.config.publicBaseUrl.origin
      && !exactAdminPortalOrigin
      && !exactBrokerAssertionOrigin
    ) {
      throw new DomainError('INVALID_ORIGIN', 'Origin is not allowed', 403);
    }
    const csrf = request.headers['x-csrf-token'];
    if (typeof csrf !== 'string' || !safeEqualText(csrf, deriveCsrfToken(sessionId, this.config.sessionSecret))) {
      throw new DomainError('INVALID_CSRF_TOKEN', 'CSRF token is invalid', 403);
    }
  }
}
