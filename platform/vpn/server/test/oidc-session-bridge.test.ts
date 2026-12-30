import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AuditService } from '../src/audit/service.js';
import { buildApp } from '../src/app.js';
import { hashOpaqueToken } from '../src/auth/crypto.js';
import type { AppConfig } from '../src/config.js';
import type { ControlPlaneStore, CreateSessionInput } from '../src/store/types.js';
import type { AuthSession, IdentityWithCredential } from '../src/types.js';

const identityId = '11111111-1111-4111-8111-111111111111';
const sessionSecret = 'session-secret-with-at-least-32-bytes';
const issuer = 'https://idp.example.test/';
const now = Math.floor(Date.now() / 1000);

async function signingMaterial() {
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const jwk = await exportJWK(publicKey);
  return {
    privateKey,
    jwks: {
      keys: [{ ...jwk, kid: 'oidc-test-key', alg: 'RS256', use: 'sig' }],
    },
  };
}

async function token(
  privateKey: Parameters<SignJWT['sign']>[0],
  audience: string,
  subject = identityId,
  extra: Record<string, unknown> = {},
  options: { includeAuthEpoch?: boolean } = {},
) {
  const payload = { ...extra };
  if (options.includeAuthEpoch !== false && !Object.hasOwn(payload, 'auth_epoch')) {
    payload.auth_epoch = 9;
  }
  return new SignJWT({
    ...payload,
  })
    .setProtectedHeader({ alg: 'RS256', kid: 'oidc-test-key' })
    .setIssuer(issuer)
    .setSubject(subject)
    .setAudience(audience)
    .setIssuedAt(now)
    .setExpirationTime(now + 300)
    .sign(privateKey);
}

function dependencies(
  jwks: unknown,
  options: {
    identityStatus?: IdentityWithCredential['status'];
    roles?: string[];
    requireAdminDevice?: boolean;
    allowedAdminDeviceIds?: string[];
  } = {},
) {
  const identity: IdentityWithCredential = {
    id: identityId,
    username: 'oidc.user',
    display_name: 'OIDC User',
    kind: 'user',
    status: options.identityStatus ?? 'active',
    groups: ['Platform-Admins'],
    roles: options.roles ?? [],
    attributes: {},
    version: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    password_hash: null,
    locked_until: null,
    auth_epoch: 9,
  };
  let createdSession: AuthSession | null = null;
  const store = {
    close: async () => undefined,
    ping: async () => true,
    getAppliedMigrations: async () => ({}),
    findIdentityCredentialById: async (id: string) => (id === identity.id ? identity : null),
    createSession: async (input: CreateSessionInput) => {
      if (input.identity_id !== identity.id || input.auth_epoch !== identity.auth_epoch) return null;
      createdSession = {
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        identity_id: input.identity_id,
        auth_epoch: input.auth_epoch,
        roles: input.roles,
        authentication_methods: input.authentication_methods,
        authenticated_at: input.authenticated_at,
        mfa_authenticated_at: input.mfa_authenticated_at,
        admin_device_id: input.admin_device_id ?? null,
        expires_at: input.expires_at,
        revoked_at: null,
      };
      return createdSession;
    },
    findSessionByTokenHash: async (tokenHash: string) => {
      if (!createdSession) return null;
      return tokenHash === hashOpaqueToken('st_session_' + 'x'.repeat(43), sessionSecret)
        ? null
        : { identity, session: createdSession };
    },
    appendAudit: async () => null as never,
    auditedMutation: async (_input: unknown, _key: string, operation: (transaction: ControlPlaneStore) => Promise<unknown>) => (
      operation(store as unknown as ControlPlaneStore)
    ),
  } as unknown as ControlPlaneStore;
  const config: AppConfig = {
    env: 'test',
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',
    trustProxy: false,
    cookieSecure: false,
    sessionTtlSeconds: 3600,
    sessionSecret,
    fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
    migrationsDir: join(process.cwd(), process.cwd().endsWith('server') ? 'migrations' : 'server/migrations'),
    publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null,
    releaseArtifactSigning: { format: 'legacy' },
    oidcSessionBridge: {
      issuer,
      idTokenAudience: 'secure-transmission-client',
      accessTokenAudience: 'secure-transmission-api',
      jwks,
      mfaMethods: ['otp', 'totp', 'webauthn', 'smartcard'],
      securityEpochClaim: 'auth_epoch',
      maxMfaAgeSeconds: 28_800,
      clockToleranceSeconds: 60,
      adminDeviceBinding: {
        requiredForAdminSessions: options.requireAdminDevice ?? false,
        claimName: 'st_admin_device_id',
        allowedDeviceIds: options.allowedAdminDeviceIds ?? [],
      },
    },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
  return { config, store, audit: new AuditService(store, config.fieldEncryptionKey) };
}

describe('OIDC session bridge', () => {
  it.each(['both', 'id-token', 'access-token'])(
    'rejects refreshed token issue times when explicit authentication time is absent from %s',
    async (missingFrom) => {
      const { privateKey, jwks } = await signingMaterial();
      const app = await buildApp(dependencies(jwks));
      try {
        const response = await app.inject({
          method: 'POST', url: '/api/v1/auth/oidc/session',
          payload: {
            id_token: await token(privateKey, 'secure-transmission-client', identityId, {
              amr: ['pwd', 'totp'],
              ...(missingFrom === 'access-token' ? { auth_time: now } : {}),
            }),
            access_token: await token(privateKey, 'secure-transmission-api', identityId, {
              amr: ['pwd', 'totp'],
              ...(missingFrom === 'id-token' ? { auth_time: now } : {}),
            }),
          },
        });
        expect(response.statusCode).toBe(401);
        expect(response.json().error.code).toBe('OIDC_AUTH_TIME_REQUIRED');
        expect(response.headers['set-cookie']).toBeUndefined();
      } finally {
        await app.close();
      }
    },
  );

  it('exchanges verified OIDC MFA evidence for a normal server session', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.headers['set-cookie']).toContain('st_session=st_session_');
    expect(response.json()).toMatchObject({
      auth_type: 'session',
      identity: { id: identityId, username: 'oidc.user' },
      authentication_methods: ['pwd', 'totp'],
      admin_device_id: null,
      csrf_token: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/u),
    });
    await app.close();
  });

  it('binds administrator OIDC sessions to a commissioned admin device claim', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks, {
      roles: ['admin'],
      requireAdminDevice: true,
      allowedAdminDeviceIds: ['admin-laptop-01'],
    }));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          st_admin_device_id: 'admin-laptop-01',
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          st_admin_device_id: 'admin-laptop-01',
        }),
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      roles: ['admin'],
      admin_device_id: 'admin-laptop-01',
    });
    await app.close();
  });

  it('rejects administrator OIDC sessions without the required admin device claim', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks, {
      roles: ['admin'],
      requireAdminDevice: true,
      allowedAdminDeviceIds: ['admin-laptop-01'],
    }));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
      },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_ADMIN_DEVICE_REQUIRED');
    await app.close();
  });

  it('rejects delegated policy administrator OIDC sessions without the required admin device claim', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks, {
      roles: ['security_admin'],
      requireAdminDevice: true,
      allowedAdminDeviceIds: ['admin-laptop-01'],
    }));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
      },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_ADMIN_DEVICE_REQUIRED');
    await app.close();
  });

  it('binds delegated policy administrator OIDC sessions to a commissioned admin device claim', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks, {
      roles: ['security_admin'],
      requireAdminDevice: true,
      allowedAdminDeviceIds: ['admin-laptop-01'],
    }));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          st_admin_device_id: 'admin-laptop-01',
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          st_admin_device_id: 'admin-laptop-01',
        }),
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      roles: ['security_admin'],
      admin_device_id: 'admin-laptop-01',
    });
    await app.close();
  });

  it('rejects administrator OIDC sessions with one-sided admin device claims', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks, {
      roles: ['admin'],
      requireAdminDevice: true,
      allowedAdminDeviceIds: ['admin-laptop-01'],
    }));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          st_admin_device_id: 'admin-laptop-01',
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_ADMIN_DEVICE_MISMATCH');
    await app.close();
  });

  it('rejects administrator OIDC sessions with inconsistent admin device claims', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks, {
      roles: ['admin'],
      requireAdminDevice: true,
      allowedAdminDeviceIds: ['admin-laptop-01'],
    }));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          st_admin_device_id: 'admin-laptop-01',
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          st_admin_device_id: 'admin-jumpbox-02',
        }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_ADMIN_DEVICE_MISMATCH');
    await app.close();
  });

  it('rejects administrator OIDC sessions from uncommissioned admin devices', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks, {
      roles: ['admin'],
      requireAdminDevice: true,
      allowedAdminDeviceIds: ['admin-laptop-01'],
    }));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          st_admin_device_id: 'unapproved-laptop',
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          st_admin_device_id: 'unapproved-laptop',
        }),
      },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_ADMIN_DEVICE_NOT_COMMISSIONED');
    await app.close();
  });

  it('rejects OIDC tokens without approved MFA evidence', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, { amr: ['pwd'] }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, { amr: ['pwd'] }),
      },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_MFA_REQUIRED');
    await app.close();
  });

  it('rejects OIDC token pairs when only one token carries MFA evidence', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd'],
          auth_time: now,
        }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_MFA_REQUIRED');
    await app.close();
  });

  it('rejects OIDC token pairs with inconsistent MFA method sets', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'webauthn'],
          auth_time: now,
        }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_MFA_METHOD_MISMATCH');
    await app.close();
  });

  it('rejects OIDC token pairs with inconsistent authentication time evidence', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now - 30,
        }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_AUTH_TIME_MISMATCH');
    await app.close();
  });

  it('rejects OIDC token pairs with malformed authentication method values', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp', 'bad method'],
          auth_time: now,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp', 'bad method'],
          auth_time: now,
        }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_AMR_INVALID');
    await app.close();
  });

  it('rejects OIDC token pairs with duplicate authentication methods', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp', 'totp'],
          auth_time: now,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp', 'totp'],
          auth_time: now,
        }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_AMR_INVALID');
    await app.close();
  });

  it('rejects inconsistent OIDC token subjects', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }),
        access_token: await token(
          privateKey,
          'secure-transmission-api',
          '22222222-2222-4222-8222-222222222222',
          { amr: ['pwd', 'totp'], auth_time: now },
        ),
      },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_SUBJECT_MISMATCH');
    await app.close();
  });

  it('rejects OIDC token pairs without the configured security epoch claim', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }, { includeAuthEpoch: false }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
        }, { includeAuthEpoch: false }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_SECURITY_EPOCH_REQUIRED');
    await app.close();
  });

  it('rejects OIDC token pairs with mismatched security epochs', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          auth_epoch: 9,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          auth_epoch: 8,
        }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_SECURITY_EPOCH_MISMATCH');
    await app.close();
  });

  it('rejects stale OIDC security epochs after an identity security change', async () => {
    const { privateKey, jwks } = await signingMaterial();
    const app = await buildApp(dependencies(jwks));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/oidc/session',
      payload: {
        id_token: await token(privateKey, 'secure-transmission-client', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          auth_epoch: 8,
        }),
        access_token: await token(privateKey, 'secure-transmission-api', identityId, {
          amr: ['pwd', 'totp'],
          auth_time: now,
          auth_epoch: 8,
        }),
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('OIDC_SECURITY_EPOCH_MISMATCH');
    await app.close();
  });
});
