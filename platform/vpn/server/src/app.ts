import cookie from '@fastify/cookie';
import { randomUUID } from 'node:crypto';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyError, type FastifyReply, type FastifyRequest } from 'fastify';
import { Counter, Histogram, Registry, collectDefaultMetrics } from 'prom-client';
import type { AuditService } from './audit/service.js';
import type { AppConfig } from './config.js';
import { createLocalDeviceCertificateAuthority } from './domain/device-certificate-authority.js';
import { DomainError } from './errors.js';
import { AuthGuard } from './http/auth-guard.js';
import { registerArtifactRoutes } from './routes/artifacts.js';
import { registerAuditRoutes } from './routes/audit.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerDeviceCertificateRoutes } from './routes/device-certificates.js';
import { registerDevicePostureRoutes } from './routes/device-posture.js';
import { registerDemoDeviceAccessRoutes } from './routes/demo-device-access.js';
import { registerDemoOnboardingRoutes } from './routes/demo-onboarding.js';
import { registerDemoOidcRoutes } from './routes/demo-oidc.js';
import { registerHealthRoutes } from './routes/health.js';
import { registerIntegrationRoutes } from './routes/integrations.js';
import { registerPolicyRoutes } from './routes/policy.js';
import { registerPqcEvidenceRoutes } from './routes/pqc-evidence.js';
import { registerRegistryRoutes } from './routes/registry.js';
import { registerTunnelRoutes } from './routes/tunnel.js';
import type { ControlPlaneStore } from './store/types.js';
import { expectedMigrationManifest } from './schema-compatibility.js';

export interface AppDependencies { config: AppConfig; store: ControlPlaneStore; audit: AuditService }

function handleError(error: FastifyError | DomainError, request: FastifyRequest, reply: FastifyReply) {
  if (error instanceof DomainError) {
    return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message, ...(error.details === undefined ? {} : { details: error.details }) } });
  }
  if (error.code === 'FST_ERR_CTP_INVALID_JSON_BODY') {
    return reply.code(400).send({ error: { code: 'INVALID_JSON', message: 'Request body must be valid JSON' } });
  }
  if (error.validation) return reply.code(400).send({ error: { code: 'VALIDATION_ERROR', message: 'Request validation failed', details: error.validation } });
  // Framework/parser errors must retain their HTTP semantics without echoing
  // attacker-controlled bodies or internal exception messages.
  if (error.statusCode && error.statusCode >= 400 && error.statusCode < 500) {
    const responses: Record<number, { code: string; message: string }> = {
      413: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds the allowed size' },
      415: { code: 'UNSUPPORTED_MEDIA_TYPE', message: 'Request content type is not supported' },
      429: { code: 'RATE_LIMITED', message: 'Too many requests; try again later' },
    };
    return reply.code(error.statusCode).send({
      error: responses[error.statusCode] ?? { code: 'BAD_REQUEST', message: 'Request could not be accepted' },
    });
  }
  const pgCode = typeof error.code === 'string' ? error.code : null;
  if (pgCode === '23505') return reply.code(409).send({ error: { code: 'CONFLICT', message: 'A resource with that unique value already exists' } });
  if (pgCode === '23503') return reply.code(409).send({ error: { code: 'REFERENCE_CONFLICT', message: 'A referenced resource does not exist or is still in use' } });
  if (pgCode === '23514' || pgCode === '22P02') return reply.code(422).send({ error: { code: 'INVALID_STATE', message: 'The requested state violates a data constraint' } });
  request.log.error({ err: error }, 'request failed');
  return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error' } });
}

export async function buildApp(deps: AppDependencies) {
  const app = Fastify({
    trustProxy: deps.config.trustProxy,
    bodyLimit: 1024 * 1024,
    ajv: { customOptions: { removeAdditional: false } },
    requestIdHeader: false,
    genReqId: (rawRequest) => {
      const supplied = rawRequest.headers['x-request-id'];
      return deps.config.trustProxy !== false && typeof supplied === 'string' && /^[a-fA-F0-9]{32}$/u.test(supplied)
        ? supplied.toLowerCase()
        : randomUUID().replaceAll('-', '');
    },
    logger: {
      level: deps.config.logLevel,
      redact: {
        paths: [
          'req.headers.authorization',
          'req.headers.cookie',
          'req.body.password',
          'req.body.mfa_code',
          'req.body.access_token',
          'req.body.id_token',
          'req.body.assertion',
          'req.headers.x-st-client-cert',
          'res.headers.set-cookie',
        ],
        censor: '[REDACTED]',
      },
    },
  });
  const registry = new Registry();
  collectDefaultMetrics({ register: registry, prefix: 'secure_transmission_' });
  const requestCounter = new Counter({
    name: 'secure_transmission_http_requests_total', help: 'HTTP responses by route, method, and status',
    labelNames: ['route', 'method', 'status'] as const, registers: [registry],
  });
  const requestDuration = new Histogram({
    name: 'secure_transmission_http_request_duration_seconds', help: 'HTTP request duration by route and method',
    labelNames: ['route', 'method'] as const, registers: [registry], buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
  });
  const starts = new WeakMap<FastifyRequest, bigint>();

  app.setErrorHandler(handleError);

  await app.register(cookie);
  await app.register(helmet, { contentSecurityPolicy: false, crossOriginResourcePolicy: { policy: 'same-site' } });
  await app.register(rateLimit, { global: true, max: 300, timeWindow: '1 minute', ban: 5 });

  app.addHook('onRequest', async (request) => {
    request.principal = null;
    starts.set(request, process.hrtime.bigint());
    if (deps.config.trustProxy === false) {
      const forwarded = ['forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip'];
      if (forwarded.some((header) => request.headers[header] !== undefined)) {
        throw new DomainError('UNTRUSTED_FORWARDED_HEADERS', 'Forwarded headers are not accepted on a direct connection', 400);
      }
    }
  });
  app.addHook('onResponse', async (request, reply) => {
    const route = request.routeOptions.url ?? 'unmatched';
    requestCounter.inc({ route, method: request.method, status: String(reply.statusCode) });
    const start = starts.get(request);
    if (start) requestDuration.observe({ route, method: request.method }, Number(process.hrtime.bigint() - start) / 1e9);
  });
  app.addHook('onSend', async (request, reply, payload) => {
    reply.header('cache-control', 'no-store');
    reply.header('x-request-id', request.id);
    return payload;
  });

  const guard = new AuthGuard(deps.store, deps.config);
  const deviceCertificateAuthority = deps.config.deviceCertificateAuthority
    ? createLocalDeviceCertificateAuthority(deps.config.deviceCertificateAuthority)
    : null;
  const expectedMigrations = await expectedMigrationManifest(deps.config.migrationsDir);
  await app.register(async (api) => {
    await registerHealthRoutes(api, deps.store, registry, guard, expectedMigrations);
    await registerAuthRoutes(api, { ...deps, guard });
    await registerDeviceCertificateRoutes(api, {
      store: deps.store,
      audit: deps.audit,
      certificateAuthority: deviceCertificateAuthority,
      bootstrapAuthorization:
        deps.config.deviceCertificateBootstrapAuthorization ?? null,
      mtlsProxy: deps.config.tunnelBroker ?? null,
      config: deps.config,
    });
    await registerDevicePostureRoutes(api, {
      store: deps.store,
      audit: deps.audit,
      guard,
      mtlsProxy: deps.config.tunnelBroker ?? null,
    });
    await registerRegistryRoutes(api, {
      store: deps.store,
      audit: deps.audit,
      guard,
      fieldEncryptionKey: deps.config.fieldEncryptionKey,
    });
    await registerPolicyRoutes(api, { config: deps.config, store: deps.store, audit: deps.audit, guard });
    await registerPqcEvidenceRoutes(api, deps.store);
    await registerDemoDeviceAccessRoutes(api, {
      store: deps.store,
      audit: deps.audit,
      guard,
      demoBootstrapEnabled: deps.config.demoBootstrapEnabled ?? false,
    });
    await registerDemoOnboardingRoutes(api, { ...deps, guard });
    await registerDemoOidcRoutes(api, { ...deps, guard });
    await registerTunnelRoutes(api, { ...deps, guard });
    await registerIntegrationRoutes(api, {
      config: deps.config,
      store: deps.store,
      audit: deps.audit,
      guard,
    });
    await registerArtifactRoutes(api, { ...deps, guard });
    await registerAuditRoutes(api, { audit: deps.audit, guard });
  }, { prefix: '/api/v1' });

  app.setNotFoundHandler((_request, reply) => reply.code(404).send({ error: { code: 'NOT_FOUND', message: 'Route not found' } }));
  app.addHook('onClose', async () => deps.store.close());
  return app;
}
