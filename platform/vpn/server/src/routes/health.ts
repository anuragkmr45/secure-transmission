import type { FastifyInstance } from 'fastify';
import type { Registry } from 'prom-client';
import type { ControlPlaneStore } from '../store/types.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { schemaCompatibility } from '../schema-compatibility.js';

export async function registerHealthRoutes(app: FastifyInstance, store: ControlPlaneStore, metrics: Registry, guard: AuthGuard, expectedMigrations: Record<string, string>): Promise<void> {
  app.get('/health/live', async () => ({ status: 'ok' as const }));
  app.get('/health/ready', async (_request, reply) => {
    try {
      if (!await store.ping()) return reply.code(503).send({ status: 'not_ready', checks: { database: 'failed', schema: 'unknown' } });
      const schema = await schemaCompatibility(store, expectedMigrations);
      if (!schema.compatible) return reply.code(503).send({ status: 'not_ready', checks: { database: 'ok', schema: 'mismatch' } });
      return { status: 'ready', checks: { database: 'ok', schema: 'ok' } };
    } catch {
      return reply.code(503).send({ status: 'not_ready', checks: { database: 'failed' } });
    }
  });
  app.get('/metrics', { preHandler: guard.require('metrics:read') }, async (_request, reply) => {
    reply.header('content-type', metrics.contentType);
    return metrics.metrics();
  });
}
