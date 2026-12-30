import type { FastifyInstance } from 'fastify';
import { pqcEvidencePublicSummary } from '../domain/pqc-capability-evidence.js';
import type { ControlPlaneStore } from '../store/types.js';

export async function registerPqcEvidenceRoutes(
  app: FastifyInstance,
  store: ControlPlaneStore,
): Promise<void> {
  app.get('/pqc-evidence/latest', async () => (
    pqcEvidencePublicSummary(await store.getLatestPqcCapabilityEvidence())
  ));
}
