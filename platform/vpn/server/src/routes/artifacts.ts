import type { FastifyInstance } from 'fastify';
import { randomUUID } from 'node:crypto';
import type { AppConfig } from '../config.js';
import type { AuditService } from '../audit/service.js';
import { canonicalJson } from '../audit/canonical.js';
import {
  ARTIFACT_APPLY_WINDOW_SECONDS,
  generateApplicationBundle,
  generateApplicationBundleV2,
} from '../domain/artifacts.js';
import { commandMlDsa65Provider } from '../domain/ml-dsa65-command-provider.js';
import { DomainError } from '../errors.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { IdParamsSchema, PageQuerySchema, pageRequest, type IdParams, type PageQuery } from '../schemas.js';
import type { ControlPlaneStore } from '../store/types.js';
import type { JsonObject } from '../types.js';

interface Dependencies { config: AppConfig; store: ControlPlaneStore; audit: AuditService; guard: AuthGuard }

export async function registerArtifactRoutes(app: FastifyInstance, deps: Dependencies): Promise<void> {
  app.get('/artifacts/signing-key', { preHandler: deps.guard.require('registry:read') }, async () => {
    if (!deps.config.policySigning) throw new DomainError('SIGNING_UNAVAILABLE', 'Artifact signing is not configured', 503);
    if (deps.config.releaseArtifactSigning.format === 'v2') {
      return {
        algorithm: 'SignedEnvelopeV2',
        ed25519_key_id: deps.config.policySigning.keyId,
        ed25519_public_key_pem: deps.config.policySigning.publicKeyPem,
        ml_dsa65_key_id: deps.config.releaseArtifactSigning.mlDsa65KeyId,
      };
    }
    return { algorithm: 'Ed25519', key_id: deps.config.policySigning.keyId, public_key_pem: deps.config.policySigning.publicKeyPem };
  });

  app.get<{ Params: IdParams; Querystring: PageQuery }>('/applications/:id/artifacts', {
    preHandler: deps.guard.require('registry:read'), schema: { params: IdParamsSchema, querystring: PageQuerySchema },
  }, async (request) => {
    if (!await deps.store.getApplication(request.params.id)) throw new DomainError('NOT_FOUND', 'Application not found', 404);
    return deps.store.listArtifacts(request.params.id, pageRequest(request.query));
  });

  app.post<{ Params: IdParams }>('/applications/:id/artifacts', {
    preHandler: deps.guard.require('artifacts:generate'), schema: { params: IdParamsSchema },
  }, async (request, reply) => {
    if (!deps.config.policySigning) throw new DomainError('SIGNING_UNAVAILABLE', 'Artifact signing is not configured', 503);
    const principal = request.principal!;
    const auditDetails: JsonObject = {
      signing_key_id: deps.config.policySigning.keyId,
      signature_algorithm: deps.config.releaseArtifactSigning.format === 'v2' ? 'SignedEnvelopeV2' : 'Ed25519',
    };
    const artifact = await deps.audit.mutateForPrincipal(principal, {
      action: 'configuration_artifact.generate', resource_type: 'application', resource_id: request.params.id,
      result: 'success', source_ip: request.ip, request_id: request.id,
      details: auditDetails,
    }, async (transaction) => {
      const [application] = await transaction.lockApplications([request.params.id]);
      if (!application) throw new DomainError('NOT_FOUND', 'Application not found', 404);
      const policies = await transaction.listPoliciesForApplication(application.id);
      const artifactId = randomUUID();
      const generation = await transaction.nextArtifactGeneration();
      const gatewayPolicyEpoch = await transaction.getGatewayPolicyEpoch();
      const issuedAt = new Date();
      const validUntil = new Date(issuedAt.getTime() + ARTIFACT_APPLY_WINDOW_SECONDS * 1000);
      const bundle = deps.config.releaseArtifactSigning.format === 'v2'
        ? generateApplicationBundleV2(application, policies, {
          ed25519: {
            privateKeyPem: deps.config.policySigning!.privateKeyPem,
            keyId: deps.config.policySigning!.keyId,
          },
          mlDsa65: {
            keyId: deps.config.releaseArtifactSigning.mlDsa65KeyId,
            provider: commandMlDsa65Provider(deps.config.releaseArtifactSigning.mlDsa65ProviderCommand),
          },
          artifactId,
          generation,
          previousGeneration: generation > 1 ? generation - 1 : null,
          gatewayPolicyEpoch,
          issuedAt: issuedAt.toISOString(),
          validUntil: validUntil.toISOString(),
        })
        : generateApplicationBundle(application, policies, {
          privateKeyPem: deps.config.policySigning!.privateKeyPem,
          keyId: deps.config.policySigning!.keyId,
          artifactId,
          generation,
          gatewayPolicyEpoch,
          issuedAt: issuedAt.toISOString(),
          validUntil: validUntil.toISOString(),
        });
      auditDetails.sha256 = bundle.sha256;
      auditDetails.generation = generation;
      auditDetails.gateway_policy_epoch = gatewayPolicyEpoch;
      auditDetails.deployment_state = String((bundle.content.artifact as JsonObject).deployment_state);
      if (bundle.signature_algorithm === 'SignedEnvelopeV2') {
        auditDetails.ml_dsa65_key_id = deps.config.releaseArtifactSigning.format === 'v2'
          ? deps.config.releaseArtifactSigning.mlDsa65KeyId
          : '';
      }
      return transaction.createArtifact({
        id: artifactId,
        application_id: application.id,
        generation,
        content: bundle.content,
        sha256: bundle.sha256,
        signature: bundle.signature_algorithm === 'SignedEnvelopeV2'
          ? canonicalJson(bundle.envelope)
          : bundle.signature,
        signature_algorithm: bundle.signature_algorithm,
        signing_key_id: bundle.signing_key_id,
        generated_by_type: principal.auth_type === 'session' ? 'identity' : 'service',
        generated_by: principal.subject,
      });
    });
    return reply.code(201).send(artifact);
  });
}
