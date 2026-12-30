import type { FastifyInstance } from 'fastify';
import type { AuditService } from '../audit/service.js';
import type { AppConfig } from '../config.js';
import {
  DEFAULT_DEVICE_POSTURE_MAX_AGE_SECONDS,
  evaluateDevicePostureFreshness,
} from '../domain/device-posture-freshness.js';
import { evaluatePolicy, type PolicyDecision } from '../domain/policy.js';
import { externalApplicationRuntimeReadiness } from '../domain/external-application-runtime.js';
import { pqcEvidencePublicSummary } from '../domain/pqc-capability-evidence.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { PolicyDecisionBodySchema, type PolicyDecisionBody } from '../schemas.js';
import type { ControlPlaneStore } from '../store/types.js';
import type { JsonObject } from '../types.js';

interface Dependencies { config?: AppConfig; store: ControlPlaneStore; audit: AuditService; guard: AuthGuard }

export async function registerPolicyRoutes(app: FastifyInstance, deps: Dependencies): Promise<void> {
  app.post<{ Body: PolicyDecisionBody }>('/policy/decide', {
    preHandler: deps.guard.require('policy:decide'), schema: { body: PolicyDecisionBodySchema },
  }, async (request) => {
    const principal = request.principal!;
    const auditDetails: JsonObject = {
      identity_id: request.body.identity_id,
      device_id: request.body.device_id,
      application_fqdn: request.body.application_fqdn,
      source_zone: request.body.source_zone,
      certificate_serial: request.body.certificate_serial,
      tunnel_id: request.body.tunnel_id ?? null,
    };
    const snapshot = await deps.audit.snapshotForPrincipal(principal, {
      // `result` records whether evaluation/audit succeeded; the authorization
      // outcome is the signed detail field below and may be allow or deny.
      action: 'policy.decide', resource_type: 'application', result: 'success',
      source_ip: request.ip, request_id: request.id, details: auditDetails,
    }, async (transaction) => {
      const identity = await transaction.getIdentity(request.body.identity_id);
      const device = await transaction.getDevice(request.body.device_id);
      const application = await transaction.findApplicationByFqdn(request.body.application_fqdn);
      const policies = application ? await transaction.listPoliciesForApplication(application.id) : [];
      const externalRuntime = deps.config?.externalApplicationRuntime;
      const [credential, latestPosture, hexshieldSnapshot, hexdnsSnapshot] = await Promise.all([
        transaction.getDeviceTunnelCredential(request.body.device_id),
        transaction.getLatestDevicePostureReport(request.body.device_id),
        externalRuntime ? transaction.getIntegrationSnapshot('hexshield') : Promise.resolve(null),
        externalRuntime?.requireHexDns
          ? transaction.getIntegrationSnapshot('hexdns')
          : Promise.resolve(null),
      ]);
      const postureFreshness = evaluateDevicePostureFreshness(
        latestPosture,
        credential?.certificate_thumbprint_sha256 ?? '',
        Date.now(),
        deps.config?.tunnelBroker?.devicePostureMaxAgeSeconds
          ?? DEFAULT_DEVICE_POSTURE_MAX_AGE_SECONDS,
      );
      let decision: PolicyDecision = postureFreshness.fresh
        ? evaluatePolicy({
            identity, device, application, policies, source_zone: request.body.source_zone,
            posture_state: request.body.posture_state, certificate_serial: request.body.certificate_serial, mfa: request.body.mfa,
          })
        : {
            decision: 'deny',
            reason: `device_posture_${postureFreshness.reason}`,
            policy_id: null,
            session_ttl_seconds: null,
          };
      const runtimeReadiness = application
        ? externalApplicationRuntimeReadiness(
          application,
          externalRuntime,
          { hexshield: hexshieldSnapshot, hexdns: hexdnsSnapshot },
          Date.now(),
        )
        : null;
      if (decision.decision === 'allow' && runtimeReadiness && !runtimeReadiness.ready) {
        decision = {
          decision: 'deny',
          reason: `external_runtime_${runtimeReadiness.code.toLowerCase()}`,
          policy_id: null,
          session_ttl_seconds: null,
        };
      }
      const [gatewayPolicyEpoch, pqcCapabilityEvidence] = await Promise.all([
        transaction.getGatewayPolicyEpoch(),
        transaction.getLatestPqcCapabilityEvidence(),
      ]);
      Object.assign(auditDetails, {
        application_id: application?.id ?? null,
        identity_version: identity?.version ?? null,
        device_version: device?.version ?? null,
        application_version: application?.version ?? null,
        approved_deployment_generation: application?.approved_deployment_generation ?? null,
        deployment_change_id: application?.deployment_change_id ?? null,
        policy_versions: policies.map((policy) => ({ id: policy.id, version: policy.version })),
        gateway_policy_epoch: gatewayPolicyEpoch,
        identity_id: request.body.identity_id,
        device_id: request.body.device_id,
        application_fqdn: request.body.application_fqdn,
        decision: decision.decision,
        reason: decision.reason,
        device_posture_freshness: postureFreshness.reason,
        policy_id: decision.policy_id,
        external_runtime: runtimeReadiness?.code ?? 'not_evaluated',
        hexshield_generation: runtimeReadiness?.hexshieldGeneration ?? null,
        hexdns_generation: runtimeReadiness?.hexdnsGeneration ?? null,
      });
      return {
        identity,
        device,
        application,
        policies,
        decision,
        gatewayPolicyEpoch,
        pqcCapabilitySummary: pqcEvidencePublicSummary(pqcCapabilityEvidence),
      };
    });
    return {
      ...snapshot.decision,
      application_id: snapshot.application?.id ?? null,
      application_fqdn: request.body.application_fqdn,
      gateway_policy_epoch: snapshot.gatewayPolicyEpoch,
      pqc_capability_summary: snapshot.pqcCapabilitySummary,
      backend_pool: snapshot.decision.decision === 'allow'
        ? snapshot.application?.backends.map(({ name, host, port, protocol }) => ({ name, host, port, protocol })) ?? []
        : [],
    };
  });
}
