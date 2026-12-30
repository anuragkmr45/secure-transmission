import Fastify from 'fastify';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerArtifactRoutes } from '../src/routes/artifacts.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type { AppConfig } from '../src/config.js';
import type { Application, Policy, Principal } from '../src/types.js';

const now = '2026-07-24T00:00:00.000Z';
const applicationId = '22222222-2222-4222-8222-222222222222';
const directories: string[] = [];

afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});
const principal: Principal = {
  auth_type: 'session',
  id: '33333333-3333-4333-8333-333333333333',
  subject: '33333333-3333-4333-8333-333333333333',
  roles: ['network_admin'],
  permissions: ['artifacts:generate', 'registry:read'],
};

const safeApplication: Application = {
  id: applicationId,
  name: 'ERP',
  fqdn: 'erp.campus.internal',
  business_owner: 'Finance',
  technical_owner: 'ERP',
  criticality: 'high',
  status: 'published',
  vip_address: '10.40.61.10',
  listener_protocol: 'tcp',
  listener_port: 443,
  backends: [{ name: 'erp01', host: '10.20.40.21', port: 8080, protocol: 'http' }],
  tls_mode: 'edge_tls',
  certificate_profile: 'server_tls',
  logging_profile: 'full',
  metadata: {},
  version: 4,
  created_at: now,
  updated_at: now,
};

const safePolicy: Policy = {
  id: '44444444-4444-4444-8444-444444444444',
  application_id: applicationId,
  name: 'allow-finance',
  description: '',
  effect: 'allow',
  priority: 100,
  enabled: true,
  principal_mode: 'SELECTED_GROUPS',
  allowed_identity_ids: [],
  allowed_user_groups: ['Finance'],
  allowed_device_ids: [],
  allowed_device_groups: ['Managed-Laptops'],
  allowed_source_zones: ['office_clients'],
  required_posture: 'compliant',
  require_mfa: true,
  session_ttl_seconds: 3600,
  conditions: {},
  version: 2,
  created_at: now,
  updated_at: now,
};

function signingConfig(): AppConfig['policySigning'] {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    keyId: 'test-artifact-signing-key',
  };
}

function v2ReleaseSigningConfig(): AppConfig['releaseArtifactSigning'] {
  const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-route-'));
  directories.push(directory);
  const providerPath = join(directory, 'release-ml-dsa65-provider.mjs');
  writeFileSync(providerPath, providerSource());
  return {
    format: 'v2',
    mlDsa65KeyId: 'release-ml-dsa-a',
    mlDsa65ProviderCommand: JSON.stringify([process.execPath, providerPath]),
  };
}

async function routeFixture(
  application: Application,
  policies: Policy[],
  releaseArtifactSigning: AppConfig['releaseArtifactSigning'] = { format: 'legacy' },
) {
  const app = Fastify({ logger: false });
  let createdArtifacts = 0;
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });
  const transaction = {
    lockApplications: async (ids: string[]) => ids.includes(application.id) ? [application] : [],
    listPoliciesForApplication: async (id: string) => id === application.id ? policies : [],
    nextArtifactGeneration: async () => 7,
    getGatewayPolicyEpoch: async () => 42,
    createArtifact: async (artifact: unknown) => {
      createdArtifacts += 1;
      return artifact;
    },
  } as unknown as ControlPlaneStore;
  const store = {
    getApplication: async (id: string) => id === application.id ? application : null,
    listArtifacts: async () => ({ items: [], next_cursor: null }),
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(
      _principal: Principal,
      _input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => operation(transaction),
  } as unknown as AuditService;
  const guard = {
    require: () => async (request: { principal: Principal | null }) => {
      request.principal = principal;
    },
  } as unknown as AuthGuard;
  await registerArtifactRoutes(app, {
    config: { policySigning: signingConfig(), releaseArtifactSigning } as AppConfig,
    store,
    audit,
    guard,
  });
  return {
    app,
    createdArtifacts: () => createdArtifacts,
  };
}

describe('artifact generation route safety', () => {
  it('signs the current gateway policy epoch into generated artifacts', async () => {
    const fixture = await routeFixture(safeApplication, [safePolicy]);
    const response = await fixture.app.inject({
      method: 'POST',
      url: `/applications/${applicationId}/artifacts`,
    });

    expect(response.statusCode).toBe(201);
    expect(response.json().content.artifact).toMatchObject({
      generation: 7,
      gateway_policy_epoch: 42,
      deployment_state: 'active',
    });
    expect(fixture.createdArtifacts()).toBe(1);
    await fixture.app.close();
  });

  it('issues a SignedEnvelopeV2 release artifact when V2 signing is configured', async () => {
    const fixture = await routeFixture(safeApplication, [safePolicy], v2ReleaseSigningConfig());
    const response = await fixture.app.inject({
      method: 'POST',
      url: `/applications/${applicationId}/artifacts`,
    });

    expect(response.statusCode).toBe(201);
    const body = response.json();
    expect(body.signature_algorithm).toBe('SignedEnvelopeV2');
    expect(body.signing_key_id).toBe('test-artifact-signing-key');
    const envelope = JSON.parse(body.signature);
    expect(envelope.context).toBe('release');
    expect(envelope.generation).toBe(7);
    expect(envelope.previousGeneration).toBe(6);
    expect(envelope.signatures.map((signature: { algorithm: string }) => signature.algorithm).sort())
      .toEqual(['Ed25519', 'ML-DSA-65']);
    expect(envelope.payload).toMatchObject({
      artifactKind: 'application_bundle',
      applicationId,
      gatewayPolicyEpoch: 42,
      deploymentState: 'active',
    });
    expect(fixture.createdArtifacts()).toBe(1);
    await fixture.app.close();
  });

  it('rejects unsafe deployable backend targets before creating a signed artifact', async () => {
    const fixture = await routeFixture({
      ...safeApplication,
      backends: [{ name: 'erp01', host: 'erp01.campus.internal', port: 8080, protocol: 'http' }],
    }, [safePolicy]);
    const response = await fixture.app.inject({
      method: 'POST',
      url: `/applications/${applicationId}/artifacts`,
    });

    expect(response.statusCode).toBe(422);
    expect(response.json().error.code).toBe('APPLICATION_FRONTEND_MANIFEST_INVALID');
    expect(response.json().error.message).toMatch(/backend targets with site-routable unicast IPv4 addresses/u);
    expect(fixture.createdArtifacts()).toBe(0);
    await fixture.app.close();
  });

  it('rejects unsafe allow policies before creating a signed artifact', async () => {
    const fixture = await routeFixture(safeApplication, [{
      ...safePolicy,
      allowed_source_zones: [],
    }]);
    const response = await fixture.app.inject({
      method: 'POST',
      url: `/applications/${applicationId}/artifacts`,
    });

    expect(response.statusCode).toBe(422);
    expect(response.json().error.code).toBe('UNSAFE_ALLOW_POLICY');
    expect(response.json().error.message).toMatch(/Allow policies must select at least one source zone/u);
    expect(fixture.createdArtifacts()).toBe(0);
    await fixture.app.close();
  });
});

function providerSource() {
  return `
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
const operation = process.argv[2];
const input = JSON.parse(readFileSync(0, 'utf8'));
if (input.protocol !== 'secure-transmission.ml-dsa65-provider.v1' || input.operation !== operation) process.exit(12);
const signature = createHash('sha256')
  .update('test-artifact-route-release-v2\\0')
  .update(input.context)
  .update('\\0')
  .update(input.keyId)
  .update('\\0')
  .update(String(input.generation))
  .update('\\0')
  .update(input.payloadDigestSha256)
  .update('\\0')
  .update(Buffer.from(input.signingMaterialBase64Url, 'base64url'))
  .digest('base64url');
if (operation === 'sign') {
  process.stdout.write(JSON.stringify({ signature }));
} else if (operation === 'verify') {
  process.stdout.write(JSON.stringify({ valid: input.signature === signature }));
} else {
  process.exit(13);
}
`;
}
