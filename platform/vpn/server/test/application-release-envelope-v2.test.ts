import { createHash, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256 } from '../src/audit/canonical.js';
import {
  generateApplicationBundleV2,
  verifyApplicationBundleV2,
  type ApplicationBundleReleasePayload,
} from '../src/domain/artifacts.js';
import {
  createSignedEnvelopeV2,
  type MlDsa65SignInput,
  type MlDsa65VerifyInput,
} from '../src/domain/signed-envelope-v2.js';
import type { Application, Policy } from '../src/types.js';

const applicationId = '33333333-3333-4333-8333-333333333333';
const artifactId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const issuedAt = '2026-07-24T00:00:00.000Z';
const validUntil = '2026-07-24T00:05:00.000Z';

function fixture() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const application: Application = {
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
    created_at: issuedAt,
    updated_at: issuedAt,
  };
  const policy: Policy = {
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
    created_at: issuedAt,
    updated_at: issuedAt,
  };
  const ed25519 = {
    keyId: 'release-ed25519-a',
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
  const verifier = {
    ed25519Keys: [{
      keyId: ed25519.keyId,
      publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    }],
    mlDsa65Provider,
    acceptedMlDsa65KeyIds: ['release-ml-dsa-a', 'release-ml-dsa-b'],
  };
  const bundle = generateApplicationBundleV2(application, [policy], {
    ed25519,
    mlDsa65: {
      keyId: 'release-ml-dsa-a',
      provider: mlDsa65Provider,
    },
    artifactId,
    generation: 7,
    previousGeneration: 6,
    gatewayPolicyEpoch: 42,
    issuedAt,
    validUntil,
  });
  return { application, bundle, ed25519, verifier };
}

describe('SignedEnvelopeV2 release artifacts', () => {
  it('creates and verifies a dual-signed application release artifact envelope', () => {
    const { bundle, verifier } = fixture();

    const verified = verifyApplicationBundleV2(bundle.envelope, verifier);

    expect(bundle.signature_algorithm).toBe('SignedEnvelopeV2');
    expect(verified.application_id).toBe(applicationId);
    expect(verified.generation).toBe(7);
    expect(verified.gateway_policy_epoch).toBe(42);
    expect(verified.deployment_state).toBe('active');
    expect(verified.sha256).toBe(bundle.sha256);
    expect(verified.envelope.context).toBe('release');
    expect(verified.envelope.previousGeneration).toBe(6);
  });

  it('rejects wrong-context, stale-generation, and tampered release envelopes', () => {
    const { bundle, verifier } = fixture();

    expect(() => verifyApplicationBundleV2({
      ...bundle.envelope,
      context: 'policy',
    }, verifier)).toThrow(/context mismatch/u);

    expect(() => verifyApplicationBundleV2(bundle.envelope, {
      ...verifier,
      minimumGenerationExclusive: 7,
    })).toThrow(/high-water/u);

    expect(() => verifyApplicationBundleV2({
      ...bundle.envelope,
      payload: {
        ...bundle.envelope.payload,
        applicationId: '44444444-4444-4444-8444-444444444444',
      },
    }, verifier)).toThrow(/payload digest mismatch/u);
  });

  it('rejects a validly dual-signed release envelope whose embedded bundle metadata drifts', () => {
    const { bundle, ed25519, verifier } = fixture();
    const driftedContent = JSON.parse(JSON.stringify(bundle.envelope.payload.content));
    driftedContent.artifact.gateway_policy_epoch = 41;
    const payload: ApplicationBundleReleasePayload = {
      ...bundle.envelope.payload,
      content: driftedContent,
      contentSha256: sha256(canonicalJson(driftedContent)),
    };
    const driftedEnvelope = createSignedEnvelopeV2({
      context: 'release',
      generation: 7,
      previousGeneration: 6,
      issuedAt,
      payload,
      ed25519,
      mlDsa65: {
        keyId: 'release-ml-dsa-a',
        provider: mlDsa65Provider,
      },
    });

    expect(() => verifyApplicationBundleV2(driftedEnvelope, verifier)).toThrow(/does not match/u);
  });
});

const mlDsa65Provider = {
  sign: (input: MlDsa65SignInput) => mlDsa65Digest(input),
  verify: (input: MlDsa65VerifyInput) => input.signature === mlDsa65Digest(input),
};

function mlDsa65Digest(input: Pick<MlDsa65SignInput, 'context' | 'keyId' | 'signingMaterial'>) {
  return createHash('sha256')
    .update('test-ml-dsa-65-release-envelope-v2\0')
    .update(input.context)
    .update('\0')
    .update(input.keyId)
    .update('\0')
    .update(input.signingMaterial)
    .digest('base64url');
}
