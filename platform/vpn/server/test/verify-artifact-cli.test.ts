import { createHash, createPrivateKey, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256 } from '../src/audit/canonical.js';
import { generateApplicationBundle, generateApplicationBundleV2 } from '../src/domain/artifacts.js';
import type { MlDsa65SignInput, MlDsa65VerifyInput } from '../src/domain/signed-envelope-v2.js';
import type { Application, Policy } from '../src/types.js';

const serverDirectory = fileURLToPath(new URL('../', import.meta.url));
const keyId = 'test-artifact-key';
const applicationId = '33333333-3333-4333-8333-333333333333';
const artifactId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const verifierProcessTimeoutMs = 30_000;
const verifierSingleRunTestTimeoutMs = 45_000;
const verifierReplayTestTimeoutMs = 60_000;

function fixture(directory: string, policyOverride: Partial<Policy> = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const now = Date.now();
  const timestamp = new Date(now).toISOString();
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
    created_at: timestamp,
    updated_at: timestamp,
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
    created_at: timestamp,
    updated_at: timestamp,
    ...policyOverride,
  };
  const bundle = generateApplicationBundle(application, [policy], {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    keyId,
    artifactId,
    generation: 7,
    gatewayPolicyEpoch: 42,
    issuedAt: new Date(now - 5_000).toISOString(),
    validUntil: new Date(now + 300_000).toISOString(),
  });
  const artifactPath = join(directory, 'artifact.json');
  const publicKeyPath = join(directory, 'artifact-public.pem');
  writeFileSync(artifactPath, JSON.stringify({
    id: artifactId,
    application_id: applicationId,
    generation: 7,
    ...bundle,
  }));
  writeFileSync(publicKeyPath, publicKey.export({ type: 'spki', format: 'pem' }).toString());
  return { artifactPath, publicKeyPath, privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() };
}

function v2Fixture(directory: string) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const timestamp = new Date(Date.now()).toISOString();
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
    created_at: timestamp,
    updated_at: timestamp,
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
    created_at: timestamp,
    updated_at: timestamp,
  };
  const signingKeyId = 'release-ed25519-a';
  const mlDsa65KeyId = 'release-ml-dsa-a';
  const issuedAt = new Date(Date.now() - 5_000).toISOString();
  const bundle = generateApplicationBundleV2(application, [policy], {
    ed25519: {
      keyId: signingKeyId,
      privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    },
    mlDsa65: {
      keyId: mlDsa65KeyId,
      provider: mlDsa65Provider,
    },
    artifactId,
    generation: 7,
    previousGeneration: 6,
    gatewayPolicyEpoch: 42,
    issuedAt,
    validUntil: new Date(Date.now() + 300_000).toISOString(),
  });
  const artifactPath = join(directory, 'artifact-v2.json');
  const publicKeyPath = join(directory, 'artifact-v2-public.pem');
  const providerPath = join(directory, 'release-ml-dsa65-provider.mjs');
  writeFileSync(artifactPath, JSON.stringify({
    id: artifactId,
    application_id: applicationId,
    generation: 7,
    content: bundle.content,
    sha256: bundle.sha256,
    signature: canonicalJson(bundle.envelope),
    signature_algorithm: bundle.signature_algorithm,
    signing_key_id: bundle.signing_key_id,
  }));
  writeFileSync(publicKeyPath, publicKey.export({ type: 'spki', format: 'pem' }).toString());
  writeFileSync(providerPath, providerSource());
  return {
    artifactPath,
    publicKeyPath,
    signingKeyId,
    mlDsa65KeyId,
    providerCommand: JSON.stringify([process.execPath, providerPath]),
  };
}

function forgeSignedArtifact(artifactPath: string, privateKeyPem: string, mutate: (artifact: any) => void) {
  const artifact = JSON.parse(readFileSync(artifactPath, 'utf8'));
  mutate(artifact);
  const canonical = canonicalJson(artifact.content);
  artifact.sha256 = sha256(canonical);
  artifact.signature = sign(null, Buffer.from(canonical), createPrivateKey(privateKeyPem)).toString('base64url');
  writeFileSync(artifactPath, JSON.stringify(artifact));
}

function forgeJsonArtifact(artifactPath: string, mutate: (artifact: any) => void) {
  const artifact = JSON.parse(readFileSync(artifactPath, 'utf8'));
  mutate(artifact);
  writeFileSync(artifactPath, JSON.stringify(artifact));
}

function verifyArtifact(arguments_: string[]) {
  return spawnSync(process.execPath, [
    '--import',
    'tsx',
    'src/cli/verify-artifact.ts',
    ...arguments_,
  ], {
    cwd: serverDirectory,
    encoding: 'utf8',
    timeout: verifierProcessTimeoutMs,
  });
}

describe('artifact verifier CLI safeguards', () => {
  it('accepts a SignedEnvelopeV2 release artifact in GA mode and preserves replay high-water', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-v2-ga-'));
    try {
      const fixture = v2Fixture(directory);
      const statePath = join(directory, 'verification-state.json');

      const result = verifyArtifact([
        '--artifact', fixture.artifactPath,
        '--public-key', fixture.publicKeyPath,
        '--expected-key-id', fixture.signingKeyId,
        '--accepted-ml-dsa65-key-id', fixture.mlDsa65KeyId,
        '--ml-dsa65-provider-command', fixture.providerCommand,
        '--acceptance-mode', 'ga',
        '--state-file', statePath,
      ]);

      expect(result.status).toBe(0);
      const output = JSON.parse(result.stdout);
      expect(output.signature_algorithm).toBe('SignedEnvelopeV2');
      expect(output.generation).toBe(7);
      expect(output.gateway_policy_epoch).toBe(42);
      expect(output.state_updated).toBe(true);

      const replay = verifyArtifact([
        '--artifact', fixture.artifactPath,
        '--public-key', fixture.publicKeyPath,
        '--expected-key-id', fixture.signingKeyId,
        '--accepted-ml-dsa65-key-id', fixture.mlDsa65KeyId,
        '--ml-dsa65-provider-command', fixture.providerCommand,
        '--acceptance-mode', 'ga',
        '--state-file', statePath,
      ]);

      expect(replay.status).toBe(1);
      expect(replay.stderr).toContain('Artifact replay or downgrade detected');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }, verifierReplayTestTimeoutMs);

  it('rejects legacy Ed25519 artifacts in GA mode', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-ga-legacy-'));
    try {
      const { artifactPath, publicKeyPath } = fixture(directory);

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--acceptance-mode', 'ga',
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Production GA requires SignedEnvelopeV2 release artifacts');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects SignedEnvelopeV2 release artifacts whose unsigned wrapper drifts from the envelope', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-v2-drift-'));
    try {
      const fixture = v2Fixture(directory);
      forgeJsonArtifact(fixture.artifactPath, (artifact) => {
        artifact.sha256 = '00'.repeat(32);
      });

      const result = verifyArtifact([
        '--artifact', fixture.artifactPath,
        '--public-key', fixture.publicKeyPath,
        '--expected-key-id', fixture.signingKeyId,
        '--accepted-ml-dsa65-key-id', fixture.mlDsa65KeyId,
        '--ml-dsa65-provider-command', fixture.providerCommand,
        '--acceptance-mode', 'ga',
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Unsigned artifact wrapper does not match the SignedEnvelopeV2 release payload');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }, verifierSingleRunTestTimeoutMs);

  it('does not remove a pre-existing lock when exclusive acquisition fails', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-lock-'));
    try {
      const { artifactPath, publicKeyPath } = fixture(directory);
      const statePath = join(directory, 'verification-state.json');
      const lockPath = `${statePath}.lock`;
      const sentinel = 'owned-by-another-verifier\n';
      writeFileSync(lockPath, sentinel, { flag: 'wx' });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--state-file', statePath,
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('EEXIST');
      expect(existsSync(lockPath)).toBe(true);
      expect(readFileSync(lockPath, 'utf8')).toBe(sentinel);
      expect(existsSync(statePath)).toBe(false);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a verification-time override outside check-only mode', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-time-'));
    try {
      const { artifactPath, publicKeyPath } = fixture(directory);
      const statePath = join(directory, 'verification-state.json');

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--state-file', statePath,
        '--verification-time', new Date().toISOString(),
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('--verification-time is permitted only with --check-only');
      expect(existsSync(statePath)).toBe(false);
      expect(existsSync(`${statePath}.lock`)).toBe(false);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 policy with incoherent principal selectors', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-policy-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        artifact.content.policies[0].principal_mode = 'ANY_AUTHENTICATED_ON_DEVICE';
        artifact.content.policies[0].allowed_user_groups = ['Finance'];
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Signed policy principal selectors are incoherent');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 policy with malformed time conditions', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-policy-conditions-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        artifact.content.policies[0].conditions.not_before = 'not-a-timestamp';
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Policy time conditions must be well-formed finite instants');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 artifact that omits enabled policy content', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-policy-missing-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        artifact.content.policies = [];
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Signed policy content does not match enabled revision set');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 artifact that includes disabled policy content', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-policy-disabled-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        artifact.content.artifact.policy_revision_set[0].enabled = false;
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Signed policy content does not match enabled revision set');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 artifact without a signed gateway policy epoch', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-policy-epoch-missing-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        delete artifact.content.artifact.gateway_policy_epoch;
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Signed gateway policy epoch is stale or invalid');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 artifact below the required gateway policy epoch', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-policy-epoch-stale-'));
    try {
      const { artifactPath, publicKeyPath } = fixture(directory);

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--minimum-gateway-policy-epoch', '43',
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Signed gateway policy epoch is stale or invalid');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('refuses to sign unsafe deployable application manifests or unsafe allow policies', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-generate-'));
    try {
      const { privateKey } = generateKeyPairSync('ed25519');
      const timestamp = new Date().toISOString();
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
        created_at: timestamp,
        updated_at: timestamp,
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
        created_at: timestamp,
        updated_at: timestamp,
      };
      const signing = {
        privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        keyId,
        artifactId,
        generation: 7,
        gatewayPolicyEpoch: 42,
        issuedAt: new Date(Date.now() - 5_000).toISOString(),
        validUntil: new Date(Date.now() + 300_000).toISOString(),
      };

      expect(() => generateApplicationBundle({
        ...application,
        backends: [{ name: 'erp01', host: 'erp01.campus.internal', port: 8080, protocol: 'http' }],
      }, [policy], signing)).toThrow(/site-routable unicast IPv4 addresses/u);
      expect(() => generateApplicationBundle(application, [{
        ...policy,
        allowed_source_zones: [],
      }], signing)).toThrow(/Allow policies must select at least one source zone/u);
      expect(() => generateApplicationBundle(application, [{
        ...policy,
        conditions: { not_before: 'not-a-timestamp' },
      }], signing)).toThrow(/Policy time conditions must be well-formed finite instants/u);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 artifact with unsafe backend members', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-backend-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        artifact.content.backend_pool.members[0].host = 'erp01.campus.internal';
        artifact.content.firewall.rules[0].destination = 'erp01.campus.internal';
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('backend targets with site-routable unicast IPv4 addresses');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 artifact whose DNS record drifts from the application manifest', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-dns-drift-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        artifact.content.dns.value = '10.40.61.99';
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Signed deployable configuration does not match a complete application frontend manifest');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 artifact whose certificate request drifts from the application manifest', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-cert-drift-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        artifact.content.certificate_request.subject_alt_names = ['evil.campus.internal'];
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Signed deployable configuration does not match a complete application frontend manifest');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 artifact whose virtual service drifts from the application manifest', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-virtual-service-drift-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        artifact.content.virtual_service.fqdn = 'evil.campus.internal';
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Signed deployable configuration does not match a complete application frontend manifest');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a validly signed version-4 artifact whose firewall rules drift from the backend pool', () => {
    const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-artifact-firewall-drift-'));
    try {
      const { artifactPath, publicKeyPath, privateKeyPem } = fixture(directory);
      forgeSignedArtifact(artifactPath, privateKeyPem, (artifact) => {
        artifact.content.firewall.rules[0].destination = '10.20.40.99';
      });

      const result = verifyArtifact([
        '--artifact', artifactPath,
        '--public-key', publicKeyPath,
        '--expected-key-id', keyId,
        '--check-only',
      ]);

      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Signed firewall rules do not match the signed backend pool');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});

const mlDsa65Provider = {
  sign: (input: MlDsa65SignInput) => mlDsa65Digest(input),
  verify: (input: MlDsa65VerifyInput) => input.signature === mlDsa65Digest(input),
};

function mlDsa65Digest(input: Pick<MlDsa65SignInput, 'context' | 'keyId' | 'signingMaterial' | 'payloadDigestSha256' | 'generation'>) {
  return createHash('sha256')
    .update('test-verify-artifact-cli-release-v2\0')
    .update(input.context)
    .update('\0')
    .update(input.keyId)
    .update('\0')
    .update(String(input.generation))
    .update('\0')
    .update(input.payloadDigestSha256)
    .update('\0')
    .update(input.signingMaterial)
    .digest('base64url');
}

function providerSource() {
  return `
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
const operation = process.argv[2];
const input = JSON.parse(readFileSync(0, 'utf8'));
if (input.protocol !== 'secure-transmission.ml-dsa65-provider.v1' || input.operation !== operation) process.exit(12);
const signature = createHash('sha256')
  .update('test-verify-artifact-cli-release-v2\\0')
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
if (operation === 'verify') {
  process.stdout.write(JSON.stringify({ valid: input.signature === signature }));
} else {
  process.exit(13);
}
`;
}
