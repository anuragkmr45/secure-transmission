import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '../src/audit/canonical.js';
import { hashPassword, verifyPassword } from '../src/auth/crypto.js';
import { decryptMfaSecret, encryptMfaSecret, generateTotpSecret, totpCode, verifyTotpCode } from '../src/auth/mfa.js';
import { generateApplicationBundle, verifyApplicationBundle } from '../src/domain/artifacts.js';
import type { Application, Policy } from '../src/types.js';

describe('security primitives', () => {
  it('hashes passwords with scrypt and rejects a wrong password', async () => {
    const hash = await hashPassword('a strong fifteen character password');
    expect(hash).not.toContain('a strong');
    await expect(verifyPassword('a strong fifteen character password', hash)).resolves.toBe(true);
    await expect(verifyPassword('wrong password', hash)).resolves.toBe(false);
  });

  it('encrypts TOTP secrets and validates only the matching time step', () => {
    const secret = generateTotpSecret();
    const envelope = encryptMfaSecret(secret, 'field-key-with-at-least-thirty-two-bytes');
    expect(envelope).not.toContain(secret);
    expect(decryptMfaSecret(envelope, 'field-key-with-at-least-thirty-two-bytes')).toBe(secret);
    const time = new Date('2026-07-13T12:00:00.000Z');
    expect(verifyTotpCode(secret, totpCode(secret, time), time, 0)).toBe(Math.floor(time.getTime() / 30_000));
    expect(verifyTotpCode(secret, '000000', time, 0)).toBeNull();
  });

  it('canonicalizes object keys with locale-independent code-unit ordering', () => {
    expect(canonicalJson({ z: 1, A: 2, a: 3, 'ä': 4 })).toBe('{"A":2,"a":3,"z":1,"ä":4}');
  });

  it('signs generated application bundles and detects tampering', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const timestamp = '2026-07-13T12:00:00.000Z';
    const application: Application = {
      id: '33333333-3333-4333-8333-333333333333', name: 'ERP', fqdn: 'erp.campus.internal', business_owner: 'Finance', technical_owner: 'ERP',
      criticality: 'high', status: 'approved', vip_address: '10.40.61.10', listener_protocol: 'tcp', listener_port: 8443,
      backends: [{ name: 'erp01', host: '10.20.40.21', port: 8080, protocol: 'http' }],
      tls_mode: 'edge_tls', certificate_profile: 'server_tls', logging_profile: 'full', metadata: {}, version: 1, created_at: timestamp, updated_at: timestamp,
    };
    const policy: Policy = {
      id: '44444444-4444-4444-8444-444444444444', application_id: application.id, name: 'allow', description: '', effect: 'allow', priority: 100,
      enabled: true, principal_mode: 'SELECTED_GROUPS', allowed_identity_ids: [], allowed_user_groups: ['Finance'],
      allowed_device_ids: [], allowed_device_groups: ['Managed-Laptops'], allowed_source_zones: ['office_clients'],
      required_posture: 'compliant', require_mfa: true, session_ttl_seconds: 3600, conditions: {}, version: 1, created_at: timestamp, updated_at: timestamp,
    };
    const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const bundle = generateApplicationBundle(application, [policy], {
      privateKeyPem, keyId: 'test-key', artifactId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', generation: 7,
      gatewayPolicyEpoch: 42,
      issuedAt: '2026-07-13T12:00:00.000Z', validUntil: '2026-07-13T13:00:00.000Z',
    });
    expect(((bundle.content.firewall as any).rules as any[])[0].source_object).toBe('GRP-STC-PROXY-NODES');
    expect(bundle.content.artifact).toMatchObject({ generation: 7, signing_key_id: 'test-key', gateway_policy_epoch: 42, deployment_state: 'review' });
    expect(bundle.content.application).toMatchObject({ listener_protocol: 'tcp', listener_port: 8443 });
    expect(bundle.content.virtual_service).toMatchObject({ protocol: 'tcp', port: 8443 });
    expect(verifyApplicationBundle(bundle.content, bundle.signature, publicKeyPem)).toBe(true);
    expect(bundle.content.manifest_version).toBe(4);
    expect((bundle.content.policies as any[])[0]).toMatchObject({
      principal_mode: 'SELECTED_GROUPS',
      allowed_device_ids: [],
    });
    expect(verifyApplicationBundle({ ...bundle.content, manifest_version: 5 }, bundle.signature, publicKeyPem)).toBe(false);

    const disabled = generateApplicationBundle({ ...application, status: 'suspended' }, [policy], {
      privateKeyPem, keyId: 'test-key', artifactId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', generation: 8,
      gatewayPolicyEpoch: 43,
      issuedAt: '2026-07-13T12:01:00.000Z', validUntil: '2026-07-13T13:01:00.000Z',
    });
    expect(disabled.content.artifact).toMatchObject({ generation: 8, gateway_policy_epoch: 43, deployment_state: 'disabled' });
    expect(disabled.content.dns).toBeNull();
    expect((disabled.content.policies as unknown[]).length).toBe(0);
  });
});
