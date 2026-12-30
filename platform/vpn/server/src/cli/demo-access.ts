import { AuditService } from '../audit/service.js';
import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { validatePublishedApplicationManifest } from '../domain/application-manifest.js';
import { validatePolicyForWrite } from '../domain/policy.js';
import { PostgresStore } from '../store/postgres.js';

function option(name: string, fallback?: string): string {
  const index = process.argv.indexOf(`--${name}`);
  const value = index >= 0 ? process.argv[index + 1] : fallback;
  if (!value) throw new Error(`--${name} is required`);
  return value;
}

if (process.env.DEMO_BOOTSTRAP_ENABLED !== 'true') {
  throw new Error('Demo access bootstrap is disabled. Use only the dedicated demo Compose overlay.');
}

const identityUsername = option('identity-username', 'demo.admin');
const fqdn = option('fqdn', 'restricted-app.campus.internal').toLowerCase();
const vipAddress = option('vip-address', '10.80.0.10');
const backendHost = option('backend-host', '10.81.0.10');
const backendPort = Number(option('backend-port', '8444'));
if (!Number.isInteger(backendPort) || backendPort < 1 || backendPort > 65535) throw new Error('--backend-port must be a valid TCP port');

const config = loadConfig();
const store = new PostgresStore(createPool(config.database));
const audit = new AuditService(store, config.fieldEncryptionKey);

try {
  const identity = await store.findIdentityByUsername(identityUsername);
  if (!identity || identity.status !== 'active') throw new Error(`Active tunnel identity ${identityUsername} was not found`);
  const devices = await store.listDevices({ page: 1, page_size: 100 });
  const deviceIds = devices.items.map((device) => device.id).sort();
  if (!deviceIds.length) throw new Error('No registered devices exist; register LAN devices first');

  let application = await store.findApplicationByFqdn(fqdn);
  const applicationInput = {
    name: 'Restricted Secure Tunnel Demo',
    fqdn,
    business_owner: 'Demo Owner',
    technical_owner: 'Secure Transmission Demo',
    criticality: 'medium' as const,
    status: 'published' as const,
    vip_address: vipAddress,
    listener_protocol: 'tcp' as const,
    listener_port: 9443,
    backends: [{ name: 'demo-app', host: backendHost, port: backendPort, protocol: 'https' as const, health_check_path: '/' }],
    tls_mode: 'reencrypt' as const,
    certificate_profile: 'demo-mutual-tls-client-and-reencrypted-backend',
    logging_profile: 'full' as const,
    metadata: {
      purpose: 'Device grant and revocation demonstration over TLS 1.3 mutual authentication',
      source_zone: 'demo-tunnel',
      demo_only: true,
    },
  };
  validatePublishedApplicationManifest(applicationInput);
  if (!application) {
    application = await audit.mutate({
      actor_type: 'system', actor_id: 'demo-bootstrap', action: 'demo.application.create',
      resource_type: 'application', result: 'success', details: { fqdn },
    }, (transaction) => transaction.createApplication(applicationInput));
  } else {
    const current = application;
    application = await audit.mutate({
      actor_type: 'system', actor_id: 'demo-bootstrap', action: 'demo.application.configure',
      resource_type: 'application', resource_id: current.id, result: 'success', details: { fqdn, status: 'published' },
    }, async (transaction) => {
      const updated = await transaction.replaceApplication(current.id, { ...applicationInput, expected_version: current.version });
      if (!updated) throw new Error('Application changed while demo bootstrap was running');
      return updated;
    });
  }

  const policies = await store.listPoliciesForApplication(application.id);
  const existingPolicy = policies.find((policy) => policy.name === 'Demo tunnel registered-device allowlist');
  const policyInput = {
    application_id: application.id,
    name: 'Demo tunnel registered-device allowlist',
    description: 'Allows only active, compliant, certificate-matched registered devices through the TLS demo gateway.',
    effect: 'allow' as const,
    priority: 100,
    enabled: true,
    principal_mode: 'SELECTED_IDENTITIES' as const,
    allowed_identity_ids: [identity.id],
    allowed_user_groups: [],
    allowed_device_ids: deviceIds,
    allowed_device_groups: [],
    allowed_source_zones: ['demo-tunnel'],
    required_posture: 'compliant' as const,
    require_mfa: true,
    session_ttl_seconds: 300,
    conditions: {},
  };
  validatePolicyForWrite(policyInput);
  const policy = existingPolicy
    ? await audit.mutate({
        actor_type: 'system', actor_id: 'demo-bootstrap', action: 'demo.policy.configure',
        resource_type: 'policy', resource_id: existingPolicy.id, result: 'success',
        details: { application_id: application.id, exact_device_count: deviceIds.length },
      }, async (transaction) => {
        const updated = await transaction.replacePolicy(existingPolicy.id, { ...policyInput, expected_version: existingPolicy.version });
        if (!updated) throw new Error('Policy changed while demo bootstrap was running');
        return updated;
      })
    : await audit.mutate({
        actor_type: 'system', actor_id: 'demo-bootstrap', action: 'demo.policy.create',
        resource_type: 'policy', result: 'success',
        details: { application_id: application.id, exact_device_count: deviceIds.length },
      }, (transaction) => transaction.createPolicy(policyInput));

  process.stdout.write(`${JSON.stringify({
    identity: { id: identity.id, username: identity.username },
    application: { id: application.id, fqdn: application.fqdn, status: application.status },
    policy: {
      id: policy.id,
      enabled: policy.enabled,
      principal_mode: policy.principal_mode,
      allowed_device_ids: policy.allowed_device_ids,
      allowed_device_groups: policy.allowed_device_groups,
    },
    registered_devices: devices.items.map((device) => ({
      id: device.id,
      external_id: device.external_id,
      hostname: device.hostname,
      device_group: device.device_group,
      certificate_serial: device.certificate_serial,
      status: device.status,
    })),
  })}\n`);
} finally {
  await store.close();
}
