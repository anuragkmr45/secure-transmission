import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import {
  createDeviceBootstrapAuthorization,
} from '../domain/device-bootstrap-authorization.js';
import { createRandomCertificateSerialNumber } from '../domain/certificate-serial.js';
import { PostgresStore } from '../store/postgres.js';

function option(name: string, fallback?: string): string {
  const index = process.argv.indexOf(`--${name}`);
  const value = index >= 0 ? process.argv[index + 1] : fallback;
  if (!value) throw new Error(`--${name} is required`);
  return value;
}

if (
  process.env.NODE_ENV !== 'development'
  || process.env.DEMO_BOOTSTRAP_ENABLED !== 'true'
) {
  throw new Error('Local Windows device commissioning is disabled');
}

const externalId = option('external-id', 'windows-local-validation-laptop');
const hostname = option(
  'hostname',
  'windows-local-validation.secure-transmission.local',
).toLowerCase();
const requestedLifetimeSeconds = Number(option('lifetime-seconds', '3600'));
if (
  !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u.test(externalId)
  || !/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])$/u.test(hostname)
) {
  throw new Error('Local Windows device identity is invalid');
}

const config = loadConfig();
const bootstrapConfiguration =
  config.deviceCertificateBootstrapAuthorization;
if (!bootstrapConfiguration) {
  throw new Error('Device bootstrap authorization is not commissioned');
}

const store = new PostgresStore(createPool(config.database));
try {
  const inventory = await store.listDevices({ page: 1, page_size: 100 });
  let device = inventory.items.find(
    (candidate) => candidate.external_id === externalId,
  );
  if (!device) {
    const now = new Date();
    device = await store.createDevice({
      external_id: externalId,
      hostname,
      serial_number: null,
      owner_identity_id: null,
      device_group: 'Local Windows Validation',
      certificate_serial: createRandomCertificateSerialNumber(),
      certificate_status: 'valid',
      certificate_not_before: new Date(now.getTime() - 60_000).toISOString(),
      certificate_not_after: new Date(
        now.getTime() + 86_400_000,
      ).toISOString(),
      certificate_revoked_at: null,
      posture_state: 'compliant',
      status: 'active',
      attributes: {
        local_validation: true,
        enrollment_state: 'pending',
      },
      last_seen_at: null,
    });
  } else if (
    device.hostname !== hostname
    || device.status !== 'active'
  ) {
    throw new Error('Existing local Windows device identity does not match');
  }

  const activeCredential = await store.getDeviceTunnelCredential(device.id);
  if (
    activeCredential?.status === 'active'
    && activeCredential.revoked_at === null
    && Date.parse(activeCredential.not_after) > Date.now()
  ) {
    throw new Error(
      'Local Windows device already has an active certificate credential',
    );
  }

  const token = createDeviceBootstrapAuthorization(
    bootstrapConfiguration,
    device.id,
    requestedLifetimeSeconds,
  );
  process.stdout.write(`${JSON.stringify({
    kind: 'secure-transmission.local-windows-device-bootstrap.v1',
    device_id: device.id,
    device_dns_name: device.hostname,
    bootstrap_authorization: token.authorization,
    expires_at: token.expiresAt,
  })}\n`);
} finally {
  await store.close();
}
