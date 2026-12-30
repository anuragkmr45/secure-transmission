import { AuditService } from '../audit/service.js';
import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { PostgresStore } from '../store/postgres.js';

function required(name: string): string {
  const index = process.argv.indexOf(`--${name}`);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  if (!value) throw new Error(`--${name} is required`);
  return value;
}

if (process.env.DEMO_BOOTSTRAP_ENABLED !== 'true') throw new Error('Demo device-state command is disabled');
const deviceId = required('device-id');
const target = required('status');
if (target !== 'active' && target !== 'quarantined') throw new Error('--status must be active or quarantined');

const config = loadConfig();
const store = new PostgresStore(createPool(config.database));
const audit = new AuditService(store, config.fieldEncryptionKey);

try {
  const current = await store.getDevice(deviceId);
  if (!current) throw new Error('Device was not found');
  const now = new Date().toISOString();
  const state = target === 'active'
    ? { status: 'active' as const, posture_state: 'compliant' as const, certificate_status: 'valid' as const, certificate_revoked_at: null }
    : { status: 'quarantined' as const, posture_state: 'unknown' as const, certificate_status: 'revoked' as const, certificate_revoked_at: now };
  const updated = await audit.mutate({
    actor_type: 'system', actor_id: 'demo-verification', action: `demo.device.${target}`,
    resource_type: 'device', resource_id: current.id, result: 'success',
    details: { previous_status: current.status, status: target, external_id: current.external_id },
  }, async (transaction) => {
    const result = await transaction.replaceDevice(current.id, {
      external_id: current.external_id,
      hostname: current.hostname,
      serial_number: current.serial_number,
      owner_identity_id: current.owner_identity_id,
      device_group: current.device_group,
      certificate_serial: current.certificate_serial,
      certificate_not_before: current.certificate_not_before,
      certificate_not_after: current.certificate_not_after,
      attributes: current.attributes,
      last_seen_at: current.last_seen_at,
      expected_version: current.version,
      ...state,
    });
    if (!result) throw new Error('Device changed while the demo transition was running');
    return result;
  });
  process.stdout.write(`${JSON.stringify({ id: updated.id, external_id: updated.external_id, status: updated.status, posture_state: updated.posture_state, certificate_status: updated.certificate_status })}\n`);
} finally {
  await store.close();
}
