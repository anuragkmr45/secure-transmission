import { randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPool, type DatabasePool } from '../src/db.js';
import { runMigrations } from '../src/migrations.js';
import { PostgresStore } from '../src/store/postgres.js';

const databaseUrl = process.env.TEST_DATABASE_URL;
const describeWithDatabase = databaseUrl ? describe : describe.skip;

describeWithDatabase('PostgreSQL immutable device certificate generations', () => {
  let pool: DatabasePool;
  let store: PostgresStore;

  beforeAll(async () => {
    pool = createPool({ connectionString: databaseUrl!, max: 4, ssl: false });
    await runMigrations(pool, join(process.cwd(), 'migrations'));
    store = new PostgresStore(pool);
  });

  afterAll(async () => {
    await pool?.end();
  });

  it('retains the replaced serial while advancing one active credential generation', async () => {
    const observedAt = new Date();
    const oldSerial = randomBytes(16).toString('hex');
    const newSerial = randomBytes(16).toString('hex');
    const oldThumbprint = randomBytes(32).toString('hex');
    const newThumbprint = randomBytes(32).toString('hex');
    const oldSpki = randomBytes(32).toString('hex');
    const newSpki = randomBytes(32).toString('hex');
    const notBefore = new Date(observedAt.getTime() - 60_000).toISOString();
    const notAfter = new Date(observedAt.getTime() + 86_400_000).toISOString();
    const device = await store.createDevice({
      external_id: `certificate-history-${randomUUID()}`,
      hostname: `certificate-history-${randomUUID()}.test`,
      serial_number: null,
      owner_identity_id: null,
      device_group: 'certificate-history',
      certificate_serial: oldSerial,
      certificate_status: 'valid',
      certificate_not_before: notBefore,
      certificate_not_after: notAfter,
      certificate_revoked_at: null,
      posture_state: 'compliant',
      status: 'active',
      attributes: {},
      last_seen_at: observedAt.toISOString(),
    });
    const oldCredential = await store.upsertDeviceTunnelCredential(device.id, {
      certificate_thumbprint_sha256: oldThumbprint,
      public_key_spki_sha256: oldSpki,
      status: 'active',
      not_before: notBefore,
      not_after: notAfter,
      revoked_at: null,
    });
    expect(oldCredential).not.toBeNull();
    await expect(store.recordDeviceCertificateGeneration(device.id, {
      certificate_serial: oldSerial,
      certificate_thumbprint_sha256: oldThumbprint,
      public_key_spki_sha256: oldSpki,
      status: 'active',
      not_before: notBefore,
      not_after: notAfter,
      revoked_at: null,
    })).resolves.toMatchObject({ status: 'active', certificate_serial: oldSerial });

    const replacedAt = new Date().toISOString();
    const rotated = await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-certificate-generation-test',
      action: 'device_certificate.test_rotate',
      resource_type: 'device',
      resource_id: device.id,
      result: 'success',
    }, 'certificate-generation-test-audit-key-at-least-32-bytes', async (transaction) => {
      const oldGeneration = await transaction.recordDeviceCertificateGeneration(device.id, {
        certificate_serial: oldSerial,
        certificate_thumbprint_sha256: oldThumbprint,
        public_key_spki_sha256: oldSpki,
        status: 'replaced',
        not_before: notBefore,
        not_after: notAfter,
        revoked_at: replacedAt,
      });
      const nextCredential = await transaction.upsertDeviceTunnelCredential(device.id, {
        certificate_thumbprint_sha256: newThumbprint,
        public_key_spki_sha256: newSpki,
        status: 'active',
        not_before: notBefore,
        not_after: notAfter,
        revoked_at: null,
        expected_version: oldCredential!.version,
      });
      const nextDevice = await transaction.replaceDevice(device.id, {
        external_id: device.external_id,
        hostname: device.hostname,
        serial_number: device.serial_number,
        owner_identity_id: device.owner_identity_id,
        device_group: device.device_group,
        certificate_serial: newSerial,
        certificate_status: 'valid',
        certificate_not_before: notBefore,
        certificate_not_after: notAfter,
        certificate_revoked_at: null,
        posture_state: device.posture_state,
        status: device.status,
        attributes: device.attributes,
        last_seen_at: device.last_seen_at,
        expected_version: device.version,
      });
      const nextGeneration = await transaction.recordDeviceCertificateGeneration(device.id, {
        certificate_serial: newSerial,
        certificate_thumbprint_sha256: newThumbprint,
        public_key_spki_sha256: newSpki,
        status: 'active',
        not_before: notBefore,
        not_after: notAfter,
        revoked_at: null,
      });
      return { oldGeneration, nextCredential, nextDevice, nextGeneration };
    });

    expect(rotated.oldGeneration).toMatchObject({ status: 'replaced', revoked_at: replacedAt });
    expect(rotated.nextCredential).toMatchObject({ certificate_thumbprint_sha256: newThumbprint });
    expect(rotated.nextDevice).toMatchObject({ certificate_serial: newSerial });
    expect(rotated.nextGeneration).toMatchObject({ status: 'active', certificate_serial: newSerial });

    const terminal = await store.listRevokedDeviceCertificateGenerations({ page: 1, page_size: 500 });
    expect(terminal.items).toContainEqual(expect.objectContaining({
      certificate_serial: oldSerial,
      device_id: device.id,
      status: 'replaced',
    }));
    await expect(store.recordDeviceCertificateGeneration(device.id, {
      certificate_serial: oldSerial,
      certificate_thumbprint_sha256: oldThumbprint,
      public_key_spki_sha256: oldSpki,
      status: 'revoked',
      not_before: notBefore,
      not_after: notAfter,
      revoked_at: new Date().toISOString(),
    })).resolves.toBeNull();
    await expect(pool.query(
      'DELETE FROM device_certificate_generations WHERE certificate_serial=$1',
      [oldSerial],
    )).rejects.toThrow(/cannot be removed/u);
  });
});
