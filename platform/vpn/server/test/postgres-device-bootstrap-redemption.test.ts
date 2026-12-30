import { randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPool, type DatabasePool } from '../src/db.js';
import { runMigrations } from '../src/migrations.js';
import { PostgresStore } from '../src/store/postgres.js';
import type { ConsumeDeviceBootstrapAuthorizationInput } from '../src/store/types.js';

const databaseUrl = process.env.TEST_DATABASE_URL;
const describeWithDatabase = databaseUrl ? describe : describe.skip;

describeWithDatabase('PostgreSQL one-time device bootstrap authorization', () => {
  let pool: DatabasePool;
  let store: PostgresStore;

  beforeAll(async () => {
    pool = createPool({ connectionString: databaseUrl!, max: 6, ssl: false });
    await runMigrations(pool, join(process.cwd(), 'migrations'));
    store = new PostgresStore(pool);
  });

  afterAll(async () => {
    await pool?.end();
  });

  async function createDevice() {
    const now = new Date();
    return store.createDevice({
      external_id: `bootstrap-${randomUUID()}`,
      hostname: `bootstrap-${randomUUID()}.test`,
      serial_number: null,
      owner_identity_id: null,
      device_group: 'bootstrap-regression',
      certificate_serial: randomBytes(16).toString('hex'),
      certificate_status: 'valid',
      certificate_not_before: new Date(now.getTime() - 60_000).toISOString(),
      certificate_not_after: new Date(now.getTime() + 86_400_000).toISOString(),
      certificate_revoked_at: null,
      posture_state: 'compliant',
      status: 'active',
      attributes: {},
      last_seen_at: null,
    });
  }

  function redemption(deviceId: string, authorizationHash = randomBytes(32).toString('hex')): ConsumeDeviceBootstrapAuthorizationInput {
    const issuedAt = new Date(Date.now() - 1_000);
    return {
      authorization_hash: authorizationHash,
      device_id: deviceId,
      issued_at: issuedAt.toISOString(),
      expires_at: new Date(issuedAt.getTime() + 300_000).toISOString(),
    };
  }

  async function consume(input: ConsumeDeviceBootstrapAuthorizationInput, commit = true): Promise<boolean> {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const result = await new PostgresStore(pool, client).consumeDeviceBootstrapAuthorization(input);
      await client.query(commit ? 'COMMIT' : 'ROLLBACK');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  it('requires a transaction and rolls consumption back with failed enrollment work', async () => {
    const device = await createDevice();
    const input = redemption(device.id);
    await expect(store.consumeDeviceBootstrapAuthorization(input))
      .rejects.toThrow(/active transaction/u);

    await expect(consume(input, false)).resolves.toBe(true);
    await expect(consume(input)).resolves.toBe(true);
    await expect(consume(input)).resolves.toBe(false);
  });

  it('permits only one durable bootstrap redemption per device across tokens and concurrent transactions', async () => {
    const device = await createDevice();
    const first = redemption(device.id);
    const second = redemption(device.id);
    const results = await Promise.all([consume(first), consume(second)]);
    expect(results.sort()).toEqual([false, true]);

    await expect(consume(first)).resolves.toBe(false);
    await expect(consume(second)).resolves.toBe(false);
    const persisted = await pool.query(
      `SELECT authorization_hash,device_id,issued_at,expires_at,consumed_at
       FROM device_bootstrap_authorization_redemptions WHERE device_id=$1`,
      [device.id],
    );
    expect(persisted.rowCount).toBe(1);
    expect(persisted.rows[0]).toMatchObject({ device_id: device.id });
    expect(persisted.rows[0].authorization_hash).toMatch(/^[a-f0-9]{64}$/u);
  });

  it('does not consume expired material', async () => {
    const device = await createDevice();
    const issuedAt = new Date(Date.now() - 120_000);
    const expired: ConsumeDeviceBootstrapAuthorizationInput = {
      authorization_hash: randomBytes(32).toString('hex'),
      device_id: device.id,
      issued_at: issuedAt.toISOString(),
      expires_at: new Date(issuedAt.getTime() + 60_000).toISOString(),
    };
    await expect(consume(expired)).resolves.toBe(false);
    const count = await pool.query(
      'SELECT count(*)::integer AS count FROM device_bootstrap_authorization_redemptions WHERE device_id=$1',
      [device.id],
    );
    expect(count.rows[0].count).toBe(0);
  });
});
