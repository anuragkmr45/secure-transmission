import { randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPool, type DatabasePool } from '../src/db.js';
import { runMigrations } from '../src/migrations.js';
import { PostgresStore } from '../src/store/postgres.js';

const databaseUrl = process.env.TEST_DATABASE_URL;
const describeWithDatabase = databaseUrl ? describe : describe.skip;

describeWithDatabase('PostgreSQL demo activation redemption', () => {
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

  async function activation(expiresAt: string) {
    const administrator = await store.createIdentity({
      username: `activation.admin.${randomUUID()}`,
      display_name: 'Activation Test Administrator',
      kind: 'user',
      status: 'active',
      groups: [],
      roles: ['admin'],
      attributes: {},
    });
    const now = new Date();
    const device = await store.createDevice({
      external_id: `activation-device-${randomUUID()}`,
      hostname: `activation-${randomUUID()}.test`,
      serial_number: null,
      owner_identity_id: null,
      device_group: 'demo-onboarding',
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
    const tokenHash = randomBytes(32).toString('hex');
    await store.createDemoDeviceActivationCode({
      device_id: device.id,
      token_hash: tokenHash,
      approved_source_ip: '192.168.50.20',
      expires_at: expiresAt,
      created_by: administrator.id,
    });
    return { administrator, device, tokenHash };
  }

  it('atomically binds source, expiration, and single redemption', async () => {
    const valid = await activation(new Date(Date.now() + 60_000).toISOString());
    const input = {
      activation_token_hash: valid.tokenHash,
      source_ip: '192.168.50.20',
      onboarding_token_hash: randomBytes(32).toString('hex'),
      onboarding_expires_at: new Date(Date.now() + 60_000).toISOString(),
    };
    await expect(store.redeemDemoDeviceActivationCode({ ...input, source_ip: '192.168.50.21' }))
      .resolves.toBeNull();
    await expect(store.redeemDemoDeviceActivationCode(input))
      .resolves.toMatchObject({ device_id: valid.device.id, source_ip: '192.168.50.20', state: 'activated' });
    await expect(store.redeemDemoDeviceActivationCode({ ...input, onboarding_token_hash: randomBytes(32).toString('hex') }))
      .resolves.toBeNull();

    const expired = await activation(new Date(Date.now() + 500).toISOString());
    await new Promise((resolve) => setTimeout(resolve, 600));
    await expect(store.redeemDemoDeviceActivationCode({
      ...input,
      activation_token_hash: expired.tokenHash,
      onboarding_token_hash: randomBytes(32).toString('hex'),
    })).resolves.toBeNull();
  });

  it('allows an explicit trusted-NAT redemption while retaining token, expiry, and replay controls', async () => {
    const valid = await activation(new Date(Date.now() + 60_000).toISOString());
    const input = {
      activation_token_hash: valid.tokenHash,
      source_ip: '10.83.0.1',
      trusted_nat_source: true,
      onboarding_token_hash: randomBytes(32).toString('hex'),
      onboarding_expires_at: new Date(Date.now() + 60_000).toISOString(),
    };
    await expect(store.redeemDemoDeviceActivationCode(input)).resolves.toMatchObject({
      device_id: valid.device.id,
      source_ip: '10.83.0.1',
      state: 'activated',
    });
    await expect(store.redeemDemoDeviceActivationCode({
      ...input,
      onboarding_token_hash: randomBytes(32).toString('hex'),
    })).resolves.toBeNull();
  });

  it('permits one client commissioning exchange only after the redeemed device completes MFA signup', async () => {
    const valid = await activation(new Date(Date.now() + 60_000).toISOString());
    const onboarding = await store.redeemDemoDeviceActivationCode({
      activation_token_hash: valid.tokenHash,
      source_ip: '192.168.50.20',
      onboarding_token_hash: randomBytes(32).toString('hex'),
      onboarding_expires_at: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(onboarding).not.toBeNull();
    await expect(store.redeemDemoClientCommissioning({
      activation_token_hash: valid.tokenHash,
      source_ip: '192.168.50.20',
    })).resolves.toBeNull();

    const identity = await store.createIdentity({
      username: `activation.user.${randomUUID()}`,
      display_name: 'Activation Test User',
      kind: 'user',
      status: 'active',
      groups: [],
      roles: [],
      attributes: {},
    });
    const pending = await store.updateDemoOnboardingSession(onboarding!.id, {
      expected_state: 'activated',
      state: 'signup_mfa_pending',
      identity_id: identity.id,
    });
    expect(pending?.state).toBe('signup_mfa_pending');
    const authenticated = await store.updateDemoOnboardingSession(onboarding!.id, {
      expected_state: 'signup_mfa_pending',
      state: 'authenticated',
      identity_id: identity.id,
    });
    expect(authenticated?.state).toBe('authenticated');

    await expect(store.redeemDemoClientCommissioning({
      activation_token_hash: valid.tokenHash,
      source_ip: '192.168.50.21',
    })).resolves.toBeNull();
    await expect(store.redeemDemoClientCommissioning({
      activation_token_hash: valid.tokenHash,
      source_ip: '192.168.50.20',
    })).resolves.toMatchObject({
      device_id: valid.device.id,
      identity_id: identity.id,
      state: 'completed',
    });
    await expect(store.redeemDemoClientCommissioning({
      activation_token_hash: valid.tokenHash,
      source_ip: '192.168.50.20',
    })).resolves.toBeNull();
    const stored = await store.getLatestDemoDeviceActivationCode(valid.device.id);
    expect(stored?.client_commissioning_redeemed_at).not.toBeNull();
  });

  it('permits a fresh activation and a second regular-user signup on the same approved device', async () => {
    const first = await activation(new Date(Date.now() + 60_000).toISOString());
    const firstOnboarding = await store.redeemDemoDeviceActivationCode({
      activation_token_hash: first.tokenHash,
      source_ip: '192.168.50.20',
      onboarding_token_hash: randomBytes(32).toString('hex'),
      onboarding_expires_at: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(firstOnboarding).not.toBeNull();

    const secondTokenHash = randomBytes(32).toString('hex');
    await store.createDemoDeviceActivationCode({
      device_id: first.device.id,
      token_hash: secondTokenHash,
      approved_source_ip: '192.168.50.20',
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      created_by: first.administrator.id,
    });
    const secondOnboarding = await store.redeemDemoDeviceActivationCode({
      activation_token_hash: secondTokenHash,
      source_ip: '192.168.50.20',
      onboarding_token_hash: randomBytes(32).toString('hex'),
      onboarding_expires_at: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(secondOnboarding).toMatchObject({ device_id: first.device.id, state: 'activated' });
    expect(secondOnboarding?.id).not.toBe(firstOnboarding?.id);

    const secondUser = await store.createIdentity({
      username: `activation.second-user.${randomUUID()}`,
      display_name: 'Second Activation Test User',
      kind: 'user',
      status: 'active',
      groups: [],
      roles: [],
      attributes: {},
    });
    const pending = await store.updateDemoOnboardingSession(secondOnboarding!.id, {
      expected_state: 'activated',
      state: 'signup_mfa_pending',
      identity_id: secondUser.id,
    });
    const authenticated = await store.updateDemoOnboardingSession(secondOnboarding!.id, {
      expected_state: 'signup_mfa_pending',
      state: 'authenticated',
      identity_id: secondUser.id,
    });
    expect(pending?.state).toBe('signup_mfa_pending');
    expect(authenticated).toMatchObject({
      device_id: first.device.id,
      identity_id: secondUser.id,
      state: 'authenticated',
    });
    const latest = await store.getLatestDemoDeviceActivationCode(first.device.id);
    expect(latest?.redeemed_at).not.toBeNull();
    expect(latest?.client_commissioning_redeemed_at).toBeNull();
  });

  it('persists exactly one replaceable generic Windows artifact without device or bearer material', async () => {
    const administrator = await store.createIdentity({
      username: `generic.package.admin.${randomUUID()}`,
      display_name: 'Generic Package Administrator',
      kind: 'user',
      status: 'active',
      groups: [],
      roles: ['admin'],
      attributes: {},
    });
    const first = await store.upsertDemoGenericClientPackage({
      filename: 'secure-transmission-client.msi',
      relative_path: 'releases/secure-transmission-client.msi',
      sha256: 'a'.repeat(64),
      size_bytes: 1024,
      registered_by: administrator.id,
    });
    expect(first).toMatchObject({
      filename: 'secure-transmission-client.msi',
      sha256: 'a'.repeat(64),
      size_bytes: 1024,
      registered_by: administrator.id,
    });

    const replaced = await store.upsertDemoGenericClientPackage({
      filename: 'secure-transmission-client.zip',
      relative_path: 'releases/secure-transmission-client.zip',
      sha256: 'b'.repeat(64),
      size_bytes: 2048,
      registered_by: administrator.id,
    });
    await expect(store.getDemoGenericClientPackage()).resolves.toEqual(replaced);
    expect(replaced).toMatchObject({ filename: 'secure-transmission-client.zip', sha256: 'b'.repeat(64), size_bytes: 2048 });
    const count = await pool.query('SELECT count(*)::integer AS count FROM demo_generic_client_package');
    expect(count.rows[0]?.count).toBe(1);

    await expect(store.upsertDemoGenericClientPackage({
      filename: 'client.exe',
      relative_path: 'releases/client.exe',
      sha256: 'c'.repeat(64),
      size_bytes: 4096,
      registered_by: administrator.id,
    })).rejects.toMatchObject({ code: '23514' });

    const stageOne = await activation(new Date(Date.now() + 60_000).toISOString());
    const credential = await store.createDeviceUninstallCredential({
      device_id: stageOne.device.id,
      verifier_format: 'pbkdf2-sha256.v1',
      verifier_iterations: 310_000,
      verifier_salt_base64url: 'A'.repeat(22),
      verifier_base64url: 'B'.repeat(43),
      generated_by: stageOne.administrator.id,
    });
    expect(credential).not.toBeNull();
    const bindingSha256 = 'e'.repeat(64);
    const release = await store.createDemoDeviceInstallationRelease({
      device_id: stageOne.device.id,
      expected_device_version: stageOne.device.version,
      binding_sha256: bindingSha256,
      uninstall_credential_version: credential!.version,
      bootstrap_expires_at: new Date(Date.now() + 60_000).toISOString(),
      generated_by: stageOne.administrator.id,
    });
    expect(release).not.toBeNull();
    const perDevice = await store.upsertDemoClientPackage({
      device_id: stageOne.device.id,
      release_id: release!.id,
      binding_sha256: bindingSha256,
      uninstall_credential_version: credential!.version,
      expected_device_version: stageOne.device.version,
      filename: 'secure-transmission-device-client.zip',
      relative_path: 'stage-one/secure-transmission-device-client.zip',
      sha256: 'd'.repeat(64),
      size_bytes: 8192,
      registered_by: stageOne.administrator.id,
    });
    await expect(store.getDemoClientPackage(stageOne.device.id)).resolves.toEqual(perDevice);
    expect(perDevice).toMatchObject({
      device_id: stageOne.device.id,
      release_id: release!.id,
      binding_sha256: bindingSha256,
      uninstall_credential_version: credential!.version,
      relative_path: 'stage-one/secure-transmission-device-client.zip',
      sha256: 'd'.repeat(64),
      size_bytes: 8192,
    });
  });
});
