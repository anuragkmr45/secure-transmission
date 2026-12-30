import { AuditService } from '../audit/service.js';
import { decryptMfaSecret, encryptMfaSecret, generateTotpSecret } from '../auth/mfa.js';
import { oneTimeTotpEnrollment } from '../auth/totp-enrollment.js';
import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { PostgresStore } from '../store/postgres.js';

function option(name: string): string | null {
  const index = process.argv.indexOf(`--${name}`);
  if (index < 0) return null;
  const value = process.argv[index + 1];
  if (!value || value.startsWith('--')) throw new Error(`--${name} requires a value`);
  return value;
}

const config = loadConfig();
if (config.env === 'production' || !config.demoBootstrapEnabled) {
  throw new Error('Demo administrator MFA enrollment export is disabled outside the dedicated demo environment');
}

const username = option('username');
if (!username) throw new Error('--username is required');
const repairUnreadable = option('repair-unreadable') === 'true';
const store = new PostgresStore(createPool(config.database));
const audit = new AuditService(store, config.fieldEncryptionKey);

try {
  const identity = await store.findIdentityByUsername(username);
  if (!identity || identity.kind !== 'user' || identity.status !== 'active' || !identity.roles.includes('admin')) {
    throw new Error(`Active demo administrator ${username} does not exist`);
  }

  const existingMfa = await store.getIdentityMfa(identity.id);
  let secret: string | null = null;
  if (existingMfa) {
    try {
      secret = decryptMfaSecret(existingMfa.encrypted_secret, config.fieldEncryptionKey);
    } catch {
      secret = null;
    }
  }

  let mfaRepaired = false;
  let mfaRotated = false;
  if (!secret) {
    if (!repairUnreadable) {
      throw new Error(`MFA enrollment for ${username} is missing or cannot be decrypted with the active field-encryption key`);
    }
    secret = generateTotpSecret();
    await audit.mutate({
      actor_type: 'system',
      actor_id: 'demo-mfa-recovery-cli',
      action: 'identity.demo_mfa.recover',
      resource_type: 'identity',
      resource_id: identity.id,
      result: 'success',
      details: { username, reason: existingMfa ? 'field_encryption_key_mismatch' : 'missing_mfa' },
    }, async (transaction) => {
      await transaction.upsertIdentityMfa(identity.id, encryptMfaSecret(secret!, config.fieldEncryptionKey));
      await transaction.confirmIdentityMfa(identity.id, Math.floor(Date.now() / 1_000 / 30) - 1);
      await transaction.clearLoginFailures(identity.id);
      await transaction.bumpIdentityAuthEpoch(identity.id);
      await transaction.revokeAllIdentitySessions(identity.id);
    });
    mfaRepaired = true;
    mfaRotated = true;
  } else if (!existingMfa?.confirmed_at) {
    await audit.mutate({
      actor_type: 'system',
      actor_id: 'demo-mfa-recovery-cli',
      action: 'identity.demo_mfa.confirm',
      resource_type: 'identity',
      resource_id: identity.id,
      result: 'success',
      details: { username },
    }, async (transaction) => {
      await transaction.confirmIdentityMfa(identity.id, Math.floor(Date.now() / 1_000 / 30) - 1);
      await transaction.bumpIdentityAuthEpoch(identity.id);
      await transaction.revokeAllIdentitySessions(identity.id);
    });
    mfaRepaired = true;
  }

  process.stdout.write(`${JSON.stringify({
    id: identity.id,
    username: identity.username,
    mfa_repaired: mfaRepaired,
    mfa_rotated: mfaRotated,
    mfa_enrollment: await oneTimeTotpEnrollment(secret, identity.username),
  })}\n`);
} finally {
  await store.close();
}
