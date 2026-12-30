import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { AuditService } from '../audit/service.js';
import { generateOpaqueToken, hashOpaqueToken, hashPassword } from '../auth/crypto.js';
import { decodeBase32, encryptMfaSecret, generateTotpSecret } from '../auth/mfa.js';
import { oneTimeTotpEnrollment } from '../auth/totp-enrollment.js';
import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { withBootstrapEnrollmentOutput } from '../domain/bootstrap-enrollment-output.js';
import { MAX_SERVICE_TOKEN_LIFETIME_DAYS } from '../domain/service-tokens.js';
import { normalizeCertificateThumbprintSha256 } from '../domain/tunnel-assertion.js';
import { PostgresStore } from '../store/postgres.js';

function parseArgs(values: string[]): { command: string; options: Map<string, string> } {
  const command = values[0] ?? '';
  const options = new Map<string, string>();
  for (let index = 1; index < values.length; index += 2) {
    const name = values[index]; const value = values[index + 1];
    if (!name?.startsWith('--') || !value) throw new Error(`Invalid argument near ${name ?? '<end>'}`);
    options.set(name.slice(2), value);
  }
  return { command, options };
}

function required(options: Map<string, string>, name: string): string {
  const value = options.get(name); if (!value) throw new Error(`--${name} is required`); return value;
}

const { command, options } = parseArgs(process.argv.slice(2));
const config = loadConfig();
const store = new PostgresStore(createPool(config.database));
const audit = new AuditService(store, config.fieldEncryptionKey);

try {
  if (command === 'admin') {
    const username = required(options, 'username');
    const displayName = required(options, 'display-name');
    const password = readFileSync(required(options, 'password-file'), 'utf8').replace(/[\r\n]+$/u, '');
    if (Buffer.byteLength(password) < 15) throw new Error('Admin password must contain at least 15 bytes');
    if (await store.findIdentityByUsername(username)) throw new Error(`Identity ${username} already exists; bootstrap is not repeatable`);
    const suppliedSecretPath = options.get('totp-secret-file');
    const mfaEnrollmentOutputFile = options.get('mfa-enrollment-output-file') ?? null;
    const allowStdoutMfaEnrollment = options.get('allow-stdout-mfa-enrollment') === 'true';
    if (!mfaEnrollmentOutputFile && !allowStdoutMfaEnrollment) {
      throw new Error('--mfa-enrollment-output-file is required unless --allow-stdout-mfa-enrollment true is supplied for a controlled demo capture');
    }
    if (mfaEnrollmentOutputFile && allowStdoutMfaEnrollment) {
      throw new Error('Use exactly one of --mfa-enrollment-output-file or --allow-stdout-mfa-enrollment true');
    }
    if (config.env === 'production' && allowStdoutMfaEnrollment) {
      throw new Error('Production air-gapped administrator bootstrap never writes MFA enrollment material to stdout');
    }
    const secret = suppliedSecretPath
      ? readFileSync(suppliedSecretPath, 'utf8').replace(/[\s=]+$/gu, '').toUpperCase()
      : generateTotpSecret();
    decodeBase32(secret);
    // Prepare potentially fallible QR/enrollment formatting before mutation.
    // File delivery below is durable before the audited transaction can commit.
    const mfaEnrollment = await oneTimeTotpEnrollment(secret, username);
    const createAdministrator = (writeEnrollment?: (record: unknown) => void) => audit.mutate({
      actor_type: 'system', actor_id: 'bootstrap-cli', action: 'identity.bootstrap_admin', resource_type: 'identity', result: 'success',
      details: { username },
    }, async (transaction) => {
      if (await transaction.hasAnyAdmin()) throw new Error('An administrator already exists; use the audited recovery workflow instead of bootstrap');
      const created = await transaction.createIdentity({
        username, display_name: displayName, kind: 'user', status: 'active', groups: ['Platform-Admins'], roles: ['admin'],
        attributes: {}, password_hash: await hashPassword(password),
      });
      await transaction.upsertIdentityMfa(created.id, encryptMfaSecret(secret, config.fieldEncryptionKey));
      if (!await transaction.confirmIdentityMfa(created.id, Math.floor(Date.now() / 1000 / 30) - 1)) {
        throw new Error('Unable to activate initial administrator MFA enrollment');
      }
      writeEnrollment?.({ id: created.id, username, mfa_enrollment: mfaEnrollment });
      return created;
    });
    const identity = mfaEnrollmentOutputFile
      ? await withBootstrapEnrollmentOutput(mfaEnrollmentOutputFile, createAdministrator)
      : await createAdministrator();
    const enrollmentOutput = `${JSON.stringify({
      id: identity.id,
      username,
      mfa_enrollment: mfaEnrollment,
    })}\n`;
    if (mfaEnrollmentOutputFile) {
      process.stdout.write(`${JSON.stringify({ id: identity.id, username, mfa_enrollment_written: true })}\n`);
    } else {
      process.stdout.write(enrollmentOutput);
    }
  } else if (command === 'gateway-token') {
    const name = required(options, 'name');
    const gatewayId = options.get('gateway-id') ?? null;
    const suppliedGatewayThumbprint = options.get('certificate-thumbprint-sha256') ?? null;
    if (gatewayId && !suppliedGatewayThumbprint) {
      throw new Error('--certificate-thumbprint-sha256 is required with --gateway-id');
    }
    if (!gatewayId && suppliedGatewayThumbprint) {
      throw new Error('--certificate-thumbprint-sha256 is valid only with --gateway-id');
    }
    const gatewayCertificateThumbprint = suppliedGatewayThumbprint
      ? normalizeCertificateThumbprintSha256(suppliedGatewayThumbprint)
      : null;
    const days = Number(required(options, 'expires-in-days'));
    if (!Number.isInteger(days) || days < 1 || days > MAX_SERVICE_TOKEN_LIFETIME_DAYS) {
      throw new Error(`--expires-in-days must be between 1 and ${MAX_SERVICE_TOKEN_LIFETIME_DAYS}`);
    }
    const token = generateOpaqueToken('st_service');
    const tokenPermissions = gatewayId
      ? ['tunnel:redeem', 'tunnel:heartbeat', 'tunnel:events', 'tunnel:policy', 'tunnel:terminate']
      : ['policy:decide'];
    const record = await audit.mutate({
      actor_type: 'system', actor_id: 'bootstrap-cli', action: 'service_token.bootstrap_gateway', resource_type: 'service_token', result: 'success',
      details: {
        name,
        gateway_id: gatewayId,
        permissions: tokenPermissions,
        expires_in_days: days,
        gateway_certificate_thumbprint_suffix: gatewayCertificateThumbprint?.slice(-12) ?? null,
      },
    }, (transaction) => transaction.createServiceToken({
      name, token_hash: hashOpaqueToken(token, config.sessionSecret), roles: [], permissions: tokenPermissions,
      gateway_id: gatewayId,
      mtls_certificate_thumbprint_sha256: gatewayCertificateThumbprint,
      expires_at: new Date(Date.now() + days * 86_400_000).toISOString(), created_by: null,
    }));
    const output = `${JSON.stringify({ id: record.id, name, token, expires_at: record.expires_at })}\n`;
    const outputFile = options.get('output-file');
    if (outputFile) writeFileSync(outputFile, output, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    else process.stdout.write(output);
  } else {
    throw new Error('Usage: bootstrap admin --username NAME --display-name NAME --password-file PATH [--totp-secret-file PATH] (--mfa-enrollment-output-file PATH | --allow-stdout-mfa-enrollment true) | bootstrap gateway-token --name NAME --expires-in-days DAYS [--gateway-id ID --certificate-thumbprint-sha256 HEX] [--output-file PATH]');
  }
} finally {
  await store.close();
}
