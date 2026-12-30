import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const [launcher, demoCompose, compose, demoMfaCli] = await Promise.all([
  readFile(new URL('../demo/demo-windows.ps1', import.meta.url), 'utf8'),
  readFile(new URL('../../compose.demo-access.yaml', import.meta.url), 'utf8'),
  readFile(new URL('../../compose.yaml', import.meta.url), 'utf8'),
  readFile(new URL('../../server/src/cli/demo-admin-mfa-enrollment.ts', import.meta.url), 'utf8'),
]);

test('management allowlist stays exact behind the fixed Docker Desktop edge gateway', () => {
  const edgeSubnet = /networks:[\s\S]*?edge:[\s\S]*?- subnet: (10\.83\.0\.0\/24)/u.exec(demoCompose)?.[1];
  assert.equal(edgeSubnet, '10.83.0.0/24');
  assert.match(demoCompose, /- subnet: 10\.83\.0\.0\/24\s+gateway: 10\.83\.0\.1/u);
  assert.match(demoCompose, /web:[\s\S]*?edge:\s+ipv4_address: 10\.83\.0\.10/u);
  for (const service of ['api-a', 'api-b']) {
    const nextService = service === 'api-a' ? 'api-b' : 'web';
    const block = new RegExp(`${service}:[\\s\\S]*?\\n  ${nextService}:`, 'u').exec(demoCompose)?.[0] ?? '';
    assert.match(block, /TRUST_PROXY: 10\.83\.0\.10\/32/u);
    assert.match(block, /DEMO_SHARED_NAT_SOURCE_IP: 10\.83\.0\.1/u);
  }
  assert.match(launcher, /\$demoPortalCidrs = "10\.83\.0\.1\/32,\$ManagementDeviceIp\/32"/u);
  assert.doesNotMatch(launcher, /\$demoPortalCidrs[^\r\n]*\$demoLanCidr/u);
  assert.doesNotMatch(launcher, /172\.16\.0\.0\/12/u);
});

test('public access and management dashboard use distinct TLS host ports', () => {
  assert.match(compose, /ADMIN_PORTAL_BASE_URL: \$\{ADMIN_PORTAL_BASE_URL:\?ADMIN_PORTAL_BASE_URL is required\}/u);
  assert.match(compose, /ADMIN_PORTAL_LISTEN_PORT: "8446"/u);
  assert.match(compose, /target: 8446[\s\S]*?published: \$\{ADMIN_PORTAL_PORT:-8446\}/u);
  assert.match(launcher, /ADMIN_PORTAL_BASE_URL=https:\/\/\$\{PublicFqdn\}:\$\{adminPortalPort\}/u);
  assert.match(launcher, /MANAGEMENT_DEVICE_IP=\$ManagementDeviceIp/u);
  assert.match(launcher, /Invoke-LocalDemoHostPreparation/u);
});

test('demo launcher trims whitespace from network parameters before validation', () => {
  for (const parameter of ['LanAddress', 'LanCidr', 'PublicFqdn']) {
    assert.match(launcher, new RegExp(`\\$${parameter} = \\$${parameter}\\.Trim\\(\\)`, 'u'));
  }
  assert.match(launcher, /\$ManagementDeviceIp =\s*\$ManagementDeviceIp\.Trim\(\)/u);
  assert.match(launcher, /\$explicitAddressDiffers = \$configuredAddress -and \$LanAddress -ne \$configuredAddress/u);
});

test('demo launcher repairs Docker-created secret directories and regenerates policy keys', () => {
  assert.match(launcher, /function Repair-DemoRequiredFilePath/u);
  assert.match(launcher, /Test-Path -LiteralPath \$Path -PathType Container/u);
  assert.match(launcher, /unexpected non-empty directory/u);
  assert.match(launcher, /Remove-Item -LiteralPath \$Path -Force/u);
  assert.match(launcher, /Generating missing demo policy-signing material/u);
  assert.match(launcher, /Test-DemoNonEmptyFile -Path \$_/u);
});

test('demo launcher preserves retained PostgreSQL data while synchronizing its role password', () => {
  assert.match(launcher, /function Sync-DemoDatabasePassword/u);
  assert.match(launcher, /pg_read_file\('\/run\/secrets\/postgres_password'\)/u);
  assert.match(launcher, /EXECUTE format\('ALTER ROLE %I PASSWORD %L', current_user, demo_password\)/u);
  assert.match(launcher, /'psql', '--username', \$databaseUser, '--dbname', 'postgres'/u);
  assert.match(launcher, /Sync-DemoDatabasePassword -ComposeArguments \$ComposeArguments/u);
  assert.doesNotMatch(launcher, /down[^\r\n]*-v/u);
});

test('demo launcher preserves existing stable secrets when one runtime file is missing', () => {
  assert.match(launcher, /\$newConfiguration = -not \(Test-Path \$EnvFile\)/u);
  assert.match(launcher, /Only the missing files.*existing database-bound secrets are preserved/su);
  assert.match(launcher, /foreach \(\$missingSecret in \$missingStableSecretMaterial\)/u);
  assert.match(launcher, /'postgres_password',[\s\S]*'session_secret',[\s\S]*'field_encryption_key'/u);
});

test('setup and start refresh a QR for the active demo administrator MFA seed', () => {
  assert.match(launcher, /function Sync-DemoAdminMfaQr/u);
  assert.match(launcher, /dist\/cli\/demo-admin-mfa-enrollment\.js/u);
  assert.match(launcher, /if \(\$Action -in @\('setup', 'start'\)\) \{\s+Sync-DemoAdminMfaQr/su);
  assert.match(launcher, /Current MFA enrollment QR saved to/u);
  assert.match(launcher, /This protected demo QR is refreshed on every setup\/start/u);

  assert.match(demoMfaCli, /config\.env === 'production' \|\| !config\.demoBootstrapEnabled/u);
  assert.match(demoMfaCli, /decryptMfaSecret\(existingMfa\.encrypted_secret, config\.fieldEncryptionKey\)/u);
  assert.match(demoMfaCli, /action: 'identity\.demo_mfa\.recover'/u);
  assert.match(demoMfaCli, /transaction\.clearLoginFailures\(identity\.id\)/u);
  assert.match(demoMfaCli, /transaction\.bumpIdentityAuthEpoch\(identity\.id\)/u);
  assert.match(demoMfaCli, /transaction\.revokeAllIdentitySessions\(identity\.id\)/u);
  assert.match(demoMfaCli, /mfa_rotated: mfaRotated/u);
});
