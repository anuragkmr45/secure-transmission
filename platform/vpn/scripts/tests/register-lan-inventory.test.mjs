import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { loadRegistrationInputs } from '../lib/register-lan-inventory-inputs.mjs';

function withTemporaryDirectory(run) {
  const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-inventory-'));
  try {
    return run(directory);
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
}

test('loads registration secrets and inventory from files without command-line values', () => {
  withTemporaryDirectory((directory) => {
    const passwordFile = join(directory, 'password');
    const totpFile = join(directory, 'totp');
    const devicesFile = join(directory, 'devices.json');
    writeFileSync(passwordFile, 'correct horse battery staple\r\n');
    writeFileSync(totpFile, 'JBSWY3DPEHPK3PXP\n');
    writeFileSync(devicesFile, '[{"ip":"192.0.2.10","mac":"02:00:00:00:00:10"}]\n');

    assert.deepEqual(loadRegistrationInputs({
      SECURE_TRANSMISSION_BASE_URL: 'https://192.0.2.1:8443',
      SECURE_TRANSMISSION_ADMIN_USERNAME: 'demo.admin',
      SECURE_TRANSMISSION_ADMIN_PASSWORD_FILE: passwordFile,
      SECURE_TRANSMISSION_TOTP_SECRET_FILE: totpFile,
      SECURE_TRANSMISSION_LAN_DEVICES_FILE: devicesFile,
    }), {
      baseUrl: 'https://192.0.2.1:8443',
      publicOrigin: 'https://192.0.2.1:8443',
      username: 'demo.admin',
      password: 'correct horse battery staple',
      totpSecret: 'JBSWY3DPEHPK3PXP',
      mfaCode: undefined,
      devicesJson: '[{"ip":"192.0.2.10","mac":"02:00:00:00:00:10"}]',
    });
  });
});

test('allows an internal API URL while retaining the commissioned public origin', () => {
  const inputs = loadRegistrationInputs({
    SECURE_TRANSMISSION_BASE_URL: 'http://api-a:3000',
    SECURE_TRANSMISSION_PUBLIC_ORIGIN: 'https://192.0.2.1:8443',
    SECURE_TRANSMISSION_ADMIN_PASSWORD: 'correct horse battery staple',
    SECURE_TRANSMISSION_TOTP_SECRET: 'JBSWY3DPEHPK3PXP',
    SECURE_TRANSMISSION_LAN_DEVICES: '[{"ip":"192.0.2.10","mac":"02:00:00:00:00:10"}]',
  });
  assert.equal(inputs.publicOrigin, 'https://192.0.2.1:8443');
  assert.equal(inputs.mfaCode, undefined);
  assert.equal(inputs.totpSecret, 'JBSWY3DPEHPK3PXP');
});

test('loads a current MFA code from file for administrator-driven device registration', () => {
  withTemporaryDirectory((directory) => {
    const passwordFile = join(directory, 'password');
    const mfaCodeFile = join(directory, 'mfa-code');
    writeFileSync(passwordFile, 'correct horse battery staple');
    writeFileSync(mfaCodeFile, '123456\n');

    const inputs = loadRegistrationInputs({
      SECURE_TRANSMISSION_ADMIN_PASSWORD_FILE: passwordFile,
      SECURE_TRANSMISSION_MFA_CODE_FILE: mfaCodeFile,
      SECURE_TRANSMISSION_LAN_DEVICES: '[{"ip":"192.0.2.10","mac":"02:00:00:00:00:10"}]',
    });

    assert.equal(inputs.mfaCode, '123456');
    assert.equal(inputs.totpSecret, undefined);
  });
});

test('rejects an ambiguous direct password and password-file combination', () => {
  withTemporaryDirectory((directory) => {
    const passwordFile = join(directory, 'password');
    writeFileSync(passwordFile, 'file password');

    assert.throws(() => loadRegistrationInputs({
      SECURE_TRANSMISSION_ADMIN_PASSWORD: 'environment password',
      SECURE_TRANSMISSION_ADMIN_PASSWORD_FILE: passwordFile,
      SECURE_TRANSMISSION_TOTP_SECRET: 'JBSWY3DPEHPK3PXP',
      SECURE_TRANSMISSION_LAN_DEVICES: '[]',
    }), /mutually exclusive/u);
  });
});

test('rejects an ambiguous TOTP secret and current MFA code combination', () => {
  assert.throws(() => loadRegistrationInputs({
    SECURE_TRANSMISSION_ADMIN_PASSWORD: 'correct horse battery staple',
    SECURE_TRANSMISSION_TOTP_SECRET: 'JBSWY3DPEHPK3PXP',
    SECURE_TRANSMISSION_MFA_CODE: '123456',
    SECURE_TRANSMISSION_LAN_DEVICES: '[]',
  }), /mutually exclusive/u);
});

test('rejects a malformed current MFA code', () => {
  assert.throws(() => loadRegistrationInputs({
    SECURE_TRANSMISSION_ADMIN_PASSWORD: 'correct horse battery staple',
    SECURE_TRANSMISSION_MFA_CODE: '12345a',
    SECURE_TRANSMISSION_LAN_DEVICES: '[]',
  }), /exactly six digits/u);
});

test('rejects a directory in place of a credential file', () => {
  withTemporaryDirectory((directory) => {
    assert.throws(() => loadRegistrationInputs({
      SECURE_TRANSMISSION_ADMIN_PASSWORD_FILE: directory,
      SECURE_TRANSMISSION_TOTP_SECRET: 'JBSWY3DPEHPK3PXP',
      SECURE_TRANSMISSION_LAN_DEVICES: '[]',
    }), /regular, non-symlink file/u);
  });
});
