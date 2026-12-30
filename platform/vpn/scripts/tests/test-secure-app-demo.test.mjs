import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { validateDirectDenialEvidence } from '../demo/test-secure-app-direct-deny.mjs';
import { resolveLoginMfaCode, validateTunnelEvidence } from '../demo/test-secure-app-demo.mjs';

const allowedEvidence = {
  status: 200,
  tls_protocol: 'TLSv1.3',
  cipher: 'TLS_AES_256_GCM_SHA384',
  tunnel_id: '11111111-1111-4111-8111-111111111111',
  policy_id: '22222222-2222-4222-8222-222222222222',
  gateway_policy_epoch: 42,
  decision: 'allow',
  backend_tls_protocol: 'TLSv1.3',
  backend_cipher: 'TLS_AES_256_GCM_SHA384',
  identity_id: '33333333-3333-4333-8333-333333333333',
  identity_source: 'demo-login',
  body: 'SECURE TUNNEL ACTIVE',
};

test('secure tunnel proof accepts an allowed TLS 1.3 path with backend TLS evidence', () => {
  assert.equal(validateTunnelEvidence(allowedEvidence, 'allow'), null);
});

test('secure tunnel proof rejects downgraded client or backend TLS', () => {
  assert.match(
    validateTunnelEvidence({ ...allowedEvidence, tls_protocol: 'TLSv1.2' }, 'allow'),
    /client-to-gateway TLSv1\.3/u,
  );
  assert.match(
    validateTunnelEvidence({ ...allowedEvidence, backend_tls_protocol: 'TLSv1.2' }, 'allow'),
    /gateway-to-backend TLSv1\.3/u,
  );
});

test('secure tunnel proof requires policy freshness evidence', () => {
  assert.match(
    validateTunnelEvidence({ ...allowedEvidence, gateway_policy_epoch: null }, 'allow'),
    /gateway policy epoch/u,
  );
  assert.equal(validateTunnelEvidence(allowedEvidence, 'allow', 42), null);
  assert.match(
    validateTunnelEvidence(allowedEvidence, 'allow', 43),
    /Expected gateway policy epoch 43/u,
  );
});

test('secure tunnel proof can require the logged-in policy identity', () => {
  assert.equal(
    validateTunnelEvidence(
      allowedEvidence,
      'allow',
      42,
      'demo-login',
      '33333333-3333-4333-8333-333333333333',
    ),
    null,
  );
  assert.match(
    validateTunnelEvidence(allowedEvidence, 'allow', 42, 'configured-demo-identity'),
    /Expected identity source configured-demo-identity/u,
  );
  assert.match(
    validateTunnelEvidence(allowedEvidence, 'allow', 42, 'demo-login', '44444444-4444-4444-8444-444444444444'),
    /Expected identity id/u,
  );
});

test('secure tunnel login can derive the current MFA code from a secret file without a command-line code', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-tunnel-login-'));
  try {
    const secretFile = join(directory, 'totp-secret');
    writeFileSync(secretFile, 'JBSWY3DPEHPK3PXP\n');
    const moduleUrl = 'data:text/javascript,export function totpCode(secret){ if (secret !== "JBSWY3DPEHPK3PXP") throw new Error("wrong secret"); return "654321"; }';

    assert.equal(
      await resolveLoginMfaCode({
        username: 'demo.user',
        passwordFile: join(directory, 'password'),
        totpSecretFile: secretFile,
      }, moduleUrl),
      '654321',
    );

    await assert.rejects(
      () => resolveLoginMfaCode({
        username: 'demo.user',
        passwordFile: join(directory, 'password'),
        mfaCode: '123456',
        totpSecretFile: secretFile,
      }, moduleUrl),
      /mutually exclusive/u,
    );
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});

test('secure tunnel proof validates deny and expectation mismatch outcomes', () => {
  const deniedEvidence = {
    ...allowedEvidence,
    status: 403,
    decision: 'deny',
    policy_id: null,
    backend_tls_protocol: null,
    backend_cipher: null,
    body: 'Access denied by device policy',
  };

  assert.equal(validateTunnelEvidence(deniedEvidence, 'deny'), null);
  assert.match(validateTunnelEvidence(deniedEvidence, 'allow'), /Expected allowed/u);
  assert.match(validateTunnelEvidence(allowedEvidence, 'deny'), /Expected denied/u);
});

test('direct-denial proof accepts no-certificate TLS or HTTP rejection only', () => {
  assert.equal(validateDirectDenialEvidence({
    outcome: 'tls_rejected',
    code: 'ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED',
    message: 'tlsv13 alert certificate required',
  }), null);
  assert.equal(validateDirectDenialEvidence({
    outcome: 'http_rejected',
    status: 403,
    tls_protocol: 'TLSv1.3',
    body: 'A valid enrolled device certificate is required.',
  }), null);
  assert.match(validateDirectDenialEvidence({
    outcome: 'http_rejected',
    status: 200,
    tls_protocol: 'TLSv1.3',
    body: 'application reached',
  }), /Expected HTTP 403/u);
});
