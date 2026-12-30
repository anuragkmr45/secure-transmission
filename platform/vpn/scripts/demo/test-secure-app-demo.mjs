#!/usr/bin/env node

import { lstatSync, readFileSync } from 'node:fs';
import https from 'node:https';
import { pathToFileURL } from 'node:url';

if (isMain()) {
  run().catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exit(1);
  });
}

export function validateTunnelEvidence(
  evidence,
  expectedDecision = 'any',
  expectedGatewayPolicyEpoch = null,
  expectedIdentitySource = null,
  expectedIdentityId = null,
) {
  if (!['allow', 'deny', 'any'].includes(expectedDecision)) {
    throw new Error('expectedDecision must be allow, deny, or any');
  }
  if (
    expectedGatewayPolicyEpoch !== null
    && (!Number.isSafeInteger(expectedGatewayPolicyEpoch) || expectedGatewayPolicyEpoch <= 0)
  ) {
    throw new Error('expectedGatewayPolicyEpoch must be a positive safe integer or null');
  }
  if (evidence.tls_protocol !== 'TLSv1.3') {
    return `Expected client-to-gateway TLSv1.3, got ${evidence.tls_protocol ?? 'unknown'}`;
  }
  if ((evidence.decision === 'allow' || evidence.decision === 'deny') && !Number.isSafeInteger(evidence.gateway_policy_epoch)) {
    return 'Expected a reported gateway policy epoch for the policy decision';
  }
  if (
    expectedGatewayPolicyEpoch !== null
    && evidence.gateway_policy_epoch !== expectedGatewayPolicyEpoch
  ) {
    return `Expected gateway policy epoch ${expectedGatewayPolicyEpoch}, got ${evidence.gateway_policy_epoch ?? 'missing'}`;
  }
  if (
    expectedIdentitySource !== null
    && evidence.identity_source !== expectedIdentitySource
  ) {
    return `Expected identity source ${expectedIdentitySource}, got ${evidence.identity_source ?? 'missing'}`;
  }
  if (
    expectedIdentityId !== null
    && evidence.identity_id !== expectedIdentityId
  ) {
    return `Expected identity id ${expectedIdentityId}, got ${evidence.identity_id ?? 'missing'}`;
  }
  if (expectedDecision === 'allow') {
    if (evidence.status !== 200 || evidence.decision !== 'allow') {
      return `Expected allowed tunnel response, got status ${evidence.status} decision ${evidence.decision ?? 'missing'}`;
    }
    if (evidence.backend_tls_protocol !== 'TLSv1.3') {
      return `Expected gateway-to-backend TLSv1.3, got ${evidence.backend_tls_protocol ?? 'unknown'}`;
    }
    if (!evidence.backend_cipher || !/TLS_|AES|CHACHA/i.test(evidence.backend_cipher)) {
      return 'Expected a reported backend AEAD cipher';
    }
    return null;
  }
  if (expectedDecision === 'deny') {
    if (evidence.status !== 403 || evidence.decision !== 'deny') {
      return `Expected denied tunnel response, got status ${evidence.status} decision ${evidence.decision ?? 'missing'}`;
    }
    return null;
  }
  return evidence.status === 200 || evidence.status === 403
    ? null
    : `Expected HTTP 200 or 403, got ${evidence.status}`;
}

async function run() {
  const host = process.env.DEMO_TUNNEL_HOST ?? '192.168.0.8';
  const port = Number(process.env.DEMO_TUNNEL_PORT ?? 9443);
  const pfxFile = process.env.DEMO_CLIENT_PFX;
  const caFile = process.env.DEMO_TUNNEL_CA;
  const passwordFile = process.env.DEMO_CLIENT_PASSWORD_FILE;
  const expectedDecision = process.env.DEMO_EXPECTED_DECISION ?? 'any';
  const expectedGatewayPolicyEpoch = optionalPositiveInteger(
    process.env.DEMO_EXPECTED_GATEWAY_POLICY_EPOCH,
    'DEMO_EXPECTED_GATEWAY_POLICY_EPOCH',
  );
  const expectedIdentitySource = optionalString(process.env.DEMO_EXPECTED_IDENTITY_SOURCE);
  const expectedIdentityId = optionalString(process.env.DEMO_EXPECTED_IDENTITY_ID);
  const loginUsername = optionalString(process.env.DEMO_TUNNEL_LOGIN_USERNAME);
  const loginPasswordFile = optionalString(process.env.DEMO_TUNNEL_LOGIN_PASSWORD_FILE);
  const loginMfaCode = optionalString(process.env.DEMO_TUNNEL_LOGIN_MFA_CODE);
  const loginTotpSecretFile = optionalString(process.env.DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE);
  if (!pfxFile || !caFile || !passwordFile) {
    throw new Error('DEMO_CLIENT_PFX, DEMO_TUNNEL_CA, and DEMO_CLIENT_PASSWORD_FILE are required');
  }
  if (!['allow', 'deny', 'any'].includes(expectedDecision)) {
    throw new Error('DEMO_EXPECTED_DECISION must be allow, deny, or any');
  }

  const evidence = await collectTunnelEvidence({
    host,
    port,
    pfxFile,
    caFile,
    passwordFile,
    login: loginUsername || loginPasswordFile || loginMfaCode || loginTotpSecretFile
      ? {
          username: loginUsername,
          passwordFile: loginPasswordFile,
          mfaCode: loginMfaCode,
          totpSecretFile: loginTotpSecretFile,
        }
      : null,
  });
  process.stdout.write(`${JSON.stringify(evidence)}\n`);
  const failure = validateTunnelEvidence(
    evidence,
    expectedDecision,
    expectedGatewayPolicyEpoch,
    expectedIdentitySource,
    expectedIdentityId,
  );
  if (failure) throw new Error(failure);
}

async function collectTunnelEvidence({ host, port, pfxFile, caFile, passwordFile, login = null }) {
  const tlsOptions = {
    host,
    port,
    pfx: readFileSync(pfxFile),
    passphrase: readFileSync(passwordFile, 'utf8').trim(),
    ca: readFileSync(caFile),
    rejectUnauthorized: true,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    timeout: 8_000,
  };
  const cookie = login ? await loginThroughTunnel(tlsOptions, login) : null;
  return requestTunnelEvidence(tlsOptions, cookie);
}

function requestTunnelEvidence(tlsOptions, cookie = null) {
  return new Promise((resolve, reject) => {
    const request = https.request({
      ...tlsOptions,
      path: '/',
      method: 'GET',
      headers: cookie ? { cookie } : {},
    }, (response) => {
      const socket = response.socket;
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => {
        const cipher = socket.getCipher();
        resolve({
          status: response.statusCode,
          tls_protocol: socket.getProtocol(),
          cipher: cipher?.standardName ?? cipher?.name ?? null,
          tunnel_id: response.headers['x-secure-tunnel-id'] ?? null,
          policy_id: response.headers['x-secure-tunnel-policy'] ?? null,
          identity_id: response.headers['x-secure-tunnel-identity'] ?? null,
          identity_source: response.headers['x-secure-tunnel-identity-source'] ?? null,
          gateway_policy_epoch: numericHeader(response.headers['x-secure-gateway-policy-epoch']),
          decision: response.headers['x-secure-tunnel-decision'] ?? null,
          backend_tls_protocol: response.headers['x-secure-backend-protocol'] ?? null,
          backend_cipher: response.headers['x-secure-backend-cipher'] ?? null,
          body: Buffer.concat(chunks).toString('utf8').slice(0, 500),
        });
      });
    });
    request.on('timeout', () => request.destroy(new Error('request timed out')));
    request.on('error', reject);
    request.end();
  });
}

export async function resolveLoginMfaCode(login, mfaModuleUrl = process.env.SECURE_TRANSMISSION_MFA_MODULE ?? new URL('../../server/dist/auth/mfa.js', import.meta.url).href) {
  if (!login?.username || !login?.passwordFile) {
    throw new Error('DEMO_TUNNEL_LOGIN_USERNAME and DEMO_TUNNEL_LOGIN_PASSWORD_FILE are required for tunnel login');
  }
  if (login.mfaCode && login.totpSecretFile) {
    throw new Error('DEMO_TUNNEL_LOGIN_MFA_CODE and DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE are mutually exclusive');
  }
  if (!login.mfaCode && !login.totpSecretFile) {
    throw new Error('DEMO_TUNNEL_LOGIN_MFA_CODE or DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE is required for tunnel login');
  }
  if (login.mfaCode) {
    if (!/^\d{6}$/.test(login.mfaCode)) {
      throw new Error('DEMO_TUNNEL_LOGIN_MFA_CODE must be a six-digit code');
    }
    return login.mfaCode;
  }
  const secretFile = lstatSync(login.totpSecretFile);
  if (!secretFile.isFile() || secretFile.isSymbolicLink()) {
    throw new Error('DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE must identify a regular, non-symlink file');
  }
  const secret = readFileSync(login.totpSecretFile, 'utf8').replace(/[\r\n]+$/u, '');
  if (!secret) {
    throw new Error('DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE must not be empty');
  }
  const { totpCode } = await import(mfaModuleUrl);
  if (typeof totpCode !== 'function') {
    throw new Error('The configured MFA module does not export totpCode');
  }
  const generatedCode = totpCode(secret);
  if (!/^\d{6}$/.test(generatedCode)) {
    throw new Error('DEMO_TUNNEL_LOGIN_MFA_CODE must be a six-digit code');
  }
  return generatedCode;
}

async function loginThroughTunnel(tlsOptions, login) {
  const mfaCode = await resolveLoginMfaCode(login);
  const password = readFileSync(login.passwordFile, 'utf8').trim();
  const body = new URLSearchParams({
    username: login.username,
    password,
    mfa_code: mfaCode,
  }).toString();
  return new Promise((resolve, reject) => {
    const request = https.request({
      ...tlsOptions,
      path: '/login',
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'content-length': Buffer.byteLength(body),
      },
    }, (response) => {
      response.resume();
      response.on('end', () => {
        if (response.statusCode !== 303) {
          reject(new Error(`Tunnel login failed with HTTP ${response.statusCode}`));
          return;
        }
        const cookie = response.headers['set-cookie']
          ?.map((value) => value.split(';', 1)[0])
          .find((value) => value.startsWith('st_demo_tunnel_session='));
        if (!cookie) {
          reject(new Error('Tunnel login did not return a demo session cookie'));
          return;
        }
        resolve(cookie);
      });
    });
    request.on('timeout', () => request.destroy(new Error('login request timed out')));
    request.on('error', reject);
    request.end(body);
  });
}

function numericHeader(value) {
  if (typeof value !== 'string') return null;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

function optionalPositiveInteger(value, name) {
  if (value === undefined || value === '') return null;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error(`${name} must be a positive safe integer`);
  }
  return parsed;
}

function optionalString(value) {
  return value === undefined || value === '' ? null : value;
}

function isMain() {
  return process.argv[1] !== undefined
    && import.meta.url === pathToFileURL(process.argv[1]).href;
}
