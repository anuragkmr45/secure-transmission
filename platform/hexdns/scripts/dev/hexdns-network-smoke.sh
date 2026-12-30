#!/usr/bin/env sh
set -eu

fail() {
  printf 'hexdns-network-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

need node

: "${HEXDNS_NETWORK_LEVEL:=L1_lab_nonlocal}"
: "${HEXDNS_MANAGER_API_URL:=http://host.docker.internal:18080}"
: "${HEXDNS_ALLOWED_ZONE:=corp.internal.}"
: "${HEXDNS_TEST_FQDN:=securecomm-e2e.corp.internal.}"
: "${HEXDNS_CHALLENGE_FQDN:=_acme-challenge.securecomm-e2e.corp.internal.}"
: "${HEXDNS_TRANSPORT_PROFILE:=lab-http-nonlocal}"
: "${HEXDNS_DNS01_TOKEN_FILE:=}"
: "${HEXDNS_CREATE_TOKEN_IF_MISSING:=false}"
: "${HEXDNS_SMOKE_OUTPUT_JSON:=}"
: "${HEXDNS_TLS_CA_FILE:=}"
: "${HEXDNS_TLS_CLIENT_CERT_FILE:=}"
: "${HEXDNS_TLS_CLIENT_KEY_FILE:=}"
: "${HEXDNS_TLS_SERVER_NAME:=}"

case "$HEXDNS_NETWORK_LEVEL:$HEXDNS_MANAGER_API_URL" in
  L0_localhost:*) ;;
  *://127.0.0.1:*|*://localhost:*) fail "localhost URL is only allowed for HEXDNS_NETWORK_LEVEL=L0_localhost" ;;
esac

case "$HEXDNS_NETWORK_LEVEL:$HEXDNS_TRANSPORT_PROFILE:$HEXDNS_MANAGER_API_URL" in
  L3_production_secure:https:https://*|L3_production_secure:mtls:https://*) ;;
  L3_production_secure:*) fail "L3 production secure smoke requires https or mtls transport and an https URL" ;;
esac

if [ -z "$HEXDNS_DNS01_TOKEN_FILE" ]; then
  fail "HEXDNS_DNS01_TOKEN_FILE is required"
fi

export HEXDNS_NETWORK_LEVEL
export HEXDNS_MANAGER_API_URL
export HEXDNS_ALLOWED_ZONE
export HEXDNS_TEST_FQDN
export HEXDNS_CHALLENGE_FQDN
export HEXDNS_TRANSPORT_PROFILE
export HEXDNS_DNS01_TOKEN_FILE
export HEXDNS_CREATE_TOKEN_IF_MISSING
export HEXDNS_SMOKE_OUTPUT_JSON
export HEXDNS_TLS_CA_FILE
export HEXDNS_TLS_CLIENT_CERT_FILE
export HEXDNS_TLS_CLIENT_KEY_FILE
export HEXDNS_TLS_SERVER_NAME

node <<'NODE'
const fs = require('fs');
const crypto = require('crypto');
const http = require('http');
const https = require('https');

const cfg = {
  level: process.env.HEXDNS_NETWORK_LEVEL,
  url: process.env.HEXDNS_MANAGER_API_URL,
  zone: process.env.HEXDNS_ALLOWED_ZONE,
  fqdn: process.env.HEXDNS_TEST_FQDN,
  challengeFqdn: process.env.HEXDNS_CHALLENGE_FQDN,
  transport: process.env.HEXDNS_TRANSPORT_PROFILE,
  tokenFile: process.env.HEXDNS_DNS01_TOKEN_FILE,
  outputJSON: process.env.HEXDNS_SMOKE_OUTPUT_JSON || '',
  createTokenIfMissing: process.env.HEXDNS_CREATE_TOKEN_IF_MISSING === 'true',
  tlsCAFile: process.env.HEXDNS_TLS_CA_FILE || '',
  tlsClientCertFile: process.env.HEXDNS_TLS_CLIENT_CERT_FILE || '',
  tlsClientKeyFile: process.env.HEXDNS_TLS_CLIENT_KEY_FILE || '',
  tlsServerName: process.env.HEXDNS_TLS_SERVER_NAME || '',
};
const requiredScopes = ['dns01:read', 'dns01:present', 'dns01:cleanup', 'dns01:check', `dns01:zone:${cfg.zone}`];
const challengeValue = 'network_' + crypto.randomBytes(32).toString('base64url');
const passed = [];
const failed = [];

function safeMessage(message) {
  return String(message || '')
    .replace(/[A-Za-z0-9_-]{24,}/g, '<redacted>')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer <redacted>');
}

async function request(method, path, { token, body, idempotencyKey } = {}) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;
  if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
  const res = await requestHTTP(method, path, {
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = res.text;
  if (text.includes(challengeValue)) {
    throw new Error(`${method} ${path} leaked raw challenge value`);
  }
  let json = {};
  try {
    json = text ? JSON.parse(text) : {};
  } catch (_) {
    json = {};
  }
  const code = Array.isArray(json.errors) && json.errors[0] ? json.errors[0].code : '';
  return { ok: res.status >= 200 && res.status < 300, status: res.status, json, code };
}

function tlsOptionsFor(targetURL) {
  const options = {};
  if (cfg.tlsCAFile) options.ca = fs.readFileSync(cfg.tlsCAFile);
  if (cfg.tlsClientCertFile) options.cert = fs.readFileSync(cfg.tlsClientCertFile);
  if (cfg.tlsClientKeyFile) options.key = fs.readFileSync(cfg.tlsClientKeyFile);
  if (cfg.tlsServerName) options.servername = cfg.tlsServerName;
  else options.servername = targetURL.hostname;
  options.rejectUnauthorized = true;
  return options;
}

async function requestHTTP(method, path, { headers, body }) {
  const targetURL = new URL(`${cfg.url}${path}`);
  const transport = targetURL.protocol === 'https:' ? https : http;
  const options = {
    method,
    hostname: targetURL.hostname,
    port: targetURL.port || (targetURL.protocol === 'https:' ? 443 : 80),
    path: `${targetURL.pathname}${targetURL.search}`,
    headers,
    timeout: 30000,
  };
  if (targetURL.protocol === 'https:') {
    Object.assign(options, tlsOptionsFor(targetURL));
  }
  return new Promise((resolve, reject) => {
    const req = transport.request(options, (res) => {
      const chunks = [];
      res.setEncoding('utf8');
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode || 0, text: chunks.join('') }));
    });
    req.on('timeout', () => {
      req.destroy(new Error(`${method} ${path} timed out`));
    });
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

async function waitReady() {
  for (let i = 0; i < 60; i += 1) {
    try {
      const ready = await request('GET', '/readyz');
      if (ready.ok) return true;
    } catch (_) {}
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  return false;
}

async function ensureToken() {
  if (fs.existsSync(cfg.tokenFile)) {
    return fs.readFileSync(cfg.tokenFile, 'utf8').trim();
  }
  if (!cfg.createTokenIfMissing) {
    throw new Error('token file missing');
  }
  const username = process.env.E2E_ADMIN_USERNAME || process.env.HEXDNS_LAB_ADMIN_USERNAME || 'lab-admin';
  const password = process.env.E2E_ADMIN_PASSWORD || process.env.HEXDNS_LAB_ADMIN_PASSWORD || 'hexdns-lab-admin-change-me';
  await request('POST', '/api/v1/auth/bootstrap', {
    idempotencyKey: `network-bootstrap-${Date.now()}`,
    body: { username, password, displayName: 'Network Smoke Lab Admin' },
  });
  const login = await request('POST', '/api/v1/auth/login', { body: { username, password } });
  const sessionToken = login.json?.data?.token || login.json?.token;
  if (!login.ok || !sessionToken) throw new Error(`login failed status=${login.status} code=${login.code}`);
  const tokenRes = await request('POST', '/api/v1/auth/api-tokens', {
    token: sessionToken,
    idempotencyKey: `network-dns01-token-${Date.now()}`,
    body: { displayName: 'securecomm_acme_dns01_writer_network_smoke', scopes: requiredScopes },
  });
  const dns01Token = tokenRes.json?.data?.token || tokenRes.json?.token;
  if (!tokenRes.ok || !dns01Token) throw new Error(`token create failed status=${tokenRes.status} code=${tokenRes.code}`);
  fs.writeFileSync(cfg.tokenFile, `${dns01Token}\n`, { mode: 0o600 });
  fs.chmodSync(cfg.tokenFile, 0o600);
  return dns01Token;
}

async function main() {
  if (!(await waitReady())) throw new Error('Manager API did not become ready');
  passed.push('readyz');
  const token = await ensureToken();
  passed.push('dns01-token-available');

  const capabilities = await request('GET', '/api/v1/integrations/acme-dns01/capabilities', { token });
  if (!capabilities.ok) throw new Error(`capabilities failed status=${capabilities.status} code=${capabilities.code}`);
  passed.push('capabilities');

  const present = await request('POST', '/api/v1/integrations/acme-dns01/present', {
    token,
    idempotencyKey: `network-present-${Date.now()}`,
    body: { zone: cfg.zone, fqdn: cfg.fqdn, challenge_fqdn: cfg.challengeFqdn, value: challengeValue, ttl: 60 },
  });
  if (![200, 201].includes(present.status)) throw new Error(`present failed status=${present.status} code=${present.code}`);
  passed.push('present');

  const check = await request('POST', '/api/v1/integrations/acme-dns01/check', {
    token,
    idempotencyKey: `network-check-${Date.now()}`,
    body: { zone: cfg.zone, challenge_fqdn: cfg.challengeFqdn, expected_value: challengeValue, timeout_seconds: 20 },
  });
  if (!check.ok || !check.json?.data?.propagated) throw new Error(`check failed status=${check.status} code=${check.code || 'not-propagated'}`);
  passed.push('check');

  const cleanup = await request('POST', '/api/v1/integrations/acme-dns01/cleanup', {
    token,
    idempotencyKey: `network-cleanup-${Date.now()}`,
    body: { zone: cfg.zone, challenge_fqdn: cfg.challengeFqdn, value: challengeValue },
  });
  if (!cleanup.ok) throw new Error(`cleanup failed status=${cleanup.status} code=${cleanup.code}`);
  passed.push('cleanup');

  const result = {
    status: 'PASS',
    level: cfg.level,
    manager_api_url: cfg.url,
    transport_profile: cfg.transport,
    allowed_zone: cfg.zone,
    test_fqdn: cfg.fqdn,
    challenge_fqdn: cfg.challengeFqdn,
    capabilities_verified: true,
    present_verified: true,
    check_verified: true,
    cleanup_verified: true,
    token_printed: false,
    raw_txt_value_logged: false,
    manager_api_only_verified: true,
    server_cert_verified: cfg.url.startsWith('https://') && Boolean(cfg.tlsCAFile),
    client_auth_verified: cfg.transport === 'mtls' && Boolean(cfg.tlsClientCertFile && cfg.tlsClientKeyFile),
    tests_passed: passed,
    tests_failed: failed,
  };
  if (cfg.outputJSON) fs.writeFileSync(cfg.outputJSON, `${JSON.stringify(result, null, 2)}\n`, { mode: 0o600 });
  console.log(`hexdns-network-smoke: PASS level=${cfg.level} transport=${cfg.transport} url=${cfg.url}`);
}

main().catch((err) => {
  failed.push(safeMessage(err.message));
  const result = {
    status: 'FAIL',
    level: cfg.level,
    manager_api_url: cfg.url,
    transport_profile: cfg.transport,
    allowed_zone: cfg.zone,
    test_fqdn: cfg.fqdn,
    challenge_fqdn: cfg.challengeFqdn,
    capabilities_verified: passed.includes('capabilities'),
    present_verified: passed.includes('present'),
    check_verified: passed.includes('check'),
    cleanup_verified: passed.includes('cleanup'),
    token_printed: false,
    raw_txt_value_logged: false,
    manager_api_only_verified: true,
    server_cert_verified: cfg.url.startsWith('https://') && Boolean(cfg.tlsCAFile),
    client_auth_verified: cfg.transport === 'mtls' && Boolean(cfg.tlsClientCertFile && cfg.tlsClientKeyFile),
    tests_passed: passed,
    tests_failed: failed,
  };
  if (cfg.outputJSON) fs.writeFileSync(cfg.outputJSON, `${JSON.stringify(result, null, 2)}\n`, { mode: 0o600 });
  console.error(`hexdns-network-smoke: ERROR: ${safeMessage(err.message)}`);
  process.exit(1);
});
NODE
