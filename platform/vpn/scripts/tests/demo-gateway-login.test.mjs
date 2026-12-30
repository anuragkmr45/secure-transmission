import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  bindDemoSessionToDevice,
  normalizeCertificateSerialNumber,
  sessionMatchesVerifiedDevice,
  verifiedClientDevice,
} from '../../demo/gateway/session-binding.mjs';

const gateway = await readFile(new URL('../../demo/gateway/server.mjs', import.meta.url), 'utf8');
const sessionBinding = await readFile(new URL('../../demo/gateway/session-binding.mjs', import.meta.url), 'utf8');
const application = await readFile(new URL('../../demo/application/server.mjs', import.meta.url), 'utf8');
const dockerfile = await readFile(new URL('../../Dockerfile', import.meta.url), 'utf8');

test('demo gateway image includes its certificate session-binding module', () => {
  assert.match(
    dockerfile,
    /COPY --chown=10001:10001 demo\/gateway\/session-binding\.mjs \.\/session-binding\.mjs/u,
  );
});

test('demo gateway supports MFA user login over the enrolled-device tunnel', () => {
  assert.match(gateway, /const authLoginUrl = process\.env\.AUTH_LOGIN_URL/u);
  assert.match(gateway, /function renderLogin/u);
  assert.match(gateway, /method="post" action="\/login"/u);
  assert.match(gateway, /autocomplete="one-time-code"/u);
  assert.match(gateway, /async function login\(username, password, mfaCode\)/u);
  assert.match(gateway, /\/auth\/login/u);
  assert.match(gateway, /mfa_code: mfaCode/u);
  assert.match(gateway, /body\?\.mfa !== true/u);
  assert.match(gateway, /st_demo_tunnel_session/u);
  assert.match(gateway, /HttpOnly; Secure; SameSite=Strict/u);
  assert.match(gateway, /demoSessionTtlMs = 30 \* 60 \* 1000/u);
});

test('demo gateway requires a signed-in identity and has no configured identity fallback', () => {
  assert.doesNotMatch(gateway, /TUNNEL_IDENTITY_ID/u);
  assert.doesNotMatch(gateway, /configured-demo-identity/u);
  assert.match(gateway, /source: "demo-login"/u);
  assert.match(gateway, /return null;/u);
  assert.match(gateway, /if \(!identity\) \{[\s\S]*redirectToAccess\(response, "authentication_required"\)/u);
  assert.match(gateway, /force_login/u);
  assert.match(gateway, /prompt/u);
  assert.match(gateway, /identity_id: identity\.id/u);
  assert.match(gateway, /mfa: identity\.mfa === true/u);
  assert.match(gateway, /"x-secure-tunnel-identity": identity\.id/u);
  assert.match(gateway, /"x-secure-tunnel-identity-source": identity\.source/u);
  assert.match(gateway, /"x-demo-identity-id": context\.identity\.id/u);
  assert.match(gateway, /"x-demo-identity-username": context\.identity\.username/u);
  assert.match(gateway, /"x-demo-identity-source": context\.identity\.source/u);
});

test('demo gateway hashes session handles and signs out through its certificate-bound login', () => {
  assert.match(gateway, /createHash\("sha256"\)/u);
  assert.match(gateway, /demoSessions\.set\(\s*sessionDigest\(token\)/u);
  assert.match(gateway, /demoSessions\.get\(digest\)/u);
  assert.match(gateway, /request\.method === "POST" && requestUrl\.pathname === "\/logout"/u);
  assert.doesNotMatch(gateway, /request\.method === "POST" \|\| request\.method === "GET"/u);
  assert.match(gateway, /redirectToAccess\(response, "signed_out"\)/u);
  assert.match(gateway, /new URL\("\/login", "https:\/\/gateway\.invalid"\)/u);
  assert.doesNotMatch(gateway, /ACCESS_PORTAL_URL/u);
  assert.match(gateway, /Max-Age=0; HttpOnly; Secure; SameSite=Strict/u);
});

test('demo gateway binds every session use to the verified certificate and device', () => {
  assert.match(gateway, /verifiedClientDevice\(request\.socket\)/u);
  assert.match(gateway, /bindDemoSessionToDevice\(authenticated, verifiedDevice/u);
  assert.match(gateway, /function currentSession\(request, verifiedDevice\)/u);
  assert.match(gateway, /sessionMatchesVerifiedDevice\(session, verifiedDevice\)/u);
  assert.match(gateway, /currentIdentity\(request, verifiedDevice\)/u);
  assert.match(gateway, /const current = currentSession\(request, verifiedDevice\);[\s\S]*demoSessions\.delete\(current\.digest\)/u);
  assert.match(gateway, /tunnel\.session_device_binding_rejected/u);
  assert.match(sessionBinding, /createHash\("sha256"\)\.update\(rawCertificate\)\.digest\("hex"\)/u);
  assert.match(sessionBinding, /session\.deviceId === device\.deviceId/u);
  assert.match(sessionBinding, /session\.certificateSerial === device\.certificateSerial/u);
  assert.match(sessionBinding, /safeThumbprintEqual\(session\.certificateThumbprintSha256, device\.certificateThumbprintSha256\)/u);
});

test('a session cookie issued to one CA-valid device cannot be replayed by another', () => {
  const now = 1_800_000_000_000;
  const rawA = Buffer.from('ca-valid-device-a-leaf-certificate');
  const rawB = Buffer.from('ca-valid-device-b-leaf-certificate');
  const deviceA = verifiedClientDevice({
    authorized: true,
    getPeerCertificate: () => ({
      subject: { CN: '11111111-1111-4111-8111-111111111111' },
      serialNumber: 'AA:01',
      raw: rawA,
    }),
  });
  const deviceB = verifiedClientDevice({
    authorized: true,
    getPeerCertificate: () => ({
      subject: { CN: '22222222-2222-4222-8222-222222222222' },
      serialNumber: 'BB:02',
      raw: rawB,
    }),
  });
  assert.ok(deviceA);
  assert.ok(deviceB);
  assert.equal(deviceA.certificateThumbprintSha256, createHash('sha256').update(rawA).digest('hex'));

  const session = bindDemoSessionToDevice({
    identityId: '33333333-3333-4333-8333-333333333333',
    username: 'demo.user',
  }, deviceA, now + 60_000);
  assert.equal(sessionMatchesVerifiedDevice(session, deviceA, now), true);
  assert.equal(sessionMatchesVerifiedDevice(session, deviceB, now), false);

  const forgedSameInventory = Object.freeze({
    ...deviceA,
    certificateThumbprintSha256: deviceB.certificateThumbprintSha256,
  });
  assert.equal(sessionMatchesVerifiedDevice(session, forgedSameInventory, now), false);
  assert.equal(sessionMatchesVerifiedDevice(session, deviceA, now + 60_000), false);
});

test('certificate serial bindings canonicalize TLS formatting without weakening device binding', () => {
  const now = 1_800_000_000_000;
  const raw = Buffer.from('same-ca-valid-leaf-certificate');
  const socket = (serialNumber) => ({
    authorized: true,
    getPeerCertificate: () => ({
      subject: { CN: '11111111-1111-4111-8111-111111111111' },
      serialNumber,
      raw,
    }),
  });
  const deviceWithAsn1Padding = verifiedClientDevice(socket('00:AA:01'));
  const deviceWithoutPadding = verifiedClientDevice(socket('aa01'));
  assert.ok(deviceWithAsn1Padding);
  assert.ok(deviceWithoutPadding);
  assert.equal(deviceWithAsn1Padding.certificateSerial, 'aa01');
  assert.equal(normalizeCertificateSerialNumber('00-AA-01'), 'aa01');

  const session = bindDemoSessionToDevice({
    identityId: '33333333-3333-4333-8333-333333333333',
    username: 'demo.user',
  }, deviceWithAsn1Padding, now + 60_000);
  assert.equal(sessionMatchesVerifiedDevice(session, deviceWithoutPadding, now), true);
  assert.equal(verifiedClientDevice(socket('not-a-serial')), null);
});

test('certificate binding fails closed without an authorized peer and raw leaf certificate', () => {
  const peer = {
    subject: { CN: '11111111-1111-4111-8111-111111111111' },
    serialNumber: 'AA:01',
  };
  assert.equal(verifiedClientDevice({ authorized: false, getPeerCertificate: () => ({ ...peer, raw: Buffer.from('leaf') }) }), null);
  assert.equal(verifiedClientDevice({ authorized: true, getPeerCertificate: () => peer }), null);
});

test('demo application displays the policy identity used by the gateway', () => {
  assert.match(application, /\["Authenticated user", request\.headers\["x-demo-identity-username"\]\]/u);
  assert.match(application, /\["User identity ID", request\.headers\["x-demo-identity-id"\]\]/u);
  assert.match(application, /\["Identity source", request\.headers\["x-demo-identity-source"\]\]/u);
  assert.match(application, /method="post" action="\/logout"/u);
});

test('gateway and application expose accessible PQC architecture information with strict hybrid evidence gates', () => {
  for (const source of [gateway, application]) {
    assert.match(source, /PQC-grade architecture/u);
    assert.match(source, /<details class="pqc-info">/u);
    assert.match(source, /<summary class="pqc-badge"/u);
    assert.match(source, /How PQC-grade protection is delivered/u);
    assert.match(source, /External QRNG, CA, and HSM provider contract/u);
    assert.match(source, /ML-DSA signing provider rooted in offline trust anchors/u);
    assert.match(source, /Fail-closed proposal policy/u);
  }
  assert.match(gateway, /additionalKeyExchange === "ML-KEM-768"/u);
  assert.match(gateway, /trafficCipher === "AES-256-GCM"/u);
  assert.match(gateway, /negotiatedProposal !== null/u);
  assert.match(gateway, /telemetry\?\.approved_proposal_matches === true/u);
  assert.match(gateway, /pqc\?\.downgrade_rejected === true/u);
  assert.match(gateway, /isFreshVerifiedPqcCapability/u);
  assert.match(application, /Hybrid-PQC connection/u);
  assert.match(application, /Hybrid-PQC capability verified/u);
  assert.match(application, /exactHybridConnection/u);
});
