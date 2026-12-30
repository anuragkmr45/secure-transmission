import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { readDocumentationChapter } from '../lib/documentation.mjs';

const runbook = await readDocumentationChapter('DEMO', 'ref-demo-44-lan-demo-mvp-operator-runbook');
const [readme, demoRunbook, windowsGuide, documentIndex] = await Promise.all([
  readFile(new URL('../../README.md', import.meta.url), 'utf8'),
  readFile(new URL('../../DEMO-RUNBOOK.md', import.meta.url), 'utf8'),
  readFile(new URL('../../Docs/DEMO.md', import.meta.url), 'utf8'),
  readFile(new URL('../../Docs/ARCHITECTURE.md', import.meta.url), 'utf8'),
]);

test('primary documentation entry points link the LAN MVP operator runbook', () => {
  for (const source of [readme, demoRunbook, windowsGuide, documentIndex]) {
    assert.match(source, /DEMO\.md/u);
  }
});

test('LAN MVP runbook pins the onboarding journey and network boundaries', () => {
  for (const required of [
    'hostname,ipv4_address,mac_address,label',
    'Download computer details app',
    'Add computers',
    'Approve and create setup code',
    'https://secure-transmission.local:8443/access/',
    'at least 15',
    'Download Windows client',
    '10.80.0.10:9443/TCP',
    '10.81.0.10:8444/TCP',
    'restricted-app.campus.internal:9443',
    'SecureTransmission.Demo.Broker.9444',
    '192.168.0.0/24',
  ]) {
    assert.match(runbook, new RegExp(required.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'u'));
  }
  assert.match(runbook, /MAC address is inventory evidence/u);
  assert.match(runbook, /machine certificate is authoritative/u);
  assert.match(runbook, /certificate-derived device/u);
  assert.match(runbook, /host-administrator\s+PowerShell/u);
});

test('LAN MVP runbook distinguishes generic fallback from personalized delivery', () => {
  assert.match(runbook, /generic fallback/u);
  assert.match(runbook, /personalized Stage 1 package/u);
  assert.match(runbook, /payload_compile_count` is `1`/u);
  assert.match(runbook, /package-registration-manifest\.json/u);
  assert.match(runbook, /-ProtectedDnsAddress 10\.80\.0\.53/u);
  assert.match(runbook, /-GenericPreEnrollment/u);
  assert.match(runbook, /-DemoLocalCaHardwareKeyAssurance/u);
  assert.match(runbook, /manifest-bound/u);
  assert.match(runbook, /installer\/SecureTransmission\.Client\.Installer\.msi/u);
  assert.match(runbook, /same display-once activation code used in `\/access\/`/u);
  assert.match(runbook, /elevated commissioning executable over standard input/u);
  assert.doesNotMatch(runbook, /Place one reviewed `\.msi` or `\.zip`/u);
});

test('LAN MVP runbook pins two-purpose activation and generic commissioning semantics', () => {
  assert.match(runbook, /two separately recorded,[\s\S]*one-time purposes/u);
  assert.match(runbook, /`\/access\/activate`/u);
  assert.match(runbook, /`\/access\/client-commissioning`/u);
  assert.match(runbook, /browser redemption does not consume the installer-commissioning purpose/u);
  assert.match(runbook, /at\s+most a 10-minute lifetime/u);
  assert.match(runbook, /Microsoft Platform[\s\S]*Crypto Provider/u);
  assert.match(runbook, /atomically replace pre-enrollment state/u);
});

test('LAN MVP runbook keeps PQC capability and live connection telemetry separate', () => {
  assert.match(runbook, /\*\*PQC-grade architecture\*\*/u);
  assert.match(runbook, /How PQC-grade protection is delivered/u);
  assert.match(runbook, /\*\*Hybrid-PQC capability verified\*\*/u);
  assert.match(runbook, /fresh,[\s\S]*independently verified,[\s\S]*hash-bound/u);
  assert.match(runbook, /X25519 plus ML-KEM-768/u);
  assert.match(runbook, /AES-256-GCM/u);
  assert.match(runbook, /classical-only downgrade/u);
  assert.match(runbook, /external QRNG\/CA\/HSM provider contract/u);
  assert.match(runbook, /ML-DSA production signing remains a separate\s+provider integration gate/u);
  assert.match(runbook, /Do not turn the live-connection hybrid badge on from the capability summary/u);
});

test('LAN MVP runbook declares all six integrated IKE gates and acceptance boundary', () => {
  const gateHeadings = [
    'Runtime wiring',
    'User/device admission',
    'IKE transport evidence',
    'Exact tuple enforcement',
    'Bounded withdrawal',
    'Live negative matrix',
  ];
  for (const heading of gateHeadings) {
    assert.match(runbook, new RegExp(`\\*\\*${heading}:\\*\\*`, 'u'));
  }
  assert.match(runbook, /ike_exact_tuple_enforcement=unwired/u);
  assert.match(runbook, /ike_exact_tuple_enforcement=wired/u);
  assert.match(runbook, /live packet-path claims as `false`/u);
  assert.match(runbook, /Stage 1 device-mTLS gateway/u);
  assert.match(runbook, /within five\s+seconds/u);
  assert.match(runbook, /safe Stage 1 default/u);
  assert.match(runbook, /test-integrated-ike-host\.ps1/u);
  assert.match(runbook, /CONFIG_XFRM_INTERFACE/u);
  assert.match(runbook, /hard stop/u);
  assert.match(runbook, /-IntegratedIke/u);
  assert.match(runbook, /do not constitute installation\/commissioning acceptance on a[\s\S]*physical Windows 11 client/u);
  assert.match(runbook, /Linux XFRM gateway acceptance/u);
});
