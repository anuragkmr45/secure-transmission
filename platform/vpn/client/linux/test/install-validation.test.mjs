import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { bootstrapFromLinuxConfig, validateLinuxInstallInputs } from '../src/install-validation.mjs';

const configuration = JSON.parse(await readFile(new URL('../../portable/config/client.example.json', import.meta.url), 'utf8'));
const baseline = JSON.parse(await readFile(new URL('../linux-bootstrap.example.json', import.meta.url), 'utf8'));

test('Linux packaged examples share an exact device/network boot scope', () => {
  assert.deepEqual(bootstrapFromLinuxConfig(configuration), baseline);
  assert.equal(validateLinuxInstallInputs(configuration, baseline).valid, true);
});

for (const [field, mutate] of [
  ['device', (plan) => { plan.deviceId = '20000000-0000-4000-8000-000000000002'; }],
  ['gateway', (plan) => { plan.gateway.address = '198.51.100.12'; }],
  ['user', (plan) => { plan.userUid = 1001; }],
  ['resolver', (plan) => { plan.resolverUid = 194; }],
  ['DNS', (plan) => { plan.dns.servers = ['10.80.0.54']; }],
  ['control tuple', (plan) => { plan.controlEndpoints[0].port = 8443; }],
  ['interface', (plan) => { plan.tunnelInterface = 'stxfrm1'; }],
]) {
  test(`Linux install rejects mismatched ${field} before installation`, () => {
    const changed = structuredClone(baseline); mutate(changed);
    assert.throws(() => validateLinuxInstallInputs(configuration, changed), /must exactly match/u);
  });
}

test('Linux install requires an empty boot baseline and its fixed service state path', () => {
  const changed = structuredClone(baseline);
  changed.applications = [{ id: '20000000-0000-4000-8000-000000000002', address: '10.80.0.2', protocol: 'tcp', port: 443 }];
  assert.throws(() => validateLinuxInstallInputs(configuration, changed), /no application permissions/u);
  assert.throws(() => bootstrapFromLinuxConfig({ ...configuration, stateDirectory: '/var/lib/custom-client' }), /canonical state directory/u);
  assert.throws(() => validateLinuxInstallInputs(configuration, { ...baseline, credential: {} }), /unsupported fields/u);
});

test('Linux install rejects unreachable pinned HTTPS dependencies despite otherwise valid matching scopes', () => {
  const changed = structuredClone(configuration); changed.controlEndpoints.shift();
  assert.throws(() => validateLinuxInstallInputs(changed, bootstrapFromLinuxConfig(changed)), /exact bootstrap control permit/u);
  const missingPin = structuredClone(configuration); delete missingPin.tlsHosts['idp.campus.test'];
  assert.throws(() => validateLinuxInstallInputs(missingPin, bootstrapFromLinuxConfig(missingPin)), /pinned IPv4 address/u);
});
