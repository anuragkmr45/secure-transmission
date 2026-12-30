import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('./validate-acceptance-demo-render.ps1', import.meta.url), 'utf8');
const helpers = await readFile(
  new URL('../charts/secure-transmission/templates/_helpers.tpl', import.meta.url),
  'utf8',
);
const service = await readFile(
  new URL('../charts/secure-transmission/templates/web-service.yaml', import.meta.url),
  'utf8',
);
const nginx = await readFile(new URL('../../nginx/site.conf.template', import.meta.url), 'utf8');

test('acceptance demo validator checks the complete identity environment and conditional secrets', () => {
  for (const name of [
    'DEMO_BOOTSTRAP_ENABLED',
    'DEMO_CLIENT_DOWNLOAD_ROOT',
    'DEMO_LAN_CIDR',
    'DEMO_OIDC_REDIRECT_URIS',
    'DEVICE_CERTIFICATE_CA_ENABLED',
    'DEVICE_CERTIFICATE_CA_CERTIFICATE_FILE',
    'DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE',
    'DEVICE_CERTIFICATE_CA_KEY_ID',
    'DEVICE_CERTIFICATE_BOOTSTRAP_HMAC_SECRET_FILE',
    'DEVICE_CERTIFICATE_CA_LEAF_VALIDITY_DAYS',
    'DEVICE_CERTIFICATE_CA_CRL_VALIDITY_HOURS',
    'DEVICE_CERTIFICATE_ATTESTATION_VERIFIER',
    'DEVICE_CERTIFICATE_CA_ALLOW_UNATTESTED_DEMO_ISSUANCE',
  ]) {
    assert.match(source, new RegExp(name));
    assert.match(helpers, new RegExp(name));
  }
  assert.match(source, /demo-device-ca\.crt/u);
  assert.match(source, /demo-device-ca\.key/u);
  assert.match(source, /demo-device-bootstrap-hmac-secret/u);
  assert.match(source, /st-windows-client-release/u);
  assert.match(source, /read-only client release mount/u);
  assert.match(source, /DEVICE_POSTURE_MAX_AGE_SECONDS/u);
  assert.match(helpers, /DEVICE_POSTURE_MAX_AGE_SECONDS/u);
});

test('acceptance demo validator proves positive render and fail-closed combinations', () => {
  assert.match(source, /positive_two_host_demo/u);
  assert.match(source, /production demo bootstrap/u);
  assert.match(source, /demo bootstrap without two-host lane/u);
  assert.match(source, /partial demo CA enablement/u);
  assert.match(source, /latent unattested device CA/u);
  assert.match(source, /demo bootstrap without client release PVC/u);
  assert.match(source, /access\/admin NodePort collision/u);
  assert.match(source, /access\/broker NodePort collision/u);
  assert.match(source, /PostgreSQL TLS verification downgrade/u);
  assert.match(source, /ambiguous PostgreSQL TLS server name/u);
  assert.match(source, /--network=none/u);
});

test('enrolled-device access edge is isolated and PROXY-v2 aware', () => {
  assert.match(service, /name: secure-transmission-access[\s\S]*targetPort: access-https[\s\S]*nodePort: \{\{ \.Values\.accessIngress\.nodePort \}\}/u);
  assert.match(source, /Admin target isolation was lost/u);
  assert.match(source, /Broker target isolation was lost/u);
  assert.match(source, /Access Service crossed an administrator\/broker socket boundary/u);
  assert.match(nginx, /listen 8443 ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\} default_server;/u);
  assert.match(nginx, /listen 8443 ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\};/u);
  assert.match(nginx, /include \/tmp\/nginx\/edge-real-ip\.conf;/u);
});
