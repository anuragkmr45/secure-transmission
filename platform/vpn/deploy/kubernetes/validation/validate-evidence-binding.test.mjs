import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const validateSiteValues = await readFile(new URL('./validate-site-values.sh', import.meta.url), 'utf8');
const installChart = await readFile(new URL('../offline/install-chart.sh', import.meta.url), 'utf8');
const verifyBundle = await readFile(new URL('../offline/verify-bundle.sh', import.meta.url), 'utf8');
const chartValues = await readFile(new URL('../charts/secure-transmission/values.yaml', import.meta.url), 'utf8');
const siteValuesExample = await readFile(new URL('../site-values.example.yaml', import.meta.url), 'utf8');
const chartSchema = await readFile(new URL('../charts/secure-transmission/values.schema.json', import.meta.url), 'utf8');
const helpers = await readFile(new URL('../charts/secure-transmission/templates/_helpers.tpl', import.meta.url), 'utf8');
const apiDeployment = await readFile(new URL('../charts/secure-transmission/templates/api-deployment.yaml', import.meta.url), 'utf8');
const webDeployment = await readFile(new URL('../charts/secure-transmission/templates/web-deployment.yaml', import.meta.url), 'utf8');

test('site values and schema require acceptance evidence manifest SHA-256', () => {
  assert.match(chartValues, /acceptanceEvidenceManifestSha256: CHANGE_ME_64_HEX_AFTER_ACCEPTANCE_MANIFEST/u);
  assert.match(siteValuesExample, /acceptanceEvidenceManifestSha256: CHANGE_ME_64_HEX_AFTER_ACCEPTANCE_MANIFEST/u);
  assert.match(chartSchema, /"acceptanceEvidenceManifestSha256"/u);
  assert.match(chartSchema, /\^\[a-f0-9\]\{64\}\$/u);
});

test('chart rejects placeholder production manifest hash and annotates pods', () => {
  assert.match(helpers, /production requires a non-placeholder acceptance evidence manifest SHA-256/u);
  assert.match(helpers, /secure-transmission\.acceptanceAnnotations/u);
  assert.match(apiDeployment, /secure-transmission\.acceptanceAnnotations/u);
  assert.match(webDeployment, /secure-transmission\.acceptanceAnnotations/u);
});

test('offline validators compare production site value to actual manifest hash', () => {
  for (const source of [validateSiteValues, installChart]) {
    assert.match(source, /ACCEPTANCE_EVIDENCE_MANIFEST/u);
    assert.match(source, /acceptanceEvidenceManifestSha256/u);
    assert.match(source, /sha256sum "\$\{acceptance_manifest\}"/u);
    assert.match(source, /does not match \$\{acceptance_manifest\}/u);
    assert.match(source, /deployment_stage.*production/us);
  }
});

test('offline validators require cross-platform proof-pack summary verification for proof-pack directory inputs', () => {
  for (const source of [validateSiteValues, installChart]) {
    assert.match(source, /verify-local-proof-pack-summary\.mjs/u);
    assert.match(source, /--summary "\$\{candidate\}\/summary\.json"/u);
    assert.match(source, /proof-pack directory summary\.json must pass cross-platform proof-pack summary verification/u);
  }
});

test('offline validators require and bind the completed external-access contract before production install', () => {
  for (const source of [validateSiteValues, installChart]) {
    assert.match(source, /EXTERNAL_ACCESS_CONTRACT/u);
    assert.match(source, /external-access-commissioning\.site\.json/u);
    assert.match(source, /validate_external_access_contract/u);
    assert.match(source, /run-external-access-contract-guard\.mjs/u);
    assert.match(source, /--contract "\$\{contract\}"/u);
    assert.match(source, /--site-values/u);
    assert.match(source, /--require-no-sentinels/u);
  }
  assert.match(validateSiteValues, /third argument pointing to external-access-commissioning\.site\.json/u);
  assert.match(installChart, /fourth argument pointing to external-access-commissioning\.site\.json/u);
});

test('offline validators reject incomplete production prerequisites, topology, and N+1 capacity before install', () => {
  for (const source of [validateSiteValues, installChart]) {
    assert.match(source, /validate_production_site_invariants/u);
    assert.match(source, /sitePrerequisites/u);
    assert.match(source, /externalApiLoadBalancerReady/u);
    assert.match(source, /production requires at least four tunnelBroker\.gatewayIds/u);
    assert.match(source, /production requires unique tunnelBroker\.gatewayIds/u);
    assert.match(source, /gatewayIds, gatewayPools, and gatewayEndpoints/u);
    assert.match(source, /production gateway pool missing binding/u);
    assert.match(source, /production gateway endpoint missing binding/u);
    assert.match(source, /capacity\.requireNPlusOne=true/u);
    assert.match(source, /capacity\.maxConcurrentAuthorizationsPerGateway/u);
    assert.match(source, /maxConcurrentAuthorizationsPerGateway must not exceed capacity\.sessionsPerGatewayNode/u);
    assert.match(source, /300-session acceptance floor/u);
    assert.match(source, /surviving gateway capacity/u);
  }
  assert.match(chartValues, /maxConcurrentAuthorizationsPerGateway: 100/u);
  assert.match(siteValuesExample, /maxConcurrentAuthorizationsPerGateway: 100/u);
  assert.match(chartSchema, /"maxConcurrentAuthorizationsPerGateway": \{"type": "integer", "minimum": 1\}/u);
  assert.match(helpers, /capacity\.maxConcurrentAuthorizationsPerGateway must not exceed capacity\.sessionsPerGatewayNode/u);
});

test('offline installer renders the locked chart and rejects bypass-prone resources before upgrade', () => {
  assert.match(installChart, /require_site_image_matches_lock/u);
  assert.match(installChart, /site values images\.\$\{values_key\} must exactly match locked runtime reference/u);
  assert.match(installChart, /site values images\.\$\{values_key\} digest must match locked canonical digest/u);
  assert.match(installChart, /require_site_image_matches_lock api secure-transmission-api/u);
  assert.match(installChart, /require_site_image_matches_lock web secure-transmission-web/u);
  assert.match(installChart, /require_site_image_matches_lock firewall secure-transmission-firewall/u);
  assert.match(installChart, /require_site_image_matches_lock gateway secure-transmission-gateway/u);
  assert.match(installChart, /"\$\{helm_bin\}" lint "\$\{bundle\}\/\$\{chart_archive\}"/u);
  assert.match(installChart, /"\$\{helm_bin\}" template secure-transmission "\$\{bundle\}\/\$\{chart_archive\}"/u);
  assert.match(installChart, /--kube-version 1\.36\.3/u);
  assert.match(installChart, /externalIPs is forbidden/u);
  assert.match(installChart, /every workload image must use an immutable @sha256 digest/u);
  assert.match(installChart, /upgrade --install secure-transmission "\$\{bundle\}\/\$\{chart_archive\}"/u);
});

test('offline bundle verifier source-locks bundle custody and required artifact identity checks', () => {
  assert.match(verifyBundle, /declare -A seen_artifact_rows/u);
  assert.match(verifyBundle, /duplicate artifact lock row for \$\{identity\}/u);
  assert.match(verifyBundle, /required_artifact_rows/u);
  for (const identity of [
    'tool:helm',
    'tool:kubeadm-v1.36.3',
    'tool:containerd',
    'chart:secure-transmission-0.1.0',
    'image:secure-transmission-api',
    'image:secure-transmission-web',
    'image:secure-transmission-firewall',
    'image:secure-transmission-gateway',
    'image:site-cni',
  ]) {
    assert.match(verifyBundle, new RegExp(identity.replaceAll('.', '\\.'), 'u'));
  }
  assert.match(verifyBundle, /required artifact lock row missing for \$\{identity\}/u);
  assert.match(verifyBundle, /artifact payload must be a regular, non-symlink file/u);
  assert.match(verifyBundle, /\*\.\.\*\|\*\\\\\*\|\[A-Za-z\]:\*/u);
});
