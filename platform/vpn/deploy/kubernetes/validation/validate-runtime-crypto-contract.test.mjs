import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const chart = new URL('../charts/secure-transmission/', import.meta.url);
const [values, schemaSource, helpers, siteValues] = await Promise.all([
  readFile(new URL('values.yaml', chart), 'utf8'),
  readFile(new URL('values.schema.json', chart), 'utf8'),
  readFile(new URL('templates/_helpers.tpl', chart), 'utf8'),
  readFile(new URL('../site-values.example.yaml', import.meta.url), 'utf8'),
]);

test('acceptance defaults select the explicit classical runtime lane', () => {
  assert.match(values, /api:\s*[\s\S]*?runtimeEnvironment: development/u);
  assert.match(values, /releaseArtifactSigning:\s*\n\s+format: legacy/u);
  assert.match(values, /assertionSigning:\s*\n\s+format: legacy\s*\n\s+acceptanceMode: migration/u);
  assert.match(siteValues, /runtimeEnvironment: development/u);
  assert.match(siteValues, /releaseArtifactSigning:\s*\n\s+format: legacy/u);
});

test('API pod receives runtime and signing contract variables', () => {
  assert.match(helpers, /name: NODE_ENV\s*\n\s+value: \{\{ \.Values\.api\.runtimeEnvironment \| quote \}\}/u);
  assert.match(helpers, /RELEASE_ARTIFACT_SIGNING_FORMAT/u);
  assert.match(helpers, /RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON/u);
  assert.match(helpers, /TUNNEL_ASSERTION_SIGNING_FORMAT/u);
  assert.match(helpers, /TUNNEL_ASSERTION_ACCEPTANCE_MODE/u);
  assert.match(helpers, /TUNNEL_ASSERTION_ACCEPTED_ML_DSA65_KEY_IDS/u);
  assert.match(helpers, /TUNNEL_ASSERTION_ML_DSA65_PROVIDER_COMMAND_JSON/u);
});

test('chart schema and render guard reject incomplete production combinations', () => {
  const schema = JSON.parse(schemaSource);
  assert.deepEqual(schema.$defs.api.properties.runtimeEnvironment.enum, ['development', 'production']);
  assert.deepEqual(schema.$defs.releaseArtifactSigning.properties.format.enum, ['legacy', 'v2']);
  assert.deepEqual(schema.$defs.assertionSigning.properties.acceptanceMode.enum, ['migration', 'ga']);
  assert.match(helpers, /production deploymentStage requires api\.runtimeEnvironment=production/u);
  assert.match(helpers, /api\.runtimeEnvironment=production requires api\.releaseArtifactSigning\.format=v2/u);
  assert.match(helpers, /api\.runtimeEnvironment=production requires tunnelBroker\.assertionSigning\.format=v2/u);
  assert.match(helpers, /api\.runtimeEnvironment=production requires tunnelBroker\.assertionSigning\.acceptanceMode=ga/u);
  assert.match(helpers, /acceptedMlDsa65KeyIds must include the active mlDsa65KeyId/u);
});

test('two-host functional demo is explicit, constrained, and production-ineligible', () => {
  const schema = JSON.parse(schemaSource);
  assert.equal(schema.$defs.acceptance.properties.twoHostFunctionalDemo.type, 'boolean');
  assert.equal(schema.$defs.scheduling.properties.minimumFailureDomains.minimum, 2);
  assert.match(values, /acceptance:\s*\r?\n(?:\s*#.*\r?\n)*\s*twoHostFunctionalDemo: false/u);
  assert.match(siteValues, /acceptance:\s*\r?\n(?:\s*#.*\r?\n)*\s*#.*\r?\n\s*twoHostFunctionalDemo: false/u);
  assert.match(helpers, /acceptance\.twoHostFunctionalDemo is allowed only when deploymentStage=acceptance/u);
  assert.match(helpers, /two-host functional acceptance requires scheduling\.minimumFailureDomains=2/u);
  for (const requiredFlag of [
    'externalApiLoadBalancerReady',
    'cniNetworkPolicyEnforcementValidated',
    'offlineRegistryReady',
    'noBypassRoutingValidated',
  ]) {
    assert.match(helpers, new RegExp(requiredFlag, 'u'));
  }
  assert.match(helpers, /three-failure-domain acceptance and production require scheduling\.minimumFailureDomains>=3/u);
});
