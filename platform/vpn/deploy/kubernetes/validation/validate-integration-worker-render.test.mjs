import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const root = new URL('../charts/secure-transmission/', import.meta.url);
const validationRoot = new URL('./', import.meta.url);

const [
  values,
  schema,
  helpers,
  deployment,
  serviceaccounts,
  pdbs,
  networkPolicies,
  ciValues,
  serverEnv,
] = await Promise.all([
  readFile(new URL('values.yaml', root), 'utf8'),
  readFile(new URL('values.schema.json', root), 'utf8'),
  readFile(new URL('templates/_helpers.tpl', root), 'utf8'),
  readFile(new URL('templates/integration-worker-deployment.yaml', root), 'utf8'),
  readFile(new URL('templates/serviceaccounts.yaml', root), 'utf8'),
  readFile(new URL('templates/pdbs.yaml', root), 'utf8'),
  readFile(new URL('templates/networkpolicies.yaml', root), 'utf8'),
  readFile(new URL('ci-values.yaml', validationRoot), 'utf8'),
  readFile(new URL('../../../server/.env.example', import.meta.url), 'utf8'),
]);

test('integration worker chart values and schema retain configurable source contract', () => {
  const parsedSchema = JSON.parse(schema);
  const integrationSource = parsedSchema.$defs.integrationSource.properties;
  const integrationEgressCidr = parsedSchema.$defs.integrationWorker.properties.egressRules.items.properties.cidr;
  assert.equal(integrationSource.algorithms.minItems, 1);
  assert.equal(integrationSource.algorithms.maxItems, 1);
  assert.deepEqual(integrationSource.algorithms.items, { const: 'Ed25519' });
  assert.deepEqual(integrationEgressCidr.allOf[1].not.enum, ['0.0.0.0/0', '::/0']);
  assert.match(values, /integrationWorker:/u);
  assert.match(values, /sources:\s*\n\s+- hexdns\s*\n\s+- hexshield/u);
  assert.match(values, /CHANGE_ME_HEXDNS_MANAGER_OR_PROXY_CIDR/u);
  assert.match(values, /CHANGE_ME_HEXSHIELD_MANAGER_OR_PROXY_CIDR/u);
  assert.match(values, /egressRules:\s*\n\s+- source: hexdns[\s\S]*port: 8443[\s\S]*- source: hexshield[\s\S]*port: 443/u);
  assert.match(schema, /"integrationWorker"/u);
  assert.match(schema, /"integrationSource"/u);
  assert.match(schema, /"minItems": 1/u);
  assert.match(schema, /"snapshotUrl"/u);
  assert.match(schema, /"bootstrapPayloadDigestSha256"/u);
  assert.match(schema, /\^https:\/\/\[\^\/\?#@\]\+\/\[\^\?#\]\*\$/u);
  assert.match(values, /algorithms:\s*\n\s*- Ed25519/u);
  assert.match(values, /hexdns:\s*\n\s+schemaVersion: 1/u);
  assert.match(values, /hexshield:\s*\n\s+schemaVersion: 2/u);
  assert.match(values, /hexdns:[\s\S]*snapshotUrl: https:\/\/[^\s]+:8443\/[\s\S]*hexshield:[\s\S]*projectionScopeSha256:/u);
  assert.match(ciValues, /egressRules:[\s\S]*source: hexdns,[^\n]*port: 8443/u);
  assert.match(ciValues, /egressRules:[\s\S]*source: hexshield,[^\n]*port: 443/u);
  assert.match(ciValues, /hexdns:[\s\S]*snapshotUrl: https:\/\/[^\s]+:8443\/[\s\S]*hexshield:[\s\S]*snapshotUrl: https:\/\/[^\s/:]+\/[\s\S]*projectionScopeSha256:/u);
  assert.doesNotMatch(values, /cidr:\s*(?:0\.0\.0\.0\/0|::\/0)/u);
  assert.doesNotMatch(ciValues, /cidr:\s*(?:0\.0\.0\.0\/0|::\/0)/u);
  assert.match(values, /hexshield:[\s\S]*secure-transmission\/snapshot/u);
  assert.match(schema, /"signingPublicKeySecretKeys"/u);
  assert.match(schema, /"schemaVersion"/u);
  assert.match(schema, /"projectionScopeSha256"/u);
  assert.match(schema, /"nextProjectionScopeSha256"/u);
  assert.match(schema, /"required": \["projectionScopeSha256"\]/u);
  assert.match(serverEnv, /INTEGRATION_HEXDNS_SNAPSHOT_URL=https:\/\/hexdns\.integration\.internal:8443\/api\/v1\/integrations\/secure-transmission\/snapshot/u);
});

test('integration worker deployment uses API image command override and minimal non-secret env', () => {
  assert.match(helpers, /APPLICATION_RUNTIME_REQUIRE_HEXSHIELD/u);
  assert.match(helpers, /APPLICATION_RUNTIME_REQUIRE_HEXDNS/u);
  assert.match(helpers, /APPLICATION_RUNTIME_MAX_SNAPSHOT_AGE_SECONDS/u);
  assert.match(deployment, /name: secure-transmission-integration-worker/u);
  assert.match(deployment, /replicas: \{\{ \.Values\.integrationWorker\.replicas \}\}/u);
  assert.match(deployment, /serviceAccountName: secure-transmission-integration-worker/u);
  assert.match(deployment, /automountServiceAccountToken: false/u);
  assert.match(deployment, /image: \{\{ \.Values\.images\.api \| quote \}\}/u);
  assert.match(deployment, /command: \["node", "dist\/integration-worker\.js"\]/u);
  assert.match(deployment, /--healthcheck/u);
  assert.match(deployment, /readOnlyRootFilesystem: true/u);
  assert.match(deployment, /drop: \["ALL"\]/u);
  assert.match(deployment, /secure-transmission\.integrationWorkerEnv/u);
  assert.doesNotMatch(deployment, /SESSION_SECRET_FILE|FIELD_ENCRYPTION_KEY_FILE|POLICY_SIGNING_PRIVATE_KEY_FILE|TUNNEL_ASSERTION_PRIVATE_KEY_FILE|FIREWALL_POLICY_SIGNING_PRIVATE_KEY_FILE/u);
});

test('integration worker helper mounts only enabled scoped integration trust material and enforces HA/source validation', () => {
  assert.match(helpers, /secure-transmission\.integrationWorkerEnv/u);
  assert.match(helpers, /INTEGRATION_HEXDNS_SNAPSHOT_URL/u);
  assert.match(helpers, /INTEGRATION_HEXDNS_SCHEMA_VERSION/u);
  assert.match(helpers, /INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256/u);
  assert.match(helpers, /INTEGRATION_HEXSHIELD_SNAPSHOT_URL/u);
  assert.match(helpers, /INTEGRATION_HEXSHIELD_SCHEMA_VERSION/u);
  assert.match(helpers, /INTEGRATION_HEXSHIELD_PROJECTION_SCOPE_SHA256/u);
  assert.match(helpers, /INTEGRATION_HEXSHIELD_NEXT_PROJECTION_SCOPE_SHA256/u);
  assert.match(helpers, /INTEGRATION_HEXSHIELD_BOOTSTRAP_PAYLOAD_DIGEST_SHA256/u);
  assert.match(helpers, /secure-transmission\.integrationWorkerSecretVolume/u);
  const helperSlice = helpers.slice(helpers.indexOf('secure-transmission.integrationWorkerSecretVolume'));
  assert.match(helperSlice, /database-password/u);
  assert.match(helperSlice, /database-ca\.crt/u);
  assert.match(helperSlice, /hexdns-api-token/u);
  assert.match(helperSlice, /hexdns-client\.crt/u);
  assert.match(helperSlice, /hexdns-signing/u);
  assert.match(helperSlice, /range \$keyId := \.Values\.integrationWorker\.hexdns\.signingKeyIds/u);
  assert.match(helperSlice, /signingPublicKeySecretKeys/u);
  assert.match(helperSlice, /if has "hexdns" \.Values\.integrationWorker\.sources/u);
  assert.match(helperSlice, /if has "hexshield" \.Values\.integrationWorker\.sources/u);
  assert.doesNotMatch(helperSlice, /policy-signing-private|tunnel-assertion-private|firewall-policy-signing-private|session-secret|field-encryption-key/u);
  assert.match(helpers, /integrationWorker\.replicas must be at least 3/u);
  assert.match(helpers, /integrationWorker\.sources must include at least one supported source/u);
  assert.match(helpers, /integrationWorker HexDNS snapshot URL must be HTTPS/u);
  assert.match(helpers, /HexDNS currently requires signed-data snapshot schemaVersion=1/u);
  assert.match(helpers, /HexShield requires full-envelope snapshot schemaVersion=2/u);
  assert.match(helpers, /egressRules must contain exactly one CIDR\/port rule for each enabled source/u);
  assert.match(helpers, /egress rule for source %s is duplicated/u);
  assert.match(helpers, /egress rule for source %s must not use a default-route CIDR/u);
  assert.match(helpers, /production algorithms must contain exactly Ed25519/u);
  assert.match(helpers, /snapshot URL effective port %d must match its egress rule port %d/u);
  assert.match(helpers, /unset \$sentinelValues\.integrationWorker "hexshield"/u);
  assert.match(helpers, /\$hexdnsActiveKeyMap := dict/u);
  assert.match(helpers, /\$hexshieldActiveKeyMap := dict/u);
  assert.match(helpers, /set \$sentinelValues\.integrationWorker\.hexdns "signingPublicKeySecretKeys" \$hexdnsActiveKeyMap/u);
});

test('integration worker has service account, disruption budget, and egress-only network policy', () => {
  assert.match(serviceaccounts, /name: secure-transmission-integration-worker/u);
  assert.match(serviceaccounts, /automountServiceAccountToken: false/u);
  assert.match(pdbs, /name: secure-transmission-integration-worker/u);
  assert.match(pdbs, /minAvailable: 2/u);
  assert.match(networkPolicies, /name: allow-integration-worker-egress/u);
  assert.match(networkPolicies, /policyTypes: \[Egress\]/u);
  assert.match(networkPolicies, /integrationWorker\.egressRules/u);
  assert.match(networkPolicies, /cidr: \{\{ \.cidr \}\}/u);
  assert.match(networkPolicies, /port: \{\{ \.port \}\}/u);
  assert.match(networkPolicies, /cidr: \{\{ \.Values\.database\.egressCidr \}\}/u);
  assert.doesNotMatch(networkPolicies, /egressAllowedCidrs|egressAllowedTcpPorts/u);
  assert.doesNotMatch(networkPolicies, /allow-integration-worker-ingress/u);
});
