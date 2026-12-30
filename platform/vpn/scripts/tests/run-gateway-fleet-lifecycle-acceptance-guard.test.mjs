import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../assurance/run-gateway-fleet-lifecycle-acceptance-guard.mjs', import.meta.url));
const root = fileURLToPath(new URL('../..', import.meta.url));

async function runGuard(args) {
  return await new Promise((resolve) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd: root,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

test('gateway fleet lifecycle acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-fleet-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.ok(evidence.contract_summary.fleet_topology_requirements >= 5);
  assert.equal(evidence.contract_summary.admin_lifecycle_requirements, 8);
  assert.ok(evidence.contract_summary.readiness_lease_capacity_requirements >= 6);
  assert.equal(evidence.contract_summary.failover_policy_requirements, 7);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 14);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 14);
  assert.equal(evidence.contract_summary.forbidden_secret_material_evidence_artifacts, 0);
  assert.ok(evidence.checks.length >= 29);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('gateway fleet lifecycle acceptance guard source locks lifecycle vectors', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.gateway-fleet-lifecycle-acceptance-guard-result\.v1/u);
  assert.match(source, /exactStringSet/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /fleet topology keys exactly match the gateway fleet lifecycle contract/u);
  assert.match(source, /admin lifecycle keys exactly match the gateway fleet lifecycle contract/u);
  assert.match(source, /readiness, lease, capacity, and ACK keys exactly match the gateway fleet lifecycle contract/u);
  assert.match(source, /failover policy keys exactly match the gateway fleet lifecycle contract/u);
  assert.match(source, /retained evidence keys exactly match the gateway fleet lifecycle contract/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /adminActivateClearsStaleReadinessUntilHeartbeat/u);
  assert.match(source, /acceptsNewSessionsOnlyWhenActiveReadyLeaseCurrentAckFreshAndBelowCapacity/u);
  assert.match(source, /positiveFiniteNumberAtMost/u);
  assert.match(source, /leaseMaximumSeconds > contract\.readinessLeaseCapacityRequired\.heartbeatIntervalMaximumSeconds/u);
  assert.match(source, /heartbeat_interval_maximum_seconds/u);
  assert.match(source, /gatewayFleetLifecycleFailoverReport/u);
  assert.match(source, /gateway-fleet-lifecycle-evidence/u);
  assert.match(source, /SignedEnvelopeV2 ACK/u);
  assert.match(source, /FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED/u);
  assert.match(source, /firewall_ack_signature_algorithm/u);
  assert.match(source, /expectedRetainedEvidence/u);
  assert.match(source, /forbidden_secret_material_evidence_artifacts/u);
  assert.match(source, /gateway-token\/ACK-key\/client-bundle/u);
  assert.match(source, /requires current MFA administrator evidence before gateway lifecycle mutation/u);
  assert.match(source, /requireSessionPrincipal\\\(request\\\.principal\\\)/u);
  assert.match(source, /rejects gateway lifecycle mutation without current administrator MFA evidence/u);
});

test('gateway fleet lifecycle acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-fleet-site-'));
  const contractPath = join(directory, 'gateway-fleet-lifecycle-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../deploy/kubernetes/commissioning/gateway-fleet-lifecycle-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 400;
  const siteContract = example.replace(/"CHANGE_ME_[A-Z0-9_]+"/gu, () => {
    sentinelIndex += 1;
    return `"site-value-${sentinelIndex}"`;
  });
  await writeFile(contractPath, siteContract, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.checked_files.contract, contractPath);
  assert.equal(evidence.contract_summary.heartbeat_interval_maximum_seconds, 5);
  assert.equal(evidence.contract_summary.lease_maximum_seconds, 20);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 14);
});

test('gateway fleet lifecycle acceptance guard rejects impossible heartbeat and lease bounds', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-fleet-bad-lease-'));
  const contractPath = join(directory, 'gateway-fleet-lifecycle-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/gateway-fleet-lifecycle-acceptance.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-prod-001';
  example.commissioningBatch = 'batch-prod-001';
  example.readinessLeaseCapacityRequired.heartbeatIntervalMaximumSeconds = -1;
  example.readinessLeaseCapacityRequired.leaseMaximumSeconds = 0;
  for (const key of Object.keys(example.retainedEvidence)) {
    example.retainedEvidence[key] = `evidence/${key}.json`;
  }
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /positive finite heartbeat\/lease bounds/u);
});

test('gateway fleet lifecycle acceptance guard rejects duplicate retained evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-fleet-duplicate-evidence-'));
  const contractPath = join(directory, 'gateway-fleet-lifecycle-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/gateway-fleet-lifecycle-acceptance.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-prod-001';
  example.commissioningBatch = 'batch-prod-001';
  example.retainedEvidence.signedPlatformOwnerAcceptance = example.retainedEvidence.signedNetworkOwnerAcceptance;
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /retained evidence artifact names are unique/u);
});

test('gateway fleet lifecycle acceptance guard rejects retained secret-material evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-fleet-secret-evidence-'));
  const contractPath = join(directory, 'gateway-fleet-lifecycle-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/gateway-fleet-lifecycle-acceptance.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-prod-001';
  example.commissioningBatch = 'batch-prod-001';
  example.retainedEvidence.gatewayTokenRevocationLeaseInvalidationReport = 'gateway-token-secrets.json';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /secret material, gateway tokens, ACK keys, or client bundles/u);
});

test('gateway fleet lifecycle acceptance guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-fleet-unknown-keys-'));
  const contractPath = join(directory, 'gateway-fleet-lifecycle-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/gateway-fleet-lifecycle-acceptance.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-prod-001';
  example.commissioningBatch = 'batch-prod-001';
  example.fleetTopologyRequired.unexpectedTopologyShortcut = true;
  example.adminLifecycleRequired.unexpectedLifecycleShortcut = true;
  example.readinessLeaseCapacityRequired.unexpectedReadinessShortcut = true;
  example.failoverPolicyRequired.unexpectedFailoverShortcut = true;
  example.retainedEvidence.unexpectedGatewayFleetShortcut = 'unexpected-gateway-fleet-shortcut.json';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');
  const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
  assert.ok(failedNames.includes('fleet topology keys exactly match the gateway fleet lifecycle contract'));
  assert.ok(failedNames.includes('admin lifecycle keys exactly match the gateway fleet lifecycle contract'));
  assert.ok(failedNames.includes('readiness, lease, capacity, and ACK keys exactly match the gateway fleet lifecycle contract'));
  assert.ok(failedNames.includes('failover policy keys exactly match the gateway fleet lifecycle contract'));
  assert.ok(failedNames.includes('retained evidence keys exactly match the gateway fleet lifecycle contract'));
});
