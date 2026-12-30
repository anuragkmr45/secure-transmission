import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../assurance/run-vpn-ha-traffic-acceptance-guard.mjs', import.meta.url));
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

test('VPN HA traffic acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-vpn-ha-traffic-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.gateway_firewall_workers, 4);
  assert.equal(evidence.contract_summary.failure_domains, 3);
  assert.equal(evidence.contract_summary.sessions_per_gateway_worker_limit, 100);
  assert.equal(evidence.contract_summary.computed_capacity_before_failure, 400);
  assert.equal(evidence.contract_summary.computed_capacity_after_failure, 300);
  assert.equal(evidence.contract_summary.required_sessions_before_failure, 300);
  assert.equal(evidence.contract_summary.required_sessions_after_failure, 300);
  assert.ok(evidence.contract_summary.acceptance_evidence_requirements >= 13);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 15);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 15);
  assert.equal(evidence.contract_summary.forbidden_secret_material_evidence_artifacts, 0);
  assert.ok(evidence.checks.length >= 27);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('VPN HA traffic acceptance guard source locks traffic and failover invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.vpn-ha-traffic-acceptance-guard-result\.v1/u);
  assert.match(source, /exactStringSet/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /topLevelContractKeys/u);
  assert.match(source, /contract top-level keys exactly match the VPN HA traffic contract/u);
  assert.match(source, /topology keys exactly match the VPN HA traffic contract/u);
  assert.match(source, /workload profile keys exactly match the VPN HA traffic contract/u);
  assert.match(source, /performance threshold keys exactly match the VPN HA traffic contract/u);
  assert.match(source, /acceptance evidence keys exactly match the VPN HA traffic contract/u);
  assert.match(source, /retained evidence keys exactly match the VPN HA traffic contract/u);
  assert.match(source, /--contract/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /requiredConcurrentSessionsAfterFailure/u);
  assert.match(source, /capacityAfterFailure/u);
  assert.match(source, /topology capacity math proves configured per-gateway session limits/u);
  assert.match(source, /sharedUdpVipAllowed/u);
  assert.match(source, /requiresReconnectStormAfterGatewayLoss/u);
  assert.match(source, /timerRekeyCompletesUnder300SessionLoad/u);
  assert.match(source, /throughputLatencyPacketLossAndQueueDepthWithinThresholds/u);
  assert.match(source, /twentyFourToSeventyTwoHourSoakCompletedWithoutLeaks/u);
  assert.match(source, /thresholdNumber/u);
  assert.match(source, /maximum_p95_added_latency_ms/u);
  assert.match(source, /maximum_packet_loss_percent/u);
  assert.match(source, /minimum_aggregate_throughput_mbps/u);
  assert.match(source, /expectedRetainedEvidence/u);
  assert.match(source, /forbidden_secret_material_evidence_artifacts/u);
  assert.match(source, /raw tunnel keys/u);
});

test('VPN HA traffic acceptance guard rejects N+1 capacity math that cannot survive gateway loss', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-vpn-ha-traffic-bad-capacity-'));
  const contractPath = join(directory, 'vpn-ha-traffic-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/vpn-ha-traffic-acceptance.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-value-601';
  example.commissioningBatch = 'site-value-602';
  example.workloadProfile.productionEquivalentApplications = 'site-value-603';
  for (const key of Object.keys(example.performanceThresholds)) {
    if (typeof example.performanceThresholds[key] === 'string') example.performanceThresholds[key] = 25;
  }
  example.topology.sessionsPerGatewayWorkerLimit = 75;
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /capacity math proves configured per-gateway session limits/u);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  const capacityCheck = evidence.checks.find((check) =>
    check.name === 'topology capacity math proves configured per-gateway session limits can carry the required pre-failure and post-failure loads',
  );
  assert.equal(capacityCheck.passed, false);
  assert.equal(capacityCheck.details.computedCapacityBeforeFailure, 300);
  assert.equal(capacityCheck.details.computedCapacityAfterFailure, 225);
  assert.equal(capacityCheck.details.requiredConcurrentSessionsAfterFailure, 300);
});

test('VPN HA traffic acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-vpn-ha-traffic-site-'));
  const contractPath = join(directory, 'vpn-ha-traffic-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../deploy/kubernetes/commissioning/vpn-ha-traffic-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 100;
  const siteContract = example.replace(/"CHANGE_ME_NUMERIC_THRESHOLD"/gu, () => '25').replace(/"CHANGE_ME_[A-Z0-9_]+"/gu, () => {
    sentinelIndex += 1;
    return `"site-value-${sentinelIndex}"`;
  });
  await writeFile(contractPath, siteContract, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.checked_files.contract, contractPath);
  assert.equal(evidence.contract_summary.maximum_p95_added_latency_ms, 25);
  assert.equal(evidence.contract_summary.minimum_aggregate_throughput_mbps, 25);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 15);
});

test('VPN HA traffic acceptance guard rejects non-numeric completed site thresholds', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-vpn-ha-traffic-bad-threshold-'));
  const contractPath = join(directory, 'vpn-ha-traffic-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../deploy/kubernetes/commissioning/vpn-ha-traffic-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 200;
  const siteContract = example.replace(/"CHANGE_ME_[A-Z0-9_]+"/gu, () => {
    sentinelIndex += 1;
    return `"site-value-${sentinelIndex}"`;
  });
  await writeFile(contractPath, siteContract, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /numeric latency, loss, throughput, reconnect, queue, and resource ceilings/u);
});

test('VPN HA traffic acceptance guard rejects duplicate retained evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-vpn-ha-traffic-duplicate-evidence-'));
  const contractPath = join(directory, 'vpn-ha-traffic-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/vpn-ha-traffic-acceptance.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-value-301';
  example.commissioningBatch = 'site-value-302';
  example.workloadProfile.productionEquivalentApplications = 'site-value-303';
  for (const key of Object.keys(example.performanceThresholds)) {
    if (typeof example.performanceThresholds[key] === 'string') example.performanceThresholds[key] = 25;
  }
  example.retainedEvidence.signedAcceptanceRecord = example.retainedEvidence.soakReport;
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /retained evidence artifact names are unique/u);
});

test('VPN HA traffic acceptance guard rejects retained secret-material evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-vpn-ha-traffic-secret-evidence-'));
  const contractPath = join(directory, 'vpn-ha-traffic-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/vpn-ha-traffic-acceptance.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-value-401';
  example.commissioningBatch = 'site-value-402';
  example.workloadProfile.productionEquivalentApplications = 'site-value-403';
  for (const key of Object.keys(example.performanceThresholds)) {
    if (typeof example.performanceThresholds[key] === 'string') example.performanceThresholds[key] = 25;
  }
  example.retainedEvidence.timerRekeyUnderLoadReport = 'timer-rekey-openvpn-profile.zip';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /secret material, client bundles, or raw tunnel keys/u);
});

test('VPN HA traffic acceptance guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-vpn-ha-traffic-unknown-keys-'));
  const contractPath = join(directory, 'vpn-ha-traffic-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/vpn-ha-traffic-acceptance.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-value-501';
  example.commissioningBatch = 'site-value-502';
  example.workloadProfile.productionEquivalentApplications = 'site-value-503';
  for (const key of Object.keys(example.performanceThresholds)) {
    if (typeof example.performanceThresholds[key] === 'string') example.performanceThresholds[key] = 25;
  }
  example.unexpectedTopLevelShortcut = true;
  example.topology.unexpectedTopologyShortcut = true;
  example.workloadProfile.unexpectedWorkloadShortcut = true;
  example.performanceThresholds.unexpectedThresholdShortcut = 1;
  example.acceptanceEvidenceRequired.unexpectedEvidenceShortcut = true;
  example.retainedEvidence.unexpectedRetainedShortcut = 'unexpected-vpn-ha-shortcut.json';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');
  const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
  assert.ok(failedNames.includes('contract top-level keys exactly match the VPN HA traffic contract'));
  assert.ok(failedNames.includes('topology keys exactly match the VPN HA traffic contract'));
  assert.ok(failedNames.includes('workload profile keys exactly match the VPN HA traffic contract'));
  assert.ok(failedNames.includes('performance threshold keys exactly match the VPN HA traffic contract'));
  assert.ok(failedNames.includes('acceptance evidence keys exactly match the VPN HA traffic contract'));
  assert.ok(failedNames.includes('retained evidence keys exactly match the VPN HA traffic contract'));
});
