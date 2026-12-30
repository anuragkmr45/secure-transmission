import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../assurance/run-linux-dataplane-commissioning-guard.mjs', import.meta.url));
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

test('Linux data-plane commissioning guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-linux-dataplane-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.linux-dataplane-commissioning-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.self_checks, 8);
  assert.equal(evidence.contract_summary.required_self_checks, 8);
  assert.ok(evidence.contract_summary.systemd_evidence_requirements >= 8);
  assert.ok(evidence.contract_summary.firewall_kernel_evidence_requirements >= 9);
  assert.ok(evidence.contract_summary.tunnel_gateway_evidence_requirements >= 8);
  assert.ok(evidence.contract_summary.ha_no_bypass_evidence_requirements >= 9);
  assert.ok(evidence.contract_summary.package_evidence_requirements >= 8);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 8);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 8);
  assert.equal(evidence.contract_summary.forbidden_secret_material_evidence_artifacts, 0);
  assert.ok(evidence.checks.length >= 42);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('Linux data-plane commissioning guard source locks production target-host invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.linux-dataplane-commissioning-guard-result\.v1/u);
  assert.match(source, /--contract/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /systemd-ordering/u);
  assert.match(source, /firewall-default-drop/u);
  assert.match(source, /strongswan-ipsec-xfrm-packet-path/u);
  assert.match(source, /ha-n-plus-one-failover/u);
  assert.match(source, /firewallBeforeStrongSwanAndGatewayAgent/u);
  assert.match(source, /linuxXfrmPacketPathExercised/u);
  assert.match(source, /protectedVipDirectAccessDeniedFromEveryNonTunnelClass/u);
  assert.match(source, /expectedRetainedEvidence/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /contract top-level keys exactly match/u);
  assert.match(source, /target-host keys exactly match/u);
  assert.match(source, /self-check row keys exactly match/u);
  assert.match(source, /HA no-bypass evidence keys exactly match/u);
  assert.match(source, /retained evidence keys exactly match/u);
  assert.match(source, /forbidden_secret_material_evidence_artifacts/u);
  assert.match(source, /tunnel profiles, or client bundles/u);
});

test('Linux data-plane commissioning guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-linux-dataplane-site-'));
  const contractPath = join(directory, 'linux-dataplane-target-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../deploy/kubernetes/commissioning/linux-dataplane-target-commissioning.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 10;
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
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 8);
});

test('Linux data-plane commissioning guard rejects duplicate retained evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-linux-dataplane-duplicate-evidence-'));
  const contractPath = join(directory, 'linux-dataplane-target-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/linux-dataplane-target-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-prod-001';
  example.commissioningBatch = 'batch-prod-001';
  example.targetHost.gatewayId = 'gateway-a';
  example.targetHost.nodeName = 'node-a';
  example.targetHost.zone = 'zone-a';
  for (const selfCheck of example.selfChecksRequired) {
    selfCheck.command = `st-${selfCheck.name}-check`;
  }
  example.retainedEvidence.soakReport = example.retainedEvidence.nPlusOneFailoverReport;
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /retained target-host evidence artifact names are unique/u);
});

test('Linux data-plane commissioning guard rejects retained secret-material evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-linux-dataplane-secret-evidence-'));
  const contractPath = join(directory, 'linux-dataplane-target-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/linux-dataplane-target-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-prod-001';
  example.commissioningBatch = 'batch-prod-001';
  example.targetHost.gatewayId = 'gateway-a';
  example.targetHost.nodeName = 'node-a';
  example.targetHost.zone = 'zone-a';
  for (const selfCheck of example.selfChecksRequired) {
    selfCheck.command = `st-${selfCheck.name}-check`;
  }
  example.retainedEvidence.strongSwanIpsecPacketPathLog = 'ipsec-profile-private-key.zip';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /secret material, ACK keys, tunnel profiles, or client bundles/u);
});

test('Linux data-plane commissioning guard rejects completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-linux-dataplane-shortcut-'));
  const contractPath = join(directory, 'linux-dataplane-target-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/linux-dataplane-target-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.siteId = 'site-prod-001';
  example.commissioningBatch = 'batch-prod-001';
  example.assumeNoBypassValidated = true;
  example.targetHost.gatewayId = 'gateway-a';
  example.targetHost.nodeName = 'node-a';
  example.targetHost.zone = 'zone-a';
  example.targetHost.allowOrdinaryWorkloadsDuringMaintenance = true;
  example.commissionedPaths.debugBypassScript = '/usr/local/sbin/allow-direct-backend.sh';
  for (const selfCheck of example.selfChecksRequired) {
    selfCheck.command = `st-${selfCheck.name}-check`;
  }
  example.selfChecksRequired[0].mayMutateWhenSafe = true;
  example.systemdEvidenceRequired.assumeOrderingFromUnitNames = true;
  example.firewallKernelEvidenceRequired.skipNftReadback = true;
  example.tunnelGatewayEvidenceRequired.assumeXfrmHealthy = true;
  example.haNoBypassEvidenceRequired.skipPhysicalAclProof = true;
  example.packageEvidenceRequired.acceptUnsignedHotfix = true;
  example.retainedEvidence.operatorWaiver = 'operator-waiver.json';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /contract top-level keys exactly match/u);
  assert.match(result.stderr, /target-host keys exactly match/u);
  assert.match(result.stderr, /commissioned path keys exactly match/u);
  assert.match(result.stderr, /self-check row keys exactly match/u);
  assert.match(result.stderr, /systemd evidence keys exactly match/u);
  assert.match(result.stderr, /firewall kernel evidence keys exactly match/u);
  assert.match(result.stderr, /tunnel gateway evidence keys exactly match/u);
  assert.match(result.stderr, /HA no-bypass evidence keys exactly match/u);
  assert.match(result.stderr, /package evidence keys exactly match/u);
  assert.match(result.stderr, /retained evidence keys exactly match/u);
});
