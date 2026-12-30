import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const script = join(root, 'scripts', 'assurance', 'run-external-ha-services-acceptance-guard.mjs');
const contract = join(root, 'deploy', 'kubernetes', 'commissioning', 'external-ha-services-acceptance.example.json');

function runNode(args) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, args, { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolvePromise({ code, stdout, stderr });
    });
  });
}

test('external HA services acceptance guard emits machine-readable evidence', async () => {
  const result = await runNode([script]);
  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(result.stdout.trim().split(/\r?\n/u).at(-1));
  assert.equal(evidence.kind, 'secure-transmission.external-ha-services-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.postgres_requirements, 8);
  assert.equal(evidence.contract_summary.identity_pki_requirements, 8);
  assert.equal(evidence.contract_summary.dns_ntp_requirements, 6);
  assert.equal(evidence.contract_summary.kubernetes_network_requirements, 8);
  assert.equal(evidence.contract_summary.registry_monitoring_backup_requirements, 8);
  assert.equal(evidence.contract_summary.target_matrix_requirements, 5);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 14);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 14);
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
  assert.ok(evidence.checks.length >= 27);
});

test('external HA services guard source locks failover, no-bypass, and dependency fail-closed invariants', async () => {
  const source = await readFile(script, 'utf8');
  assert.match(source, /writerFailoverDuringGatewayPolicyChangeTested/u);
  assert.match(source, /idpOutageAndJwksRotationFailClosedTested/u);
  assert.match(source, /revokedDeviceCertificateDeniedAtEveryBrokerReplica/u);
  assert.match(source, /protectedVipAndBackendDirectAccessDeniedFromAllNonTunnelClasses/u);
  assert.match(source, /dependency fail-closed negative tests/u);
  assert.match(source, /postgres-ha-failover-restore-evidence\.json/u);
  assert.match(source, /dependency-fail-closed-negative-matrix\.json/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /PostgreSQL external HA keys exactly match the external services contract/u);
  assert.match(source, /identity\/PKI keys exactly match the external services contract/u);
  assert.match(source, /DNS\/NTP keys exactly match the external services contract/u);
  assert.match(source, /Kubernetes\/network keys exactly match the external services contract/u);
  assert.match(source, /offline registry\/monitoring\/backup keys exactly match the external services contract/u);
  assert.match(source, /target matrix keys exactly match the external services contract/u);
  assert.match(source, /retained evidence keys exactly match the external services contract/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
});

test('external HA services guard can validate completed site contract with sentinels forbidden', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'secure-transmission-external-ha-'));
  try {
    const siteContract = join(temp, 'external-ha-services-acceptance.site.json');
    const source = await readFile(contract, 'utf8');
    const completed = source
      .replaceAll('CHANGE_ME_SITE_ID', 'site-prod-a')
      .replaceAll('CHANGE_ME_BATCH_ID', 'batch-2026-07-24')
      .replaceAll('CHANGE_ME_EVIDENCE_PATH', 'evidence/external-ha-services/report.json');
    await mkdir(dirname(siteContract), { recursive: true });
    await writeFile(siteContract, completed);
    const result = await runNode([script, '--contract', siteContract, '--require-no-sentinels']);
    assert.equal(result.code, 0, result.stderr);
    const evidence = JSON.parse(result.stdout.trim().split(/\r?\n/u).at(-1));
    assert.equal(evidence.result, 'pass');
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('external HA services guard rejects duplicate retained evidence artifact values', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'secure-transmission-external-ha-duplicate-'));
  try {
    const siteContract = join(temp, 'external-ha-services-acceptance.duplicate.json');
    const example = JSON.parse(await readFile(contract, 'utf8'));
    example.retainedEvidence.idpMfaJwksClaimEvidence = example.retainedEvidence.postgresHaFailoverRestoreEvidence;
    await mkdir(dirname(siteContract), { recursive: true });
    await writeFile(siteContract, `${JSON.stringify(example, null, 2)}\n`);

    const result = await runNode([script, '--contract', siteContract, '--require-no-sentinels']);
    assert.notEqual(result.code, 0);
    assert.match(result.stderr, /retained evidence names every external dependency/u);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('external HA services guard rejects PFX or password retained evidence names', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'secure-transmission-external-ha-pfx-'));
  try {
    const siteContract = join(temp, 'external-ha-services-acceptance.pfx.json');
    const example = JSON.parse(await readFile(contract, 'utf8'));
    example.retainedEvidence.caHsmRaCrlOcspEvidence = 'ca-private-key-password-bundle-report.json';
    await mkdir(dirname(siteContract), { recursive: true });
    await writeFile(siteContract, `${JSON.stringify(example, null, 2)}\n`);

    const result = await runNode([script, '--contract', siteContract, '--require-no-sentinels']);
    assert.notEqual(result.code, 0);
    assert.match(result.stderr, /retained external HA services evidence does not name PFX/u);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('external HA services guard rejects unknown completed-site shortcut keys', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'secure-transmission-external-ha-extra-'));
  try {
    const siteContract = join(temp, 'external-ha-services-acceptance.extra.json');
    const example = JSON.parse(await readFile(contract, 'utf8'));
    example.siteId = 'site-prod-a';
    example.commissioningBatch = 'batch-2026-07-24';
    example.postgresRequired.unreviewedPostgresShortcut = true;
    example.identityPkiRequired.unreviewedIdentityShortcut = true;
    example.dnsNtpRequired.unreviewedDnsShortcut = true;
    example.kubernetesNetworkRequired.unreviewedNetworkShortcut = true;
    example.offlineRegistryMonitoringBackupRequired.unreviewedMonitoringShortcut = true;
    example.targetMatrixRequired.unreviewedTargetMatrixShortcut = true;
    example.retainedEvidence.unreviewedRetainedShortcut = 'external-ha-shortcut-evidence.json';
    await mkdir(dirname(siteContract), { recursive: true });
    await writeFile(siteContract, `${JSON.stringify(example, null, 2)}\n`);

    const result = await runNode([script, '--contract', siteContract, '--require-no-sentinels']);
    assert.notEqual(result.code, 0);
    const evidence = JSON.parse(result.stderr.trim());
    const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
    assert.ok(failedNames.includes('PostgreSQL external HA keys exactly match the external services contract'));
    assert.ok(failedNames.includes('identity/PKI keys exactly match the external services contract'));
    assert.ok(failedNames.includes('DNS/NTP keys exactly match the external services contract'));
    assert.ok(failedNames.includes('Kubernetes/network keys exactly match the external services contract'));
    assert.ok(failedNames.includes('offline registry/monitoring/backup keys exactly match the external services contract'));
    assert.ok(failedNames.includes('target matrix keys exactly match the external services contract'));
    assert.ok(failedNames.includes('retained evidence keys exactly match the external services contract'));
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});
