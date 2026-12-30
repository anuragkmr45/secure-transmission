import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../assurance/run-onprem-dependencies-commissioning-guard.mjs', import.meta.url));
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

test('on-prem dependency commissioning guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-deps-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.onprem-dependencies-commissioning-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.site_prerequisites, 8);
  assert.ok(evidence.contract_summary.postgres_ha_evidence_requirements >= 7);
  assert.ok(evidence.contract_summary.ca_revocation_evidence_requirements >= 7);
  assert.ok(evidence.contract_summary.idp_mfa_evidence_requirements >= 7);
  assert.ok(evidence.contract_summary.dns_ntp_evidence_requirements >= 7);
  assert.ok(evidence.contract_summary.offline_registry_evidence_requirements >= 6);
  assert.ok(evidence.contract_summary.monitoring_audit_evidence_requirements >= 6);
  assert.ok(evidence.contract_summary.network_no_bypass_evidence_requirements >= 7);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 10);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 10);
  assert.equal(evidence.contract_summary.forbidden_secret_material_retained_artifacts, 0);
  assert.ok(evidence.checks.length >= 32);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('on-prem dependency commissioning guard source locks production dependency invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.onprem-dependencies-commissioning-guard-result\.v1/u);
  assert.match(source, /--contract/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /postgresHAReady/u);
  assert.match(source, /migration001Through015Applied/u);
  assert.match(source, /caHAReady/u);
  assert.match(source, /idpMfaHAReady/u);
  assert.match(source, /dnsNtpHAReady/u);
  assert.match(source, /offlineRegistryReady/u);
  assert.match(source, /noBypassRoutingValidated/u);
  assert.match(source, /postgres-ha-failover-report\.json/u);
  assert.match(source, /network-no-bypass-report\.json/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
  assert.match(source, /forbidden_secret_material_retained_artifacts/u);
  assert.match(source, /function exactStringSet/u);
  assert.match(source, /function recordKeysMatchExactly/u);
  assert.match(source, /site prerequisite keys exactly match/u);
  assert.match(source, /PostgreSQL HA evidence keys exactly match/u);
  assert.match(source, /CA\/revocation evidence keys exactly match/u);
  assert.match(source, /IdP\/MFA evidence keys exactly match/u);
  assert.match(source, /DNS\/NTP evidence keys exactly match/u);
  assert.match(source, /offline registry evidence keys exactly match/u);
  assert.match(source, /monitoring\/audit evidence keys exactly match/u);
  assert.match(source, /network no-bypass evidence keys exactly match/u);
  assert.match(source, /retained evidence keys exactly match/u);
  assert.match(source, /site prerequisite %s must be independently completed and acknowledged/u);
});

test('on-prem dependency commissioning guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-deps-site-'));
  const contractPath = join(directory, 'onprem-dependencies-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../deploy/kubernetes/commissioning/onprem-dependencies-commissioning.example.json', import.meta.url)),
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
  await rm(directory, { recursive: true, force: true });
});

test('on-prem dependency commissioning guard rejects duplicate retained evidence values', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-deps-duplicate-'));
  const contractPath = join(directory, 'onprem-dependencies-commissioning.duplicate.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/onprem-dependencies-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.retainedEvidence.postgresRestoreReport = example.retainedEvidence.postgresFailoverReport;
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /retained evidence names every PostgreSQL/u);
  await rm(directory, { recursive: true, force: true });
});

test('on-prem dependency commissioning guard rejects secret-material retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-deps-secret-'));
  const contractPath = join(directory, 'onprem-dependencies-commissioning.secret.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/onprem-dependencies-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.retainedEvidence.caCeremonyRecord = 'ca-private-key-secret-dump.pdf';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /retained on-prem dependency evidence does not name PFX/u);
  await rm(directory, { recursive: true, force: true });
});

test('on-prem dependency commissioning guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-deps-shortcut-'));
  const contractPath = join(directory, 'onprem-dependencies-commissioning.shortcut.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/onprem-dependencies-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.sitePrerequisites.adminApprovedWithoutEvidence = true;
  example.postgresHAEvidenceRequired.skipRestoreBecauseDemoWorked = true;
  example.caRevocationEvidenceRequired.acceptUnprotectedCaPrivateKeys = true;
  example.idpMfaEvidenceRequired.passwordOnlyForAdministrators = true;
  example.dnsNtpEvidenceRequired.allowExternalRecursionForConvenience = true;
  example.offlineRegistryEvidenceRequired.allowInternetPullsDuringOutage = true;
  example.monitoringAuditEvidenceRequired.disableRetentionForStoragePressure = true;
  example.networkNoBypassEvidenceRequired.allowTemporaryBackendDirectAccess = true;
  example.retainedEvidence.operatorShortcutApproval = 'operator-shortcut-approval.pdf';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /site prerequisite keys exactly match/u);
  assert.match(result.stderr, /PostgreSQL HA evidence keys exactly match/u);
  assert.match(result.stderr, /CA\/revocation evidence keys exactly match/u);
  assert.match(result.stderr, /IdP\/MFA evidence keys exactly match/u);
  assert.match(result.stderr, /DNS\/NTP evidence keys exactly match/u);
  assert.match(result.stderr, /offline registry evidence keys exactly match/u);
  assert.match(result.stderr, /monitoring\/audit evidence keys exactly match/u);
  assert.match(result.stderr, /network no-bypass evidence keys exactly match/u);
  assert.match(result.stderr, /retained evidence keys exactly match/u);
  await rm(directory, { recursive: true, force: true });
});
