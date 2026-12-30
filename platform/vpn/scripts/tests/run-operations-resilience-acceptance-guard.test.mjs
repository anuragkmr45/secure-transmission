import assert from 'node:assert/strict';
import { readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtemp } from 'node:fs/promises';
import { test } from 'node:test';
import { spawn } from 'node:child_process';

const scriptPath = fileURLToPath(new URL('../assurance/run-operations-resilience-acceptance-guard.mjs', import.meta.url));
const contractPath = fileURLToPath(new URL('../../deploy/kubernetes/commissioning/operations-resilience-acceptance.example.json', import.meta.url));

test('operations resilience acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-ops-resilience-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await new Promise((resolve) => {
    const child = spawn(process.execPath, [scriptPath, evidencePath], {
      cwd: fileURLToPath(new URL('../..', import.meta.url)),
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

  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.operations-resilience-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.ok(evidence.contract_summary.observability_audit_requirements >= 8);
  assert.ok(evidence.contract_summary.backup_restore_requirements >= 8);
  assert.ok(evidence.contract_summary.rollback_break_glass_requirements >= 8);
  assert.ok(evidence.contract_summary.support_incident_requirements >= 6);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 11);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 11);
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
  assert.ok(evidence.checks.length >= 27);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('operations resilience guard source locks restore, audit, rollback, and support invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.operations-resilience-acceptance-guard-result\.v1/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /auditChainHeadAnchoredToWormOrSiem/u);
  assert.match(source, /postgresRestoreToIsolatedTopologyTested/u);
  assert.match(source, /firewallHighWaterNeverRollsBack/u);
  assert.match(source, /retiredSigningAndAckKeysCannotBeReused/u);
  assert.match(source, /supportBundleRedactsAuthorizationCookiePasswordSecretTokenAndPrivateKey/u);
  assert.match(source, /operationsResilienceAcceptanceGuard/u);
  assert.match(source, /operations-resilience-drill-evidence/u);
  assert.match(source, /operations-observability-dashboard-export\.json/u);
  assert.match(source, /high-water-rollback-negative-test\.json/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /observability\/audit keys exactly match the operations resilience contract/u);
  assert.match(source, /backup\/restore keys exactly match the operations resilience contract/u);
  assert.match(source, /rollback\/break-glass keys exactly match the operations resilience contract/u);
  assert.match(source, /support\/incident keys exactly match the operations resilience contract/u);
  assert.match(source, /retained evidence keys exactly match the operations resilience contract/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
});

test('operations resilience guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-ops-resilience-site-'));
  const siteContractPath = join(directory, 'operations-resilience-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  let sentinelIndex = 1000;
  const replaceSentinels = (value) => {
    if (typeof value === 'string') {
      if (value === 'CHANGE_ME_YYYY-MM-DDTHH:MM:SSZ') {
        return '2026-07-24T00:00:00Z';
      }
      if (value.startsWith('CHANGE_ME')) {
        sentinelIndex += 1;
        return `ACCEPTED-${sentinelIndex}`;
      }
      return value;
    }
    if (Array.isArray(value)) {
      return value.map((item) => replaceSentinels(item));
    }
    if (typeof value === 'object' && value !== null) {
      return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, replaceSentinels(item)]));
    }
    return value;
  };
  await writeFile(siteContractPath, `${JSON.stringify(replaceSentinels(example), null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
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

  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.checked_files.contract, siteContractPath);
  await rm(directory, { recursive: true, force: true });
});

test('operations resilience guard rejects duplicate retained evidence artifact values', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-ops-resilience-duplicate-'));
  const siteContractPath = join(directory, 'operations-resilience-acceptance.duplicate.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.retainedEvidence.alertRuleExport = example.retainedEvidence.observabilityDashboardExport;
  await writeFile(siteContractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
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

  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /retained evidence names every dashboard/u);
  await rm(directory, { recursive: true, force: true });
});

test('operations resilience guard rejects PFX or password retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-ops-resilience-pfx-'));
  const siteContractPath = join(directory, 'operations-resilience-acceptance.pfx.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.retainedEvidence.supportBundleRedactionReport = 'support-private-key-password-bundle-report.json';
  await writeFile(siteContractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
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

  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /retained operations evidence does not name PFX/u);
  await rm(directory, { recursive: true, force: true });
});

test('operations resilience guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-ops-resilience-extra-'));
  const siteContractPath = join(directory, 'operations-resilience-acceptance.extra.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.site = {
    siteId: 'site-prod-a',
    releaseVersion: '2026.07.24',
    acceptedAtUtc: '2026-07-24T00:00:00Z',
  };
  example.observabilityAuditRequired.unreviewedObservabilityShortcut = true;
  example.backupRestoreRequired.unreviewedBackupShortcut = true;
  example.rollbackBreakGlassRequired.unreviewedRollbackShortcut = true;
  example.supportIncidentRequired.unreviewedSupportShortcut = true;
  example.retainedEvidence.unreviewedRetainedShortcut = 'operations-shortcut-evidence.json';
  await writeFile(siteContractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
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

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
  assert.ok(failedNames.includes('observability/audit keys exactly match the operations resilience contract'));
  assert.ok(failedNames.includes('backup/restore keys exactly match the operations resilience contract'));
  assert.ok(failedNames.includes('rollback/break-glass keys exactly match the operations resilience contract'));
  assert.ok(failedNames.includes('support/incident keys exactly match the operations resilience contract'));
  assert.ok(failedNames.includes('retained evidence keys exactly match the operations resilience contract'));
  await rm(directory, { recursive: true, force: true });
});
