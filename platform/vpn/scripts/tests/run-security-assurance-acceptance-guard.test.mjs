import assert from 'node:assert/strict';
import { readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtemp } from 'node:fs/promises';
import { test } from 'node:test';
import { spawn } from 'node:child_process';

const scriptPath = fileURLToPath(new URL('../assurance/run-security-assurance-acceptance-guard.mjs', import.meta.url));
const contractPath = fileURLToPath(new URL('../../deploy/kubernetes/commissioning/security-assurance-acceptance.example.json', import.meta.url));

test('security assurance acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-security-assurance-'));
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
  assert.equal(evidence.kind, 'secure-transmission.security-assurance-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.ok(evidence.contract_summary.assurance_review_requirements >= 8);
  assert.ok(evidence.contract_summary.penetration_testing_requirements >= 7);
  assert.ok(evidence.contract_summary.key_ceremony_secret_requirements >= 7);
  assert.ok(evidence.contract_summary.failure_rollback_drill_requirements >= 8);
  assert.ok(evidence.contract_summary.risk_customer_acceptance_requirements >= 6);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 20);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 20);
  assert.equal(evidence.contract_summary.forbidden_secret_material_retained_artifacts, 0);
  assert.ok(evidence.checks.length >= 27);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('security assurance acceptance guard source locks final assurance evidence', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.security-assurance-acceptance-guard-result\.v1/u);
  assert.match(source, /systemThreatModelApproved/u);
  assert.match(source, /vpnGatewayFirewallThreatModelApproved/u);
  assert.match(source, /independentCodeReviewComplete/u);
  assert.match(source, /penetration-test-report/u);
  assert.match(source, /key-ceremony-record/u);
  assert.match(source, /ca-signing-key-ceremony-record/u);
  assert.match(source, /gateway-firewall-signing-key-ceremony-record/u);
  assert.match(source, /backup-escrow-restore-destruction-report/u);
  assert.match(source, /emergency-revocation-rotation-drill-report/u);
  assert.match(source, /failure-rollback-drill-report/u);
  assert.match(source, /securityAssuranceKeyCeremonyFailureDrillReport/u);
  assert.match(source, /security_assurance_acceptance_guard/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
  assert.match(source, /forbidden_secret_material_retained_artifacts/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /checked file keys exactly match the security-assurance source contract/u);
  assert.match(source, /contract top-level keys exactly match the security-assurance contract/u);
  assert.match(source, /site keys exactly match the security-assurance contract/u);
  assert.match(source, /assurance review keys exactly match the security-assurance contract/u);
  assert.match(source, /penetration-test keys exactly match the security-assurance contract/u);
  assert.match(source, /key-ceremony and secrets keys exactly match the security-assurance contract/u);
  assert.match(source, /failure and rollback drill keys exactly match the security-assurance contract/u);
  assert.match(source, /risk and customer acceptance keys exactly match the security-assurance contract/u);
});

test('security assurance acceptance guard rejects shortcut contract keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-security-assurance-shortcut-'));
  const siteContractPath = join(directory, 'security-assurance-acceptance.shortcut.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.allowUnsignedCustomerAcceptanceDuringDemo = true;
  example.site.allowPendingAcceptanceEvidenceId = true;
  example.assuranceReviewsRequired.allowUnresolvedCriticalFindingForDemo = true;
  example.penetrationTestingRequired.skipRetestEvidenceForDemo = true;
  example.keyCeremonyAndSecretsRequired.allowUnwitnessedKeyCeremonyForDemo = true;
  example.failureRollbackDrillsRequired.skipBreakGlassDrillForDemo = true;
  example.riskAndCustomerAcceptanceRequired.allowExpiredRiskExceptionForDemo = true;
  await writeFile(siteContractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', siteContractPath, '--output', evidencePath],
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
  const evidence = JSON.parse(result.stderr);
  for (const name of [
    'contract top-level keys exactly match the security-assurance contract',
    'site keys exactly match the security-assurance contract',
    'assurance review keys exactly match the security-assurance contract',
    'penetration-test keys exactly match the security-assurance contract',
    'key-ceremony and secrets keys exactly match the security-assurance contract',
    'failure and rollback drill keys exactly match the security-assurance contract',
    'risk and customer acceptance keys exactly match the security-assurance contract',
  ]) {
    assert.equal(evidence.checks.find((check) => check.name === name)?.passed, false);
  }
  assert.equal(
    evidence.checks.find((check) => check.name === 'all assurance review requirements are retained')?.passed,
    true,
  );
  await rm(directory, { recursive: true, force: true });
});

test('security assurance acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-security-assurance-site-'));
  const siteContractPath = join(directory, 'security-assurance-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  let sentinelIndex = 1000;
  const replaceSentinels = (value) => {
    if (typeof value === 'string') {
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

test('security assurance acceptance guard rejects duplicate retained evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-security-assurance-duplicate-'));
  const siteContractPath = join(directory, 'security-assurance-acceptance.duplicate.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.retainedEvidenceArtifacts = [
    ...example.retainedEvidenceArtifacts,
    example.retainedEvidenceArtifacts[0],
  ];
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
  assert.match(result.stderr, /retained artifacts name every threat model/u);
  await rm(directory, { recursive: true, force: true });
});

test('security assurance acceptance guard rejects secret-material retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-security-assurance-secret-'));
  const siteContractPath = join(directory, 'security-assurance-acceptance.secret.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.retainedEvidenceArtifacts = example.retainedEvidenceArtifacts.map((artifact) => (
    artifact === 'backup-escrow-restore-destruction-report.pdf'
      ? 'backup-escrow-raw-secret-dump.pdf'
      : artifact
  ));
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
  assert.match(result.stderr, /retained security-assurance evidence does not name PFX/u);
  await rm(directory, { recursive: true, force: true });
});
