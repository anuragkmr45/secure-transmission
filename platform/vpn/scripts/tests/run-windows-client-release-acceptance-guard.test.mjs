import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../windows/run-windows-client-release-acceptance-guard.mjs', import.meta.url));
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

test('Windows client release acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-release-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.windows-client-release-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.package_acceptance_requirements, 10);
  assert.equal(evidence.contract_summary.identity_certificate_acceptance_requirements, 8);
  assert.equal(evidence.contract_summary.network_bypass_acceptance_requirements, 8);
  assert.equal(evidence.contract_summary.tunnel_acceptance_requirements, 8);
  assert.ok(evidence.contract_summary.retained_evidence_artifacts >= 12);
  assert.equal(
    evidence.contract_summary.unique_retained_evidence_artifacts,
    evidence.contract_summary.retained_evidence_artifacts,
  );
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
  assert.ok(evidence.checks.length >= 16);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('Windows client release acceptance guard source locks release blockers', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.windows-client-release-acceptance-guard-result\.v1/u);
  assert.match(source, /--contract/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /signedMsi/u);
  assert.match(source, /tpmAikAttestationAcceptedByRa/u);
  assert.match(source, /earlyBootAndBfeDownFailClosed/u);
  assert.match(source, /reviewedIkev2IpsecAdapter/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
  assert.match(source, /retained Windows release evidence artifact names are unique/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /package acceptance keys exactly match the Windows client release contract/u);
  assert.match(source, /identity\/certificate acceptance keys exactly match the Windows client release contract/u);
  assert.match(source, /network bypass acceptance keys exactly match the Windows client release contract/u);
  assert.match(source, /tunnel acceptance keys exactly match the Windows client release contract/u);
  assert.doesNotMatch(source, /reviewedOpenVpnDcoAdapter/u);
  assert.match(source, /PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds/u);
});

test('Windows client release acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-release-site-'));
  const contractPath = join(directory, 'windows-client-release-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-release-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 200;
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
});

test('Windows client release acceptance guard rejects duplicate and secret-like retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-release-bad-evidence-'));
  const contractPath = join(directory, 'windows-client-release-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-release-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  const siteContract = JSON.parse(example);
  siteContract.siteId = 'site-release-negative';
  siteContract.releaseBatchId = 'batch-release-negative';
  siteContract.retainedEvidence.authenticodePublisherReport =
    siteContract.retainedEvidence.signedMsiVerificationReport;
  siteContract.retainedEvidence.signedReleaseApproval = 'windows-client-client-bundle-password-export.pfx';
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');
  assert.ok(
    evidence.contract_summary.unique_retained_evidence_artifacts <
      evidence.contract_summary.retained_evidence_artifacts,
  );
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 1);
});

test('Windows client release acceptance guard rejects unknown extra contract keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-release-extra-'));
  const contractPath = join(directory, 'windows-client-release-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-release-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  const siteContract = JSON.parse(example);
  siteContract.siteId = 'site-release-extra';
  siteContract.releaseBatchId = 'batch-release-extra';
  siteContract.packageAcceptanceRequired.unexpectedPackageShortcut = true;
  siteContract.identityCertificateAcceptanceRequired.unexpectedIdentityShortcut = true;
  siteContract.networkBypassAcceptanceRequired.unexpectedBypassShortcut = true;
  siteContract.tunnelAcceptanceRequired.unexpectedTunnelShortcut = true;
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');

  const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
  assert.ok(failedNames.includes('package acceptance keys exactly match the Windows client release contract'));
  assert.ok(failedNames.includes('identity/certificate acceptance keys exactly match the Windows client release contract'));
  assert.ok(failedNames.includes('network bypass acceptance keys exactly match the Windows client release contract'));
  assert.ok(failedNames.includes('tunnel acceptance keys exactly match the Windows client release contract'));
});
