import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../windows/run-windows-client-installer-enrollment-acceptance-guard.mjs', import.meta.url));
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

test('Windows client installer/enrollment acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-installer-enrollment-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.ok(evidence.contract_summary.installer_trust_anchor_requirements >= 8);
  assert.ok(evidence.contract_summary.tpm_enrollment_requirements >= 8);
  assert.ok(evidence.contract_summary.certificate_lifecycle_requirements >= 8);
  assert.ok(evidence.contract_summary.package_lifecycle_requirements >= 8);
  assert.ok(evidence.contract_summary.target_matrix_requirements >= 6);
  assert.ok(evidence.contract_summary.retained_evidence_artifacts >= 14);
  assert.equal(
    evidence.contract_summary.unique_retained_evidence_artifacts,
    evidence.contract_summary.retained_evidence_artifacts,
  );
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
  assert.ok(evidence.checks.length >= 32);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('Windows client installer/enrollment guard source locks no-PFX and signed lifecycle invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.windows-client-installer-enrollment-acceptance-guard-result\.v1/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /noPfxPkcs12PrivateKeyOrBundlePasswordDistributed/u);
  assert.match(source, /issuerAndBrokerTrustAnchorsInstalledWithoutUserPrompt/u);
  assert.match(source, /tpmAikOrRaAttestationAcceptedByCaRa/u);
  assert.match(source, /returnedChainValidatesToInstallerTrustAnchor/u);
  assert.match(source, /installUpgradeRepairRollbackAndUninstallExecutedOnTargets/u);
  assert.match(source, /windowsClientInstallerEnrollmentAcceptanceGuard/u);
  assert.match(source, /windows-client-installer-enrollment-evidence/u);
  assert.match(source, /coreEnrollment/u);
  assert.match(source, /clientUi/u);
  assert.match(source, /windows-java'.*'MainView\.fxml/u);
  assert.match(source, /core enrollment API permits only non-exportable TPM-backed public CSR\/attestation enrollment/u);
  assert.match(source, /TPM key store validates issued LocalMachine leaf certificate profile before install/u);
  assert.match(source, /ValidateIssuedLeafForInstallation/u);
  assert.match(source, /Windows client UI tells users passwords and authenticator codes stay in the system browser/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
  assert.match(source, /retained Windows installer\/enrollment evidence artifact names are unique/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /installer trust-anchor keys exactly match the Windows installer\/enrollment contract/u);
  assert.match(source, /TPM enrollment keys exactly match the Windows installer\/enrollment contract/u);
  assert.match(source, /certificate lifecycle keys exactly match the Windows installer\/enrollment contract/u);
  assert.match(source, /package lifecycle keys exactly match the Windows installer\/enrollment contract/u);
  assert.match(source, /target matrix keys exactly match the Windows installer\/enrollment contract/u);
  assert.match(source, /retained evidence keys exactly match the Windows installer\/enrollment contract/u);
  assert.match(source, /PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds/u);
});

test('Windows client installer/enrollment guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-installer-enrollment-site-'));
  const contractPath = join(directory, 'windows-client-installer-enrollment-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-installer-enrollment-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 700;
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

test('Windows client installer/enrollment guard rejects duplicate and secret-like retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-installer-enrollment-bad-evidence-'));
  const contractPath = join(directory, 'windows-client-installer-enrollment-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-installer-enrollment-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  const siteContract = JSON.parse(example);
  siteContract.siteId = 'site-installer-negative';
  siteContract.releaseBatchId = 'batch-installer-negative';
  siteContract.retainedEvidence.trustAnchorInstallAndAclReport =
    siteContract.retainedEvidence.signedInstallerExecutionReport;
  siteContract.retainedEvidence.signedWindowsClientReleaseApproval = 'windows-client-pkcs12-private-key-bundle.pfx';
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

test('Windows client installer/enrollment guard rejects unknown extra contract keys and retained evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-installer-enrollment-extra-'));
  const contractPath = join(directory, 'windows-client-installer-enrollment-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-installer-enrollment-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  const siteContract = JSON.parse(example);
  siteContract.siteId = 'site-installer-extra';
  siteContract.releaseBatchId = 'batch-installer-extra';
  siteContract.installerTrustAnchorRequired.unexpectedTrustAnchorShortcut = true;
  siteContract.tpmEnrollmentRequired.unexpectedTpmShortcut = true;
  siteContract.certificateLifecycleRequired.unexpectedLifecycleShortcut = true;
  siteContract.packageLifecycleRequired.unexpectedPackageShortcut = true;
  siteContract.targetMatrixRequired.unexpectedTargetShortcut = true;
  siteContract.retainedEvidence.unexpectedInstallerEnrollmentArtifact =
    'unexpected-installer-enrollment-evidence.tar.zst';
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');

  const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
  assert.ok(failedNames.includes('installer trust-anchor keys exactly match the Windows installer/enrollment contract'));
  assert.ok(failedNames.includes('TPM enrollment keys exactly match the Windows installer/enrollment contract'));
  assert.ok(failedNames.includes('certificate lifecycle keys exactly match the Windows installer/enrollment contract'));
  assert.ok(failedNames.includes('package lifecycle keys exactly match the Windows installer/enrollment contract'));
  assert.ok(failedNames.includes('target matrix keys exactly match the Windows installer/enrollment contract'));
  assert.ok(failedNames.includes('retained evidence keys exactly match the Windows installer/enrollment contract'));
});
