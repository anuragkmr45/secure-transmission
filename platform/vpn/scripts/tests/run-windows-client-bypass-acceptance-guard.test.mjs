import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../windows/run-windows-client-bypass-acceptance-guard.mjs', import.meta.url));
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

test('Windows client bypass acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-bypass-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.windows-client-bypass-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.target_matrix_requirements, 6);
  assert.equal(evidence.contract_summary.wfp_network_bypass_requirements, 12);
  assert.equal(evidence.contract_summary.identity_certificate_tunnel_requirements, 6);
  assert.equal(evidence.contract_summary.installer_operations_requirements, 6);
  assert.ok(evidence.contract_summary.retained_evidence_artifacts >= 18);
  assert.equal(
    evidence.contract_summary.unique_retained_evidence_artifacts,
    evidence.contract_summary.retained_evidence_artifacts,
  );
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
  assert.ok(evidence.checks.length >= 22);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('Windows client bypass acceptance guard source locks bypass vectors', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.windows-client-bypass-acceptance-guard-result\.v1/u);
  assert.match(source, /exactStringSet/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /target matrix keys exactly match the Windows client bypass contract/u);
  assert.match(source, /WFP and network bypass keys exactly match the Windows client bypass contract/u);
  assert.match(source, /identity, certificate, and tunnel keys exactly match the Windows client bypass contract/u);
  assert.match(source, /installer and operations keys exactly match the Windows client bypass contract/u);
  assert.match(source, /retained evidence keys exactly match the Windows client bypass contract/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /earlyBootBfeDownFailsClosed/u);
  assert.match(source, /dohDotDoqQuicDeniedUnlessExplicitlyAllowed/u);
  assert.match(source, /hostileDriverOrUnsupportedKernelTamperHandledByPolicy/u);
  assert.match(source, /ikev2IpsecExactGatewayBindingProof/u);
  assert.match(source, /windowsClientHardwareBypassMatrixReport/u);
  assert.match(source, /windows-client-hardware-bypass-evidence/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
  assert.match(source, /retained Windows bypass evidence artifact names are unique/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds/u);
  assert.doesNotMatch(source, /openVpnDcoExactGatewayBindingProof/u);
});

test('Windows client bypass acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-bypass-site-'));
  const contractPath = join(directory, 'windows-client-bypass-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-bypass-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 300;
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

test('Windows client bypass acceptance guard rejects duplicate and secret-like retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-bypass-bad-evidence-'));
  const contractPath = join(directory, 'windows-client-bypass-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-bypass-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  const siteContract = JSON.parse(example);
  siteContract.siteId = 'site-bypass-negative';
  siteContract.releaseBatchId = 'batch-bypass-negative';
  siteContract.retainedEvidence.signedExecutableInventoryAndAuthenticodeReport =
    siteContract.retainedEvidence.supportedWindowsHardwareMatrix;
  siteContract.retainedEvidence.signedCustomerSecurityAcceptance = 'windows-client-raw-key-seed-bundle.tar';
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

test('Windows client bypass acceptance guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-bypass-unknown-keys-'));
  const contractPath = join(directory, 'windows-client-bypass-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-bypass-acceptance.example.json', import.meta.url)),
    'utf8',
  );
  const siteContract = JSON.parse(example);
  siteContract.siteId = 'site-bypass-unknown-keys';
  siteContract.releaseBatchId = 'batch-bypass-unknown-keys';
  siteContract.targetMatrixRequired.unexpectedTargetShortcut = true;
  siteContract.wfpAndNetworkBypassRequired.unexpectedBypassShortcut = true;
  siteContract.identityCertificateTunnelRequired.unexpectedIdentityTunnelShortcut = true;
  siteContract.installerAndOperationsRequired.unexpectedInstallerOpsShortcut = true;
  siteContract.retainedEvidence.unexpectedBypassArtifact = 'unexpected-bypass-evidence.tar.zst';
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');
  const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
  assert.ok(failedNames.includes('target matrix keys exactly match the Windows client bypass contract'));
  assert.ok(failedNames.includes('WFP and network bypass keys exactly match the Windows client bypass contract'));
  assert.ok(failedNames.includes('identity, certificate, and tunnel keys exactly match the Windows client bypass contract'));
  assert.ok(failedNames.includes('installer and operations keys exactly match the Windows client bypass contract'));
  assert.ok(failedNames.includes('retained evidence keys exactly match the Windows client bypass contract'));
});
