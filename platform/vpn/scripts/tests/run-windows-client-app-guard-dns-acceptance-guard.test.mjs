import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const script = join(root, 'scripts', 'windows', 'run-windows-client-app-guard-dns-acceptance-guard.mjs');
const contract = join(root, 'client', 'windows', 'commissioning', 'windows-client-app-guard-dns-acceptance.example.json');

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
    child.on('close', (code) => resolvePromise({ code, stdout, stderr }));
  });
}

test('Windows app guard/DNS acceptance guard emits machine-readable evidence', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'secure-transmission-app-guard-dns-evidence-'));
  try {
    const evidencePath = join(temp, 'evidence.json');
    const result = await runNode([script, '--output', evidencePath]);
    assert.equal(result.code, 0, result.stderr);
    const evidence = JSON.parse(result.stdout.trim().split(/\r?\n/u).at(-1));
    assert.equal(evidence.kind, 'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.contract_summary.final_executable_inventory_requirements, 8);
    assert.equal(evidence.contract_summary.wfp_ale_application_guard_requirements, 8);
    assert.equal(evidence.contract_summary.user_scope_session_requirements, 8);
    assert.equal(evidence.contract_summary.protected_dns_transition_requirements, 8);
    assert.equal(evidence.contract_summary.dns_abuse_negative_matrix_requirements, 8);
    assert.equal(evidence.contract_summary.retained_evidence_artifacts, 16);
    assert.equal(
      evidence.contract_summary.unique_retained_evidence_artifacts,
      evidence.contract_summary.retained_evidence_artifacts,
    );
    assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
    assert.ok(evidence.checks.length >= 19);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('Windows app guard/DNS guard source locks exact executable, WFP, user-scope, and DNS-abuse invariants', async () => {
  const source = await readFile(script, 'utf8');
  assert.match(source, /installerMaintainedFinalInventorySigned/u);
  assert.match(source, /aleAuthConnectV4AndV6LayersUsed/u);
  assert.match(source, /selectedIdentityModeTested/u);
  assert.match(source, /bootstrapDnsPermitsRemovedAfterProtectedResolverEstablished/u);
  assert.match(source, /dnsExfiltrationToUnapprovedResolversDenied/u);
  assert.match(source, /one network role per executable path/u);
  assert.match(source, /NativeWfpApplicationId\\\.Fingerprint/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
  assert.match(source, /retained Windows app-guard\/DNS evidence artifact names are unique/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /final executable inventory keys exactly match the Windows app-guard\/DNS contract/u);
  assert.match(source, /WFP ALE application guard keys exactly match the Windows app-guard\/DNS contract/u);
  assert.match(source, /user scope and session keys exactly match the Windows app-guard\/DNS contract/u);
  assert.match(source, /protected DNS transition keys exactly match the Windows app-guard\/DNS contract/u);
  assert.match(source, /DNS abuse negative matrix keys exactly match the Windows app-guard\/DNS contract/u);
  assert.match(source, /retained evidence keys exactly match the Windows app-guard\/DNS contract/u);
  assert.match(source, /PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds/u);
});

test('Windows app guard/DNS guard can validate completed site contract with sentinels forbidden', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'secure-transmission-app-guard-dns-'));
  try {
    const siteContract = join(temp, 'windows-client-app-guard-dns-acceptance.site.json');
    const source = await readFile(contract, 'utf8');
    const completed = source
      .replaceAll('CHANGE_ME_SITE_ID', 'site-prod-a')
      .replaceAll('CHANGE_ME_BATCH_ID', 'batch-2026-07-24');
    await mkdir(dirname(siteContract), { recursive: true });
    await writeFile(siteContract, completed);
    const evidencePath = join(temp, 'evidence.json');
    const result = await runNode([script, '--contract', siteContract, '--require-no-sentinels', '--output', evidencePath]);
    assert.equal(result.code, 0, result.stderr);
    const evidence = JSON.parse(result.stdout.trim().split(/\r?\n/u).at(-1));
    assert.equal(evidence.result, 'pass');
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('Windows app guard/DNS guard rejects unknown extra contract keys and retained evidence', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'secure-transmission-app-guard-dns-extra-'));
  try {
    const siteContract = join(temp, 'windows-client-app-guard-dns-acceptance.site.json');
    const evidencePath = join(temp, 'evidence.json');
    const source = JSON.parse(await readFile(contract, 'utf8'));
    source.siteId = 'site-app-guard-extra';
    source.releaseBatchId = 'batch-app-guard-extra';
    source.finalExecutableInventoryRequired.unexpectedInventoryShortcut = true;
    source.wfpAleApplicationGuardRequired.unexpectedWfpShortcut = true;
    source.userScopeAndSessionRequired.unexpectedUserScopeShortcut = true;
    source.protectedDnsTransitionRequired.unexpectedDnsTransitionShortcut = true;
    source.dnsAbuseNegativeMatrixRequired.unexpectedDnsAbuseShortcut = true;
    source.retainedEvidence.unexpectedAppGuardDnsArtifact = 'unexpected-app-guard-dns-evidence.tar.zst';
    await mkdir(dirname(siteContract), { recursive: true });
    await writeFile(siteContract, `${JSON.stringify(source, null, 2)}\n`);

    const result = await runNode([script, '--contract', siteContract, '--require-no-sentinels', '--output', evidencePath]);
    assert.notEqual(result.code, 0);
    const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
    assert.equal(evidence.result, 'fail');

    const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
    assert.ok(failedNames.includes('final executable inventory keys exactly match the Windows app-guard/DNS contract'));
    assert.ok(failedNames.includes('WFP ALE application guard keys exactly match the Windows app-guard/DNS contract'));
    assert.ok(failedNames.includes('user scope and session keys exactly match the Windows app-guard/DNS contract'));
    assert.ok(failedNames.includes('protected DNS transition keys exactly match the Windows app-guard/DNS contract'));
    assert.ok(failedNames.includes('DNS abuse negative matrix keys exactly match the Windows app-guard/DNS contract'));
    assert.ok(failedNames.includes('retained evidence keys exactly match the Windows app-guard/DNS contract'));
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('Windows app guard/DNS guard rejects duplicate and secret-like retained evidence names', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'secure-transmission-app-guard-dns-bad-evidence-'));
  try {
    const siteContract = join(temp, 'windows-client-app-guard-dns-acceptance.site.json');
    const evidencePath = join(temp, 'evidence.json');
    const source = JSON.parse(await readFile(contract, 'utf8'));
    source.siteId = 'site-app-guard-negative';
    source.releaseBatchId = 'batch-app-guard-negative';
    source.retainedEvidence.authenticodePublisherApprovalReport =
      source.retainedEvidence.signedFinalExecutableInventory;
    source.retainedEvidence.signedWindowsAppGuardDnsAcceptance = 'windows-client-secret-material-seed-export.tar';
    await mkdir(dirname(siteContract), { recursive: true });
    await writeFile(siteContract, `${JSON.stringify(source, null, 2)}\n`);

    const result = await runNode([script, '--contract', siteContract, '--require-no-sentinels', '--output', evidencePath]);
    assert.notEqual(result.code, 0);
    const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
    assert.equal(evidence.result, 'fail');
    assert.ok(
      evidence.contract_summary.unique_retained_evidence_artifacts <
        evidence.contract_summary.retained_evidence_artifacts,
    );
    assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 1);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});
