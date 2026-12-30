import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../windows/run-windows-client-production-promotion-guard.mjs', import.meta.url));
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

test('Windows client production promotion guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-production-promotion-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.windows-client-production-promotion-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.identity_enrollment_requirements, 8);
  assert.equal(evidence.contract_summary.tunnel_ipsec_requirements, 8);
  assert.equal(evidence.contract_summary.wfp_dns_no_bypass_requirements, 9);
  assert.equal(evidence.contract_summary.package_lifecycle_requirements, 8);
  assert.equal(evidence.contract_summary.operator_acceptance_requirements, 6);
  assert.ok(evidence.contract_summary.retained_evidence_artifacts >= 13);
  assert.equal(
    evidence.contract_summary.unique_retained_evidence_artifacts,
    evidence.contract_summary.retained_evidence_artifacts,
  );
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
  assert.equal(evidence.contract_summary.forbidden_certificate_import_api_hits, 0);
  assert.ok(evidence.checks.length >= 18);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('Windows client production promotion guard source locks final handoff risks', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.windows-client-production-promotion-guard-result\.v1/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /csrOnlyNoPfxNoPasswordDistributionProven/u);
  assert.match(source, /ipsecXfrmPacketPathCapturedOnTargetHardware/u);
  assert.match(source, /nonIpsecTunnelFallbackRejectedInProduction/u);
  assert.match(source, /ipv4Ipv6DnsDohDotDoqQuicLeaksDenied/u);
  assert.match(source, /retainedNativeWfpOperationFaultInjectionCaptured/u);
  assert.match(source, /windows-wfp-retained-native-operation-evidence/u);
  assert.match(source, /localAdminAndHostileDriverBypassAssessmentAccepted/u);
  assert.match(source, /windowsClientProductionPromotionReport/u);
  assert.match(source, /windows-client-production-promotion-evidence/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
  assert.match(source, /forbidden_certificate_import_api_hits/u);
  assert.match(source, /forbiddenCertificateImportApiPattern/u);
  assert.match(source, /X509CertificateLoader\\.LoadPkcs12/u);
  assert.match(source, /X509Certificate2Collection\\.Import/u);
  assert.match(source, /X509KeyStorageFlags/u);
  assert.match(source, /SecureString/u);
  assert.match(source, /password-bearing certificate constructors/u);
  assert.match(source, /retained Windows production-promotion evidence artifact names are unique/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /identity and enrollment promotion keys exactly match the Windows client production contract/u);
  assert.match(source, /tunnel and IPsec promotion keys exactly match the Windows client production contract/u);
  assert.match(source, /WFP, DNS, and no-bypass promotion keys exactly match the Windows client production contract/u);
  assert.match(source, /package lifecycle promotion keys exactly match the Windows client production contract/u);
  assert.match(source, /operator acceptance keys exactly match the Windows client production contract/u);
  assert.match(source, /retained evidence artifacts exactly match the Windows client production contract/u);
  assert.match(source, /PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds/u);
  assert.match(source, /client service commissioned configuration loader rejects unapproved JSON members/u);
  assert.match(source, /no PFX\/password schema fields/u);
  assert.doesNotMatch(source, /openVpnVersionAndDcoDriverApproved/u);
  assert.match(source, /certificate lifecycle client sends only public CSR and TPM-attestation material/u);
  assert.match(source, /TPM key store creates non-exportable LocalMachine Microsoft Platform Crypto Provider keys/u);
  assert.match(source, /WindowsFilteringPlatformKillSwitch\.cs/u);
  assert.match(source, /WindowsFilteringPlatformKillSwitchTests\.cs/u);
  assert.match(source, /bounds controller lock acquisition/u);
  assert.match(source, /Inspect_WhenControllerLockIsRetainedReportsInactiveWithoutWaitingForNativeRpc/u);
  assert.match(source, /wfp_controller_lock_unavailable/u);
  assert.match(source, /WindowsInstallerEvidenceManifest\.cs/u);
  assert.match(source, /ClientServiceConfiguration\.cs/u);
});

test('Windows client production promotion guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-production-promotion-site-'));
  const contractPath = join(directory, 'windows-client-production-promotion.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-production-promotion.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 900;
  const siteContract = example.replace(/"CHANGE_ME[^"]*"/gu, () => {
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

test('Windows client production promotion guard rejects duplicate and secret-like retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-production-promotion-bad-evidence-'));
  const contractPath = join(directory, 'windows-client-production-promotion.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-production-promotion.example.json', import.meta.url)),
    'utf8',
  );
  const siteContract = JSON.parse(example);
  siteContract.siteId = 'site-production-promotion-negative';
  siteContract.releaseBatchId = 'batch-production-promotion-negative';
  siteContract.retainedEvidenceArtifacts[1] = siteContract.retainedEvidenceArtifacts[0];
  siteContract.retainedEvidenceArtifacts[siteContract.retainedEvidenceArtifacts.length - 1] =
    'windows-client-private-key-client-bundle.pfx';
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

test('Windows client production promotion guard rejects unknown extra contract keys and retained artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-windows-production-promotion-extra-'));
  const contractPath = join(directory, 'windows-client-production-promotion.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-production-promotion.example.json', import.meta.url)),
    'utf8',
  );
  const siteContract = JSON.parse(example);
  siteContract.site.siteId = 'site-production-promotion-extra';
  siteContract.site.releaseCandidate = 'batch-production-promotion-extra';
  siteContract.site.acceptedAtUtc = '2026-07-24T00:00:00Z';
  siteContract.identityAndEnrollmentRequired.unexpectedIdentityShortcut = true;
  siteContract.tunnelAndIpsecRequired.unexpectedTunnelShortcut = true;
  siteContract.wfpDnsNoBypassRequired.unexpectedWfpShortcut = true;
  siteContract.packageLifecycleRequired.unexpectedPackageShortcut = true;
  siteContract.operatorAcceptanceRequired.unexpectedOperatorShortcut = true;
  siteContract.retainedEvidenceArtifacts.push('unexpected-windows-production-promotion-artifact.tar.zst');
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');

  const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
  assert.ok(failedNames.includes('identity and enrollment promotion keys exactly match the Windows client production contract'));
  assert.ok(failedNames.includes('tunnel and IPsec promotion keys exactly match the Windows client production contract'));
  assert.ok(failedNames.includes('WFP, DNS, and no-bypass promotion keys exactly match the Windows client production contract'));
  assert.ok(failedNames.includes('package lifecycle promotion keys exactly match the Windows client production contract'));
  assert.ok(failedNames.includes('operator acceptance keys exactly match the Windows client production contract'));
  assert.ok(failedNames.includes('retained evidence artifacts exactly match the Windows client production contract'));
});
