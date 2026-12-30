import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../assurance/run-target-packet-path-acceptance-guard.mjs', import.meta.url));
const root = fileURLToPath(new URL('../..', import.meta.url));
const exampleContractPath = fileURLToPath(new URL('../../deploy/kubernetes/commissioning/target-packet-path-acceptance.example.json', import.meta.url));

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

function completeSiteContract(example) {
  example.siteId = 'site-prod-001';
  example.commissioningBatch = 'batch-prod-001';
  example.releaseCandidate = 'release-prod-001';
  for (const key of Object.keys(example.performanceThresholds)) {
    if (typeof example.performanceThresholds[key] === 'string') example.performanceThresholds[key] = 25;
  }
  example.retainedEvidenceSha256 = Object.fromEntries(
    Object.keys(example.retainedEvidence).map((key, index) => [key, ((index + 1) % 16).toString(16).repeat(64)]),
  );
  return example;
}

test('target packet-path acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-target-packet-path-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.target-packet-path-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.ok(evidence.contract_summary.gateway_firewall_target_requirements >= 8);
  assert.ok(evidence.contract_summary.windows_client_target_requirements >= 8);
  assert.ok(evidence.contract_summary.traffic_matrix_requirements >= 10);
  assert.ok(evidence.contract_summary.resilience_matrix_requirements >= 10);
  assert.ok(evidence.contract_summary.minimum_concurrent_users >= 300);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 23);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 23);
  assert.equal(evidence.contract_summary.retained_evidence_sha256_artifacts, 0);
  assert.equal(evidence.contract_summary.forbidden_secret_material_evidence_artifacts, 0);
  assert.ok(evidence.checks.length >= 30);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('target packet-path acceptance guard source locks packet-path and no-bypass invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.target-packet-path-acceptance-guard-result\.v1/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /linuxXfrmStatePolicyAndInterfaceRecorded/u);
  assert.match(source, /ikev2Udp500And4500Exposed/u);
  assert.match(source, /protectedAppReachableOnlyThroughTunnel/u);
  assert.match(source, /directVipDeniedFromClientLan/u);
  assert.match(source, /timerRekeySucceedsUnderLoad/u);
  assert.match(source, /ipsecXfrmFailureWithdrawsGatewayAndFailsClosed/u);
  assert.match(source, /clientServiceKillOrCrashMaintainsWfpDeny/u);
  assert.match(source, /targetPacketPathAcceptanceGuard/u);
  assert.match(source, /packet-path-and-ipsec-evidence/u);
  assert.match(source, /thresholdNumber/u);
  assert.match(source, /maximum_p95_added_latency_ms/u);
  assert.match(source, /maximum_rekey_traffic_interruption_ms/u);
  assert.match(source, /expectedRetainedEvidence/u);
  assert.match(source, /topLevelContractKeys/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /contract top-level keys exactly match the target packet-path contract/u);
  assert.match(source, /gateway\/firewall target matrix keys exactly match the target packet-path contract/u);
  assert.match(source, /Windows target matrix keys exactly match the target packet-path contract/u);
  assert.match(source, /traffic matrix keys exactly match the target packet-path contract/u);
  assert.match(source, /resilience matrix keys exactly match the target packet-path contract/u);
  assert.match(source, /performance threshold keys exactly match the target packet-path contract/u);
  assert.match(source, /retained evidence keys exactly match the target packet-path contract/u);
  assert.match(source, /completed site contract includes retainedEvidenceSha256 for target packet-path artifact custody/u);
  assert.match(source, /retainedEvidenceSha256 keys exactly match retained evidence keys in completed site contracts/u);
  assert.match(source, /retainedEvidenceSha256 values are SHA-256 digests in completed site contracts/u);
  assert.match(source, /forbidden_secret_material_evidence_artifacts/u);
  assert.match(source, /retained_evidence_sha256_artifacts/u);
  assert.match(source, /malformed_retained_evidence_sha256_artifacts/u);
  assert.match(source, /OpenVPN profiles, or tunnel keys/u);
  assert.match(source, /collect-linux-target-packet-path-evidence\.mjs/u);
  assert.match(source, /linux-target-packet-path-evidence-collection/u);
  assert.match(source, /target-host-inventory\.json/u);
  assert.match(source, /gateway-strongswan-ipsec-version-report\.json/u);
  assert.match(source, /nftables-conntrack-apply-report\.json/u);
  assert.match(source, /linux-xfrm-ipsec-stxfrm0/u);
  assert.match(source, /collect-windows-client-target-evidence\.mjs/u);
  assert.match(source, /windows-client-target-evidence-collection/u);
  assert.match(source, /windows-target-host-inventory\.json/u);
  assert.match(source, /windows-client-self-check-report\.json/u);
  assert.match(source, /windows-network-wfp-dns-report\.json/u);
  assert.match(source, /windows-certificate-executable-report\.json/u);
  assert.match(source, /Get-AuthenticodeSignature/u);
  assert.match(source, /targetHostFacts/u);
  assert.match(source, /networkWfpDnsFacts/u);
  assert.match(source, /certificateExecutableFacts/u);
  assert.match(source, /localMachineValidPrivateKeyCertificateCount/u);
  assert.match(source, /localMachineValidClientAuthenticationDeviceCertificateCount/u);
  assert.match(source, /localMachineValidDeviceCertificateProfileCount/u);
  assert.match(source, /localMachineTrustedDeviceCertificateProfileCount/u);
  assert.match(source, /EnhancedKeyUsageOids/u);
  assert.match(source, /KeyUsages/u);
  assert.match(source, /BasicConstraintsCertificateAuthority/u);
  assert.match(source, /ChainBuildSucceeded/u);
  assert.match(source, /ChainStatus/u);
  assert.match(source, /SubjectAlternativeName/u);
  assert.match(source, /Get-NetFirewallRule/u);
  assert.match(source, /assemble-target-packet-path-evidence-bundle\.mjs/u);
  assert.match(source, /target-packet-path-evidence-bundle-assembly/u);
  assert.match(source, /--allow-non-production-source-directories/u);
  assert.match(source, /source directories are commissioned target evidence directories/u);
  assert.match(source, /completed site contract provides retainedEvidenceSha256 for every retained packet-path artifact/u);
  assert.match(source, /retainedEvidenceSha256 keys exactly match retainedEvidence keys in completed site contracts/u);
  assert.match(source, /copied retained packet-path artifacts match retainedEvidenceSha256/u);
  assert.match(source, /every retained evidence artifact has exactly one source match/u);
  assert.match(source, /copied every retained evidence artifact into the flat bundle/u);
  assert.match(source, /verify-target-packet-path-evidence-bundle\.mjs/u);
  assert.match(source, /target-packet-path-evidence-bundle-verification/u);
  assert.match(source, /bundle contains every retained packet-path evidence artifact/u);
  assert.match(source, /contract top-level keys exactly match the target packet-path acceptance contract/u);
  assert.match(source, /gateway\\\/firewall target keys exactly match the target packet-path acceptance contract/u);
  assert.match(source, /Windows client target keys exactly match the target packet-path acceptance contract/u);
  assert.match(source, /traffic-matrix keys exactly match the target packet-path acceptance contract/u);
  assert.match(source, /resilience-matrix keys exactly match the target packet-path acceptance contract/u);
  assert.match(source, /performance-threshold keys exactly match the target packet-path acceptance contract/u);
  assert.match(source, /retained-evidence keys exactly match the target packet-path evidence bundle contract/u);
  assert.match(source, /completed site contract retainedEvidenceSha256 is required for packet-path artifact custody/u);
  assert.match(source, /retainedEvidenceSha256 keys exactly match retainedEvidence keys when present/u);
  assert.match(source, /retainedEvidenceSha256 values match copied packet-path evidence artifact bytes/u);
  assert.match(source, /traffic-matrix requirements are all explicitly true/u);
  assert.match(source, /resilience-matrix requirements are all explicitly true/u);
  assert.match(source, /requires strongSwan IKEv2, Linux XFRM readiness, and the stxfrm0 packet path/u);
  assert.match(source, /requires Linux hostname, kernel, OS\\\/interface\\\/route hashes, hash-bound host command evidence, and no failed inventory commands/u);
  assert.match(source, /requiredLinuxHostInventoryCommands/u);
  assert.match(source, /requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission\\.VpnClient services, hash-bound host command evidence, and no failed inventory commands/u);
  assert.match(source, /requires every named Windows client self-check to pass with hash-bound redacted command evidence and no failed self-check list/u);
  assert.match(source, /requiredWindowsSelfChecks/u);
  assert.match(source, /hasRedactedCommandHashEvidence/u);
  assert.match(source, /hasPassedRedactedCommandEvidenceMap/u);
  assert.match(source, /requiredWindowsHostInventoryCommands/u);
  assert.match(source, /requiredWindowsNetworkCommands/u);
  assert.match(source, /requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence/u);
  assert.match(source, /requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service\\\/UI\\\/IKEv2 transport\\\/protected-DNS hash-bound executable command evidence/u);
  assert.match(source, /requires commissioned Windows IKEv2\\\/IPsec driver with recorded version, UDP 500\\\/4500-only binding, and gateway-profile binding/u);
  assert.match(source, /wfpFilterAndDnsTransitionReport records required WFP\\\/protected-DNS no-bypass behavior/u);
  assert.match(source, /monitoringAuditCorrelationReport records required packet\\\/policy\\\/audit correlation behavior/u);
  assert.match(source, /packetCaptureTunnelOnlyReport is a non-empty zstd archive/u);
  assert.match(source, /signedNetworkSecurityAcceptance is a PDF acceptance artifact/u);
  assert.match(source, /directVipBackendDenialMatrix has required CSV headers/u);
  assert.match(source, /directVipBackendDenialMatrix denies client LAN and admin network direct VIP/u);
  assert.match(source, /directVipBackendDenialMatrix records no authorized direct bypass exceptions/u);
  assert.match(source, /entitlementUserDeviceDenialReport records required deny\\\/termination behavior/u);
  assert.match(source, /rekeyUnderLoadReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /gatewayRestartReconnectReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /firewallRestartFailClosedReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /ipsecXfrmFailureWithdrawalReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /nodeLossFailoverReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /policyRemovalEstablishedFlowReport records required deny\\\/termination behavior/u);
  assert.match(source, /certificateRevocationFlowTerminationReport records required deny\\\/termination behavior/u);
  assert.match(source, /clientCrashSleepResumeNoBypassReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /performanceLatencyLossThroughputReport covers at least 300 concurrent users, two protected apps, and sixty minutes/u);
  assert.match(source, /performanceLatencyLossThroughputReport measurements stay within stated thresholds/u);
});

test('target packet-path acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-target-packet-path-site-'));
  const contractPath = join(directory, 'target-packet-path-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const siteContract = completeSiteContract(JSON.parse(await readFile(exampleContractPath, 'utf8')));
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.checked_files.contract, contractPath);
  assert.equal(evidence.contract_summary.maximum_p95_added_latency_ms, 25);
  assert.equal(evidence.contract_summary.maximum_rekey_traffic_interruption_ms, 25);
  assert.equal(evidence.contract_summary.maximum_firewall_apply_latency_ms, 5000);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 23);
  assert.equal(evidence.contract_summary.retained_evidence_sha256_artifacts, 23);
});

test('target packet-path acceptance guard rejects non-numeric completed site thresholds', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-target-packet-path-bad-threshold-'));
  const contractPath = join(directory, 'target-packet-path-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const siteContract = completeSiteContract(JSON.parse(await readFile(exampleContractPath, 'utf8')));
  siteContract.performanceThresholds.maximumP95AddedLatencyMs = 'site-approved-but-not-numeric';
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /numeric latency\/loss\/throughput\/reconnect\/rekey\/firewall\/revocation objectives/u);
});

test('target packet-path acceptance guard rejects completed site contracts without retainedEvidenceSha256', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-target-packet-path-missing-sha256-'));
  const contractPath = join(directory, 'target-packet-path-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const siteContract = completeSiteContract(JSON.parse(await readFile(exampleContractPath, 'utf8')));
  delete siteContract.retainedEvidenceSha256;
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /completed site contract includes retainedEvidenceSha256 for target packet-path artifact custody/u);
});

test('target packet-path acceptance guard rejects malformed completed site retainedEvidenceSha256', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-target-packet-path-malformed-sha256-'));
  const contractPath = join(directory, 'target-packet-path-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const siteContract = completeSiteContract(JSON.parse(await readFile(exampleContractPath, 'utf8')));
  siteContract.retainedEvidenceSha256.targetHostInventory = 'not-a-sha256-digest';
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /retainedEvidenceSha256 values are SHA-256 digests in completed site contracts/u);
});

test('target packet-path acceptance guard rejects duplicate retained evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-target-packet-path-duplicate-evidence-'));
  const contractPath = join(directory, 'target-packet-path-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = completeSiteContract(JSON.parse(await readFile(exampleContractPath, 'utf8')));
  example.retainedEvidence.signedNetworkSecurityAcceptance = example.retainedEvidence.monitoringAuditCorrelationReport;
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /retained packet-path evidence artifact names are unique/u);
});

test('target packet-path acceptance guard rejects retained secret-material evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-target-packet-path-secret-evidence-'));
  const contractPath = join(directory, 'target-packet-path-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = completeSiteContract(JSON.parse(await readFile(exampleContractPath, 'utf8')));
  example.retainedEvidence.packetCaptureTunnelOnlyReport = 'packet-capture-client-bundle-passwords.zip';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /secret material, client bundles, OpenVPN profiles, or tunnel keys/u);
});

test('target packet-path acceptance guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-target-packet-path-extra-keys-'));
  const contractPath = join(directory, 'target-packet-path-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = completeSiteContract(JSON.parse(await readFile(exampleContractPath, 'utf8')));
  example.unreviewedTopLevelShortcut = true;
  example.gatewayFirewallTargets.unreviewedGatewayShortcut = true;
  example.windowsClientTargets.unreviewedWindowsShortcut = true;
  example.trafficMatrixRequired.unreviewedTrafficShortcut = true;
  example.resilienceMatrixRequired.unreviewedResilienceShortcut = true;
  example.performanceThresholds.unreviewedPerformanceShortcut = 1;
  example.retainedEvidence.unreviewedRetainedShortcut = 'unexpected-target-packet-path-shortcut.json';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 1);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
  assert.ok(failedNames.includes('contract top-level keys exactly match the target packet-path contract'));
  assert.ok(failedNames.includes('gateway/firewall target matrix keys exactly match the target packet-path contract'));
  assert.ok(failedNames.includes('Windows target matrix keys exactly match the target packet-path contract'));
  assert.ok(failedNames.includes('traffic matrix keys exactly match the target packet-path contract'));
  assert.ok(failedNames.includes('resilience matrix keys exactly match the target packet-path contract'));
  assert.ok(failedNames.includes('performance threshold keys exactly match the target packet-path contract'));
  assert.ok(failedNames.includes('retained evidence keys exactly match the target packet-path contract'));
});

test('integration client diagnostics use count-only ip calls and fixed report text', async () => {
  const script = await readFile(new URL('../../deploy/local-strongswan/integration-client.sh', import.meta.url), 'utf8');
  const start = script.indexOf('# Aggregate metadata only.');
  assert.ok(start > 0);
  assert.match(script, /exec 3>&1\nexec >\/dev\/null 2>&1/u);
  for (const line of script.split('\n').filter(s => s.includes('>&3'))) {
    assert.doesNotMatch(line, /\$/u);
  }
  // Execute only the diagnostic tail. A shell function replaces ip, so no
  // service, network interface, files or credentials are required.
  const tail = `set -eu
exec 3>&1
exec >/dev/null 2>&1
ip() {
  case "$*" in
    "xfrm state count") printf '%s\\n' "$TEST_SAD";;
    "xfrm policy count") printf '%s\\n' "$TEST_SPD";;
    *) return 78;;
  esac
}
` + script.slice(start);
  const ok = 'SPD IN 1 OUT 1 FWD 0';
  for (const [sad, spd, expected] of [
    ['SAD count 2', ok, 0], ['', ok, 78], ['SAD count 0', ok, 78],
    ['SAD count 2\nSYNTHETIC_KEY', ok, 78], ['SAD count 2', 'SYNTHETIC_ID', 78],
  ]) {
    const result = spawnSync('sh', ['-c', tail], {
      encoding: 'utf8', env: { PATH: process.env.PATH, TEST_SAD: sad, TEST_SPD: spd },
    });
    assert.equal(result.status, expected);
    assert.equal(result.stderr, '');
    assert.equal(result.stdout.startsWith('PASS:'), expected === 0);
    assert.doesNotMatch(result.stdout, /SYNTHETIC/u);
  }
});
