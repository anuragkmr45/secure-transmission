import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { assembleTargetPacketPathEvidenceBundle, writeAssemblyResult } from '../assurance/assemble-target-packet-path-evidence-bundle.mjs';

const contractPath = fileURLToPath(new URL('../../deploy/kubernetes/commissioning/target-packet-path-acceptance.example.json', import.meta.url));
const sourceText = await readFile(new URL('../assurance/assemble-target-packet-path-evidence-bundle.mjs', import.meta.url), 'utf8');

function sha256Buffer(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function redactedCommandEvidence(seed) {
  return {
    command: 'powershell.exe',
    args: [],
    exitCode: 0,
    timedOut: false,
    stdoutSha256: seed.repeat(64),
    stderrSha256: '0'.repeat(64),
    stdoutBytes: 32,
    stderrBytes: 0,
    passed: true,
  };
}

const machineReports = {
  'target-host-inventory.json': {
    kind: 'secure-transmission.linux-target-host-inventory.v1',
    result: 'pass',
    hostname: 'vpn-gw-01',
    kernel: 'Linux 6.8.0 secure-transmission x86_64',
    os_release_sha256: 'a'.repeat(64),
    interface_inventory_sha256: 'b'.repeat(64),
    route_inventory_sha256: 'c'.repeat(64),
    failed_required_commands: [],
    hostInventoryCommands: {
      hostname: redactedCommandEvidence('1'),
      ipAddr: redactedCommandEvidence('2'),
      ipRoute: redactedCommandEvidence('3'),
      uname: redactedCommandEvidence('4'),
    },
  },
  'gateway-strongswan-ipsec-version-report.json': {
    kind: 'secure-transmission.gateway-strongswan-ipsec-version-report.v1',
    result: 'pass',
    xfrm: {
      required: true,
      ready: true,
      interfaceIsXfrm: true,
    },
    ikev2_only: true,
    target_packet_path: 'linux-xfrm-ipsec-stxfrm0',
  },
  'nftables-conntrack-apply-report.json': {
    kind: 'secure-transmission.nftables-conntrack-apply-report.v1',
    result: 'pass',
    systemd: {
      firewall: {
        active: true,
        enabled: true,
      },
      gatewayAgent: {
        active: true,
        enabled: true,
      },
      strongSwan: {
        active: true,
        enabled: true,
      },
    },
  },
  'windows-target-host-inventory.json': {
    kind: 'secure-transmission.windows-target-host-inventory.v1',
    result: 'pass',
    computerInfoSha256: '1'.repeat(64),
    tpmSha256: '2'.repeat(64),
    secureBootSha256: '3'.repeat(64),
    servicesSha256: '4'.repeat(64),
    targetHostFacts: {
      computerInfoRecorded: true,
      tpm: {
        present: true,
        ready: true,
        enabled: true,
        activated: true,
      },
      secureBoot: {
        enabled: true,
      },
      servicesRecorded: true,
      bfeServiceReady: true,
      bfeService: {
        name: 'BFE',
        status: 'Running',
        startType: 'Automatic',
        running: true,
        automatic: true,
      },
      secureTransmissionClientServiceReady: true,
      secureTransmissionServices: [
        {
          name: 'SecureTransmission.VpnClient',
          status: 'Running',
          startType: 'Automatic',
          running: true,
          automatic: true,
        },
      ],
    },
    failed_required_commands: [],
    inventoryCommands: {
      computerInfo: redactedCommandEvidence('1'),
      secureBoot: redactedCommandEvidence('2'),
      services: redactedCommandEvidence('3'),
      tpm: redactedCommandEvidence('4'),
    },
  },
  'windows-client-self-check-report.json': {
    kind: 'secure-transmission.windows-client-self-check-report.v1',
    result: 'pass',
    required: true,
    selfChecks: [
      { name: 'configuration', passed: true, stdoutSha256: '1'.repeat(64), stderrSha256: '0'.repeat(64), stdoutBytes: 36, stderrBytes: 0 },
      { name: 'wfp', passed: true, stdoutSha256: '2'.repeat(64), stderrSha256: '0'.repeat(64), stdoutBytes: 26, stderrBytes: 0 },
      { name: 'executable-inventory', passed: true, stdoutSha256: '3'.repeat(64), stderrSha256: '0'.repeat(64), stdoutBytes: 44, stderrBytes: 0 },
      { name: 'service-context', passed: true, stdoutSha256: '4'.repeat(64), stderrSha256: '0'.repeat(64), stdoutBytes: 38, stderrBytes: 0 },
      { name: 'wts-session', passed: true, stdoutSha256: '5'.repeat(64), stderrSha256: '0'.repeat(64), stdoutBytes: 34, stderrBytes: 0 },
      { name: 'tpm-key-lifecycle', passed: true, stdoutSha256: '6'.repeat(64), stderrSha256: '0'.repeat(64), stdoutBytes: 42, stderrBytes: 0 },
      { name: 'installer-manifest', passed: true, stdoutSha256: '7'.repeat(64), stderrSha256: '0'.repeat(64), stdoutBytes: 42, stderrBytes: 0 },
    ],
    failedSelfChecks: [],
  },
  'windows-network-wfp-dns-report.json': {
    kind: 'secure-transmission.windows-network-wfp-dns-report.v1',
    networkAdaptersSha256: 'a'.repeat(64),
    routesSha256: 'b'.repeat(64),
    dnsServersSha256: 'c'.repeat(64),
    wfpPolicySha256: 'd'.repeat(64),
    networkWfpDnsFacts: {
      networkAdaptersRecorded: true,
      routesRecorded: true,
      dnsServersRecorded: true,
      wfpPolicyRecorded: true,
      secureTransmissionWfpRuleCount: 8,
      protectedDnsInterfacesRecorded: true,
    },
    networkCommands: {
      dnsServers: redactedCommandEvidence('1'),
      networkAdapters: redactedCommandEvidence('2'),
      routes: redactedCommandEvidence('3'),
      wfpPolicy: redactedCommandEvidence('4'),
    },
  },
  'windows-certificate-executable-report.json': {
    kind: 'secure-transmission.windows-certificate-executable-report.v1',
    result: 'pass',
    localMachineCertificatesSha256: 'e'.repeat(64),
    executableEvidenceProvided: ['dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable'],
    requiredExecutableEvidence: ['dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable'],
    missingExecutableEvidence: [],
    unsignedExecutableEvidence: [],
    executableEvidence: {
      dnsResolverExecutable: redactedCommandEvidence('1'),
      serviceExecutable: redactedCommandEvidence('3'),
      tunnelTransportExecutable: redactedCommandEvidence('2'),
      uiExecutable: redactedCommandEvidence('4'),
    },
    certificateExecutableFacts: {
      localMachineCertificateInventoryRecorded: true,
      localMachineCertificatesWithPrivateKeyCount: 1,
      localMachineValidPrivateKeyCertificateCount: 1,
      localMachineClientAuthenticationCertificateCount: 1,
      localMachineDeviceBoundCertificateCount: 1,
      localMachineValidClientAuthenticationDeviceCertificateCount: 1,
      localMachineDigitalSignatureCertificateCount: 1,
      localMachineEndEntityCertificateCount: 1,
      localMachineValidDeviceCertificateProfileCount: 1,
      localMachineTrustedDeviceCertificateProfileCount: 1,
      requiredExecutableEvidence: ['dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable'],
      executableEvidenceComplete: true,
      allRequiredExecutableEvidenceProvided: true,
      missingExecutableEvidence: [],
      signedExecutableEvidenceCount: 4,
      signedExecutableEvidenceComplete: true,
      unsignedExecutableEvidence: [],
      failedExecutableEvidence: [],
    },
  },
  'windows-client-ipsec-version-report.json': {
    kind: 'secure-transmission.windows-client-ipsec-version-report.v1',
    result: 'pass',
    ikev2IpsecDriver: {
      required: true,
      commissioned: true,
      versionRecorded: true,
      udp500And4500Only: true,
    },
    gatewayProfileBound: true,
  },
  'packet-capture-tunnel-only-report.tar.zst': Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01, 0x02, 0x03]),
  'direct-vip-backend-denial-matrix.csv': [
    'source_class,destination_class,observed_result,exception_authorized',
    'client_lan,protected_vip,denied,false',
    'client_lan,protected_backend,denied,false',
    'admin_network,protected_vip,denied,false',
    'admin_network,protected_backend,denied,false',
    '',
  ].join('\n'),
  'wfp-filter-dns-transition-report.json': {
    kind: 'secure-transmission.wfp-filter-dns-transition-report.v1',
    result: 'pass',
    finalWfpFiltersApplied: true,
    allProcessProtectedEndpointBlockApplied: true,
    protectedDnsResolversApplied: true,
    rollbackOnPartialFailureVerified: true,
    dnsLeakDeniedBeforeTunnelAndAfterDisconnect: true,
    encryptedDnsAndQuicBypassDenied: true,
  },
  'entitlement-user-device-denial-report.json': {
    kind: 'secure-transmission.entitlement-user-device-denial-report.v1',
    result: 'pass',
    nonEntitledUserDeniedThroughTunnel: true,
    nonEntitledDeviceDeniedThroughTunnel: true,
    deniedResponsesExposeNoBackendPool: true,
  },
  'rekey-under-load-report.json': {
    kind: 'secure-transmission.rekey-under-load-report.v1',
    result: 'pass',
    timerRekeyTriggeredUnderLoad: true,
    trafficSucceededBeforeRekey: true,
    trafficSucceededAfterRekey: true,
    noClassicalOnlyFallbackObserved: true,
  },
  'gateway-restart-reconnect-report.json': {
    kind: 'secure-transmission.gateway-restart-reconnect-report.v1',
    result: 'pass',
    gatewayRestartObserved: true,
    clientsReconnectedOrFailedClosed: true,
    freshGatewayBoundAssertionsUsed: true,
    noDirectBypassDuringRestart: true,
  },
  'firewall-restart-fail-closed-report.json': {
    kind: 'secure-transmission.firewall-restart-fail-closed-report.v1',
    result: 'pass',
    firewallRestartObserved: true,
    defaultDropDuringRestart: true,
    recoveredOnlyAfterPolicyApply: true,
    noBypassDuringRestart: true,
  },
  'ipsec-xfrm-failure-withdrawal-report.json': {
    kind: 'secure-transmission.ipsec-xfrm-failure-withdrawal-report.v1',
    result: 'pass',
    xfrmFailureObserved: true,
    gatewayEndpointWithdrawn: true,
    newConnectionsDenied: true,
    existingFlowsTerminatedOrFailedClosed: true,
  },
  'node-loss-failover-report.json': {
    kind: 'secure-transmission.node-loss-failover-report.v1',
    result: 'pass',
    nodeLossObserved: true,
    clientsReconnectedToDifferentGateway: true,
    staleEndpointNotAdvertised: true,
    noBypassDuringFailover: true,
  },
  'policy-removal-established-flow-report.json': {
    kind: 'secure-transmission.policy-removal-established-flow-report.v1',
    result: 'pass',
    policyEpochAdvanced: true,
    newDisallowedFlowsDenied: true,
    establishedDisallowedFlowsTerminated: true,
    conntrackEntriesRemoved: true,
  },
  'certificate-revocation-flow-termination-report.json': {
    kind: 'secure-transmission.certificate-revocation-flow-termination-report.v1',
    result: 'pass',
    revokedCertificateThumbprintRecorded: true,
    affectedFlowsTerminated: true,
    newConnectionsDenied: true,
    gatewayLeaseOrSessionInvalidated: true,
  },
  'client-crash-sleep-resume-no-bypass-report.json': {
    kind: 'secure-transmission.client-crash-sleep-resume-no-bypass-report.v1',
    result: 'pass',
    serviceCrashMaintainedWfpDeny: true,
    sleepResumeMaintainedWfpDeny: true,
    adapterChangeMaintainedWfpDeny: true,
    noDirectProtectedAccessObserved: true,
  },
  'performance-latency-loss-throughput-report.json': {
    kind: 'secure-transmission.performance-latency-loss-throughput-report.v1',
    result: 'pass',
    concurrentUsers: 300,
    protectedApplications: 2,
    trafficDurationMinutes: 60,
    measurements: {
      p95AddedLatencyMs: 8,
      packetLossPercent: 0.01,
      aggregateThroughputMbps: 1000,
      reconnectObjectiveSeconds: 15,
      rekeyTrafficInterruptionMs: 250,
      firewallApplyLatencyMs: 500,
      revocationLatencyMs: 750,
    },
    thresholds: {
      maximumP95AddedLatencyMs: 10,
      maximumPacketLossPercent: 0.1,
      minimumAggregateThroughputMbps: 900,
      maximumReconnectObjectiveSeconds: 30,
      maximumRekeyTrafficInterruptionMs: 1000,
      maximumFirewallApplyLatencyMs: 5000,
      maximumRevocationLatencyMs: 5000,
    },
  },
  'monitoring-audit-correlation-report.json': {
    kind: 'secure-transmission.monitoring-audit-correlation-report.v1',
    result: 'pass',
    packetTestsCorrelated: true,
    policyEpochsCorrelated: true,
    gatewayFirewallClientLogsCorrelated: true,
    siemOrAuditExportRecorded: true,
  },
  'signed-network-security-packet-path-acceptance.pdf': Buffer.from('%PDF-1.7\n% signed acceptance fixture\n'),
};

async function createSourceDirectories({ duplicateWindowsSelfCheck = false, omit } = {}) {
  const base = await mkdtemp(join(tmpdir(), 'st-packet-assembly-'));
  const linuxDirectory = join(base, 'linux');
  const windowsDirectory = join(base, 'windows');
  const evidenceDirectory = join(base, 'manual');
  const outputDirectory = join(base, 'bundle');
  await mkdir(linuxDirectory, { recursive: true });
  await mkdir(windowsDirectory, { recursive: true });
  await mkdir(evidenceDirectory, { recursive: true });
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  const linuxFiles = new Set(['target-host-inventory.json', 'gateway-strongswan-ipsec-version-report.json', 'nftables-conntrack-apply-report.json']);
  const windowsFiles = new Set([
    'windows-target-host-inventory.json',
    'windows-client-self-check-report.json',
    'windows-network-wfp-dns-report.json',
    'windows-certificate-executable-report.json',
  ]);

  for (const fileName of Object.values(contract.retainedEvidence)) {
    if (fileName === omit) continue;
    const payload = machineReports[fileName] ?? `synthetic retained evidence for ${fileName}\n`;
    const directory = linuxFiles.has(fileName) ? linuxDirectory : windowsFiles.has(fileName) ? windowsDirectory : evidenceDirectory;
    await writeFile(
      join(directory, fileName),
      Buffer.isBuffer(payload) || typeof payload === 'string' ? payload : `${JSON.stringify(payload, null, 2)}\n`,
      Buffer.isBuffer(payload) ? undefined : 'utf8',
    );
  }

  if (duplicateWindowsSelfCheck) {
    await writeFile(join(evidenceDirectory, 'windows-client-self-check-report.json'), `${JSON.stringify(machineReports['windows-client-self-check-report.json'])}\n`, 'utf8');
  }

  return { base, linuxDirectory, windowsDirectory, evidenceDirectory, outputDirectory };
}

async function readSourceArtifact(sourceDirectories, fileName) {
  for (const directory of sourceDirectories) {
    try {
      return await readFile(join(directory, fileName));
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
  }
  throw new Error(`missing source artifact fixture: ${fileName}`);
}

async function writeCompletedSiteContract(base, sourceDirectories, mutator = undefined) {
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.siteId = 'site-packet-path-acceptance';
  contract.commissioningBatch = 'batch-packet-path-acceptance';
  contract.releaseCandidate = 'release-candidate-packet-path-acceptance';
  contract.performanceThresholds = {
    ...contract.performanceThresholds,
    ...machineReports['performance-latency-loss-throughput-report.json'].thresholds,
  };
  contract.retainedEvidenceSha256 = {};
  for (const [key, fileName] of Object.entries(contract.retainedEvidence)) {
    contract.retainedEvidenceSha256[key] = sha256Buffer(await readSourceArtifact(sourceDirectories, fileName));
  }
  mutator?.(contract);
  const siteContractPath = join(base, 'target-packet-path-acceptance.site.json');
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`, 'utf8');
  return siteContractPath;
}

test('target packet-path evidence bundle assembler source-locks exact bundle and verifier orchestration', () => {
  assert.match(sourceText, /secure-transmission\.target-packet-path-evidence-bundle-assembly\.v1/u);
  assert.match(sourceText, /verifyTargetPacketPathEvidenceBundle/u);
  assert.match(sourceText, /--linux-directory/u);
  assert.match(sourceText, /--windows-directory/u);
  assert.match(sourceText, /--evidence-directory/u);
  assert.match(sourceText, /--allow-non-production-source-directories/u);
  assert.match(sourceText, /local-proof-pack-\[\^\/\]\+/u);
  assert.match(sourceText, /source directories are commissioned target evidence directories/u);
  assert.match(sourceText, /completed site contract provides retainedEvidenceSha256 for every retained packet-path artifact/u);
  assert.match(sourceText, /retainedEvidenceSha256 keys exactly match retainedEvidence keys in completed site contracts/u);
  assert.match(sourceText, /copied retained packet-path artifacts match retainedEvidenceSha256/u);
  assert.match(sourceText, /every retained evidence artifact has exactly one source match/u);
  assert.match(sourceText, /copied every retained evidence artifact into the flat bundle/u);
  assert.match(sourceText, /allowExtraArtifacts: false/u);
  assert.match(sourceText, /Target packet-path evidence bundle assembly and verifier orchestration only/u);
});

test('target packet-path evidence bundle assembler copies exact retained artifacts and verifies the bundle', async () => {
  const { linuxDirectory, windowsDirectory, evidenceDirectory, outputDirectory } = await createSourceDirectories();
  const result = await assembleTargetPacketPathEvidenceBundle({
    contractPath,
    sourceDirectories: [linuxDirectory, windowsDirectory, evidenceDirectory],
    outputDirectory,
    verificationOutputPath: join(outputDirectory, 'target-packet-path-evidence-bundle-verification.json'),
    requireNoSentinels: false,
    allowOverwrite: false,
  });

  assert.equal(result.kind, 'secure-transmission.target-packet-path-evidence-bundle-assembly.v1');
  assert.equal(result.result, 'pass', JSON.stringify(result.verification?.checks.filter((item) => !item.passed), null, 2));
  assert.equal(result.contract.retainedEvidenceArtifacts, 23);
  assert.equal(result.copiedArtifacts.length, 23);
  assert.equal(result.bundleEntries.length, 23);
  assert.equal(result.verification.result, 'pass');
  assert.equal(result.verification.artifactHashes.length, 23);

  const outputPath = join(outputDirectory, 'target-packet-path-evidence-bundle-assembly.json');
  await writeAssemblyResult(outputPath, result);
  const written = JSON.parse(await readFile(outputPath, 'utf8'));
  assert.equal(written.result, 'pass');
});

test('target packet-path evidence bundle assembler verifies completed site contract hash-bound retained artifacts', async () => {
  const { base, linuxDirectory, windowsDirectory, evidenceDirectory, outputDirectory } = await createSourceDirectories();
  const sourceDirectories = [linuxDirectory, windowsDirectory, evidenceDirectory];
  const siteContractPath = await writeCompletedSiteContract(base, sourceDirectories);
  const result = await assembleTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    sourceDirectories,
    outputDirectory,
    verificationOutputPath: join(outputDirectory, 'target-packet-path-evidence-bundle-verification.json'),
    requireNoSentinels: true,
    allowOverwrite: false,
  });

  assert.equal(result.result, 'pass', JSON.stringify(result.assemblyChecks.filter((item) => !item.passed), null, 2));
  assert.equal(result.hashMismatchedArtifacts.length, 0);
  assert.ok(
    result.assemblyChecks.some(
      (item) =>
        item.name === 'copied retained packet-path artifacts match retainedEvidenceSha256' &&
        item.passed,
    ),
  );
  assert.equal(result.verification.result, 'pass');
});

test('target packet-path evidence bundle assembler rejects completed site contracts without retainedEvidenceSha256', async () => {
  const { base, linuxDirectory, windowsDirectory, evidenceDirectory, outputDirectory } = await createSourceDirectories();
  const sourceDirectories = [linuxDirectory, windowsDirectory, evidenceDirectory];
  const siteContractPath = await writeCompletedSiteContract(base, sourceDirectories, (contract) => {
    delete contract.retainedEvidenceSha256;
  });
  const result = await assembleTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    sourceDirectories,
    outputDirectory,
    verificationOutputPath: join(outputDirectory, 'target-packet-path-evidence-bundle-verification.json'),
    requireNoSentinels: true,
    allowOverwrite: false,
  });

  assert.equal(result.result, 'fail');
  assert.equal(result.verification, null);
  assert.equal(result.copiedArtifacts.length, 0);
  assert.ok(
    result.assemblyChecks.some(
      (item) =>
        item.name === 'completed site contract provides retainedEvidenceSha256 for every retained packet-path artifact' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle assembler rejects retainedEvidenceSha256 byte drift', async () => {
  const { base, linuxDirectory, windowsDirectory, evidenceDirectory, outputDirectory } = await createSourceDirectories();
  const sourceDirectories = [linuxDirectory, windowsDirectory, evidenceDirectory];
  const siteContractPath = await writeCompletedSiteContract(base, sourceDirectories, (contract) => {
    contract.retainedEvidenceSha256.targetHostInventory = '0'.repeat(64);
  });
  const result = await assembleTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    sourceDirectories,
    outputDirectory,
    verificationOutputPath: join(outputDirectory, 'target-packet-path-evidence-bundle-verification.json'),
    requireNoSentinels: true,
    allowOverwrite: false,
  });

  assert.equal(result.result, 'fail');
  assert.equal(result.verification, null);
  assert.deepEqual(result.hashMismatchedArtifacts.map((item) => item.key), ['targetHostInventory']);
  assert.ok(
    result.assemblyChecks.some(
      (item) =>
        item.name === 'copied retained packet-path artifacts match retainedEvidenceSha256' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle assembler fails when a retained artifact is missing', async () => {
  const { linuxDirectory, windowsDirectory, evidenceDirectory, outputDirectory } = await createSourceDirectories({
    omit: 'node-loss-failover-report.json',
  });
  const result = await assembleTargetPacketPathEvidenceBundle({
    contractPath,
    sourceDirectories: [linuxDirectory, windowsDirectory, evidenceDirectory],
    outputDirectory,
    verificationOutputPath: join(outputDirectory, 'target-packet-path-evidence-bundle-verification.json'),
    requireNoSentinels: false,
    allowOverwrite: false,
  });

  assert.equal(result.result, 'fail');
  assert.equal(result.verification, null);
  assert.deepEqual(result.missingArtifacts.map((item) => item.file), ['node-loss-failover-report.json']);
});

test('target packet-path evidence bundle assembler fails on duplicate source matches', async () => {
  const { linuxDirectory, windowsDirectory, evidenceDirectory, outputDirectory } = await createSourceDirectories({
    duplicateWindowsSelfCheck: true,
  });
  const result = await assembleTargetPacketPathEvidenceBundle({
    contractPath,
    sourceDirectories: [linuxDirectory, windowsDirectory, evidenceDirectory],
    outputDirectory,
    verificationOutputPath: join(outputDirectory, 'target-packet-path-evidence-bundle-verification.json'),
    requireNoSentinels: false,
    allowOverwrite: false,
  });

  assert.equal(result.result, 'fail');
  assert.equal(result.verification, null);
  assert.deepEqual(result.duplicateSourceArtifacts.map((item) => item.file), ['windows-client-self-check-report.json']);
});

test('target packet-path evidence bundle assembler rejects local proof-pack or test evidence source directories by default', async () => {
  const { base, linuxDirectory, windowsDirectory, evidenceDirectory, outputDirectory } = await createSourceDirectories();
  const unsafeDirectory = join(base, 'local-proof-pack-20260725T000000Z', 'linux');
  await mkdir(unsafeDirectory, { recursive: true });

  const result = await assembleTargetPacketPathEvidenceBundle({
    contractPath,
    sourceDirectories: [unsafeDirectory, linuxDirectory, windowsDirectory, evidenceDirectory],
    outputDirectory,
    verificationOutputPath: join(outputDirectory, 'target-packet-path-evidence-bundle-verification.json'),
    requireNoSentinels: false,
    allowOverwrite: false,
  });

  assert.equal(result.result, 'fail');
  assert.equal(result.verification, null);
  assert.equal(result.copiedArtifacts.length, 0);
  assert.deepEqual(result.nonProductionSourceDirectories, [unsafeDirectory]);
  assert.ok(
    result.assemblyChecks.some(
      (item) =>
        item.name ===
          'source directories are commissioned target evidence directories, not local proof-pack, demo, example, spike, or test-evidence paths' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle assembler allows non-production source directories only with explicit override', async () => {
  const { base, linuxDirectory, windowsDirectory, evidenceDirectory, outputDirectory } = await createSourceDirectories();
  const unsafeDirectory = join(base, 'test-evidence');
  await mkdir(unsafeDirectory, { recursive: true });

  const result = await assembleTargetPacketPathEvidenceBundle({
    contractPath,
    sourceDirectories: [unsafeDirectory, linuxDirectory, windowsDirectory, evidenceDirectory],
    outputDirectory,
    verificationOutputPath: join(outputDirectory, 'target-packet-path-evidence-bundle-verification.json'),
    requireNoSentinels: false,
    allowOverwrite: false,
    allowNonProductionSourceDirectories: true,
  });

  assert.equal(result.result, 'pass', JSON.stringify(result.verification?.checks.filter((item) => !item.passed), null, 2));
  assert.deepEqual(result.nonProductionSourceDirectories, []);
  assert.equal(result.verification.result, 'pass');
});
