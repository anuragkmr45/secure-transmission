import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  verifyTargetPacketPathEvidenceBundle,
  writeVerification,
} from '../assurance/verify-target-packet-path-evidence-bundle.mjs';

const contractPath = fileURLToPath(new URL('../../deploy/kubernetes/commissioning/target-packet-path-acceptance.example.json', import.meta.url));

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

async function createBundle({ omit, extra } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'st-packet-bundle-'));
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  for (const fileName of Object.values(contract.retainedEvidence)) {
    if (fileName === omit) continue;
    const payload = machineReports[fileName] ?? `synthetic retained evidence for ${fileName}\n`;
    await writeFile(
      join(directory, fileName),
      Buffer.isBuffer(payload) || typeof payload === 'string' ? payload : `${JSON.stringify(payload, null, 2)}\n`,
      Buffer.isBuffer(payload) ? undefined : 'utf8',
    );
  }
  if (extra) {
    await writeFile(join(directory, extra), 'unexpected extra evidence\n', 'utf8');
  }
  return directory;
}

async function writeCompletedSiteContract(bundleDirectory, mutator = undefined) {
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
    contract.retainedEvidenceSha256[key] = sha256Buffer(await readFile(join(bundleDirectory, fileName)));
  }
  mutator?.(contract);
  const siteContractPath = join(bundleDirectory, 'target-packet-path-acceptance.site.json');
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`, 'utf8');
  return siteContractPath;
}

test('target packet-path evidence bundle verifier hash-binds the complete retained artifact set', async () => {
  const bundleDirectory = await createBundle();
  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.kind, 'secure-transmission.target-packet-path-evidence-bundle-verification.v1');
  assert.equal(verification.result, 'pass');
  assert.equal(verification.contract.retainedEvidenceArtifacts, 23);
  assert.equal(verification.bundle.expectedArtifactCount, 23);
  assert.equal(verification.artifactHashes.length, 23);
  assert.ok(verification.checks.every((item) => item.passed));

  const outputPath = join(bundleDirectory, 'verification.json');
  await writeVerification(outputPath, verification);
  const written = JSON.parse(await readFile(outputPath, 'utf8'));
  assert.equal(written.result, 'pass');
});

test('target packet-path evidence bundle verifier binds completed-site performance thresholds to the approved contract', async () => {
  const bundleDirectory = await createBundle();
  const siteContractPath = await writeCompletedSiteContract(bundleDirectory);
  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: true,
    allowExtraArtifacts: true,
  });
  assert.equal(verification.result, 'pass');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name === 'performanceLatencyLossThroughputReport thresholds exactly match the approved site packet-path contract' &&
        item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name === 'retainedEvidenceSha256 values match copied packet-path evidence artifact bytes' &&
        item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects completed site contracts without retainedEvidenceSha256', async () => {
  const bundleDirectory = await createBundle();
  const siteContractPath = await writeCompletedSiteContract(bundleDirectory, (contract) => {
    delete contract.retainedEvidenceSha256;
  });
  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: true,
    allowExtraArtifacts: true,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name === 'completed site contract retainedEvidenceSha256 is required for packet-path artifact custody' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects retainedEvidenceSha256 drift', async () => {
  const bundleDirectory = await createBundle();
  const siteContractPath = await writeCompletedSiteContract(bundleDirectory, (contract) => {
    contract.retainedEvidenceSha256.targetHostInventory = '0'.repeat(64);
  });
  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: true,
    allowExtraArtifacts: true,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name === 'retainedEvidenceSha256 values match copied packet-path evidence artifact bytes' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects report thresholds that do not match completed site contract', async () => {
  const bundleDirectory = await createBundle();
  const siteContractPath = await writeCompletedSiteContract(bundleDirectory, (contract) => {
    contract.performanceThresholds.maximumP95AddedLatencyMs = 9;
  });
  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: true,
    allowExtraArtifacts: true,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name === 'performanceLatencyLossThroughputReport thresholds exactly match the approved site packet-path contract' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects nonnumeric completed-site packet-path SLOs', async () => {
  const bundleDirectory = await createBundle();
  const siteContractPath = await writeCompletedSiteContract(bundleDirectory, (contract) => {
    contract.performanceThresholds.maximumPacketLossPercent = 'site-approved-but-not-numeric';
  });
  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: true,
    allowExtraArtifacts: true,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'performance thresholds require numeric approved packet-path SLOs in completed site contracts' && !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'completed site contract packet-path SLOs are concrete numbers before report-threshold binding' && !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects a missing retained artifact', async () => {
  const bundleDirectory = await createBundle({ omit: 'windows-client-self-check-report.json' });
  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(verification.checks.some((item) => item.name === 'bundle contains every retained packet-path evidence artifact' && !item.passed));
});

test('target packet-path evidence bundle verifier rejects an extra artifact by default', async () => {
  const bundleDirectory = await createBundle({ extra: 'unexpected-extra-report.json' });
  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(verification.checks.some((item) => item.name === 'bundle contains no extra artifacts unless explicitly allowed' && !item.passed));
});

test('target packet-path evidence bundle verifier rejects secret-looking retained artifact names', async () => {
  const bundleDirectory = await createBundle();
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.retainedEvidence.packetCaptureTunnelOnlyReport = 'packet-capture-client-bundle-passwords.zip';
  const siteContractPath = join(bundleDirectory, 'target-packet-path-acceptance.site.json');
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`, 'utf8');
  await writeFile(join(bundleDirectory, 'packet-capture-client-bundle-passwords.zip'), 'bad name\n', 'utf8');

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: true,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'retained evidence and bundle artifact names do not imply secret material, client bundles, OpenVPN profiles, tunnel keys, exported keys, or seeds' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects shortcut or drifted contract key surfaces', async () => {
  const bundleDirectory = await createBundle();
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.shortcutApproved = true;
  delete contract.trafficMatrixRequired.ipv6LeakDeniedWhenIpv6IsPresent;
  contract.resilienceMatrixRequired.unreviewedBypassException = true;
  delete contract.retainedEvidence.monitoringAuditCorrelationReport;
  const siteContractPath = join(bundleDirectory, 'target-packet-path-acceptance.shortcut.json');
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`, 'utf8');

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: true,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'contract top-level keys exactly match the target packet-path acceptance contract' && !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'traffic-matrix keys exactly match the target packet-path acceptance contract' && !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'resilience-matrix keys exactly match the target packet-path acceptance contract' && !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'retained-evidence keys exactly match the target packet-path evidence bundle contract' && !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects disabled required packet-path booleans', async () => {
  const bundleDirectory = await createBundle();
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.gatewayFirewallTargets.linuxXfrmStatePolicyAndInterfaceRecorded = false;
  contract.windowsClientTargets.reconnectUsesFreshGatewayBoundAssertion = false;
  contract.trafficMatrixRequired.protectedAppReachableOnlyThroughTunnel = false;
  contract.resilienceMatrixRequired.ipsecXfrmFailureWithdrawsGatewayAndFailsClosed = false;
  const siteContractPath = join(bundleDirectory, 'target-packet-path-acceptance.disabled.json');
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`, 'utf8');

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath: siteContractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(verification.checks.some((item) => item.name === 'gateway/firewall target requirements are all explicitly true' && !item.passed));
  assert.ok(verification.checks.some((item) => item.name === 'Windows client target requirements are all explicitly true' && !item.passed));
  assert.ok(verification.checks.some((item) => item.name === 'traffic-matrix requirements are all explicitly true' && !item.passed));
  assert.ok(verification.checks.some((item) => item.name === 'resilience-matrix requirements are all explicitly true' && !item.passed));
});

test('target packet-path evidence bundle verifier rejects failed machine-readable collector reports', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'gateway-strongswan-ipsec-version-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.gateway-strongswan-ipsec-version-report.v1',
      result: 'pass',
      xfrm: {
        required: true,
        ready: false,
        interfaceIsXfrm: false,
      },
      ikev2_only: true,
      target_packet_path: 'linux-xfrm-ipsec-stxfrm0',
    })}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'gatewayStrongSwanIpsecVersionReport requires strongSwan IKEv2, Linux XFRM readiness, and the stxfrm0 packet path' && !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects weak Linux target-host inventory evidence', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'target-host-inventory.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.linux-target-host-inventory.v1',
      result: 'pass',
      hostname: 'vpn-gw-01',
      kernel: 'Linux 6.8.0 secure-transmission x86_64',
      os_release_sha256: 'not-a-sha256-digest',
      interface_inventory_sha256: 'b'.repeat(64),
      route_inventory_sha256: 'c'.repeat(64),
      failed_required_commands: [],
      hostInventoryCommands: {
        hostname: { ...redactedCommandEvidence('1'), stdout: 'vpn-gw-01' },
        ipAddr: redactedCommandEvidence('2'),
        ipRoute: redactedCommandEvidence('3'),
      },
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });

  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'targetHostInventory requires Linux hostname, kernel, OS/interface/route hashes, hash-bound host command evidence, and no failed inventory commands' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects non-boot-persistent Linux gateway service evidence', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'nftables-conntrack-apply-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.nftables-conntrack-apply-report.v1',
      result: 'pass',
      systemd: {
        firewall: {
          active: true,
          enabled: false,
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
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'nftablesConntrackApplyReport requires firewall, gateway-agent, and strongSwan units active and enabled for boot-persistent target evidence' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects weak Windows target host and self-check evidence', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'windows-target-host-inventory.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.windows-target-host-inventory.v1',
      targetHostFacts: {
        computerInfoRecorded: true,
        tpm: {
          present: true,
          ready: false,
        },
        secureBoot: {
          enabled: false,
        },
        servicesRecorded: true,
      },
      failed_required_commands: [{ command: 'powershell.exe', exitCode: 1 }],
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'windows-client-self-check-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.windows-client-self-check-report.v1',
      result: 'pass',
      required: true,
      selfChecks: [
        { name: 'configuration', passed: true },
        { name: 'wfp', passed: false },
      ],
      failedSelfChecks: ['wfp'],
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsTargetHostInventory requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission.VpnClient services, hash-bound host command evidence, and no failed inventory commands' &&
        !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsClientSelfCheckReport requires every named Windows client self-check to pass with hash-bound redacted command evidence and no failed self-check list' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects malformed Windows host and self-check command hashes', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'windows-target-host-inventory.json'),
    `${JSON.stringify({
      ...machineReports['windows-target-host-inventory.json'],
      computerInfoSha256: 'not-a-sha256-digest',
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'windows-client-self-check-report.json'),
    `${JSON.stringify({
      ...machineReports['windows-client-self-check-report.json'],
      selfChecks: machineReports['windows-client-self-check-report.json'].selfChecks.map((item) =>
        item.name === 'wfp' ? { ...item, stdoutSha256: 'not-a-sha256-digest' } : item,
      ),
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });

  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsTargetHostInventory requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission.VpnClient services, hash-bound host command evidence, and no failed inventory commands' &&
        !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsClientSelfCheckReport requires every named Windows client self-check to pass with hash-bound redacted command evidence and no failed self-check list' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects non-automatic Windows VPN client service evidence', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'windows-target-host-inventory.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.windows-target-host-inventory.v1',
      result: 'pass',
      targetHostFacts: {
        computerInfoRecorded: true,
        tpm: {
          present: true,
          ready: true,
        },
        secureBoot: {
          enabled: true,
        },
        servicesRecorded: true,
        secureTransmissionClientServiceReady: false,
        secureTransmissionServices: [
          {
            name: 'SecureTransmission.VpnClient',
            status: 'Running',
            startType: 'Manual',
            running: true,
            automatic: false,
          },
        ],
      },
      failed_required_commands: [],
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsTargetHostInventory requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission.VpnClient services, hash-bound host command evidence, and no failed inventory commands' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects non-automatic Windows BFE service evidence', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'windows-target-host-inventory.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.windows-target-host-inventory.v1',
      result: 'pass',
      targetHostFacts: {
        computerInfoRecorded: true,
        tpm: {
          present: true,
          ready: true,
        },
        secureBoot: {
          enabled: true,
        },
        servicesRecorded: true,
        bfeServiceReady: false,
        bfeService: {
          name: 'BFE',
          status: 'Running',
          startType: 'Manual',
          running: true,
          automatic: false,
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
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsTargetHostInventory requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission.VpnClient services, hash-bound host command evidence, and no failed inventory commands' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects weak Windows WFP/DNS and executable certificate evidence', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'windows-network-wfp-dns-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.windows-network-wfp-dns-report.v1',
      networkAdaptersSha256: 'a'.repeat(64),
      routesSha256: 'b'.repeat(64),
      dnsServersSha256: 'c'.repeat(64),
      networkWfpDnsFacts: {
        networkAdaptersRecorded: true,
        routesRecorded: true,
        dnsServersRecorded: true,
        wfpPolicyRecorded: true,
        secureTransmissionWfpRuleCount: 0,
        protectedDnsInterfacesRecorded: false,
      },
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'windows-certificate-executable-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.windows-certificate-executable-report.v1',
      result: 'pass',
      localMachineCertificatesSha256: 'e'.repeat(64),
      executableEvidenceProvided: ['serviceExecutable'],
      requiredExecutableEvidence: ['dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable'],
      missingExecutableEvidence: ['dnsResolverExecutable', 'tunnelTransportExecutable', 'uiExecutable'],
      unsignedExecutableEvidence: [],
      certificateExecutableFacts: {
        localMachineCertificateInventoryRecorded: true,
        localMachineCertificatesWithPrivateKeyCount: 0,
        localMachineValidPrivateKeyCertificateCount: 0,
        localMachineClientAuthenticationCertificateCount: 0,
        localMachineDeviceBoundCertificateCount: 0,
        localMachineValidClientAuthenticationDeviceCertificateCount: 0,
        localMachineDigitalSignatureCertificateCount: 0,
        localMachineEndEntityCertificateCount: 0,
        localMachineValidDeviceCertificateProfileCount: 0,
        localMachineTrustedDeviceCertificateProfileCount: 0,
        requiredExecutableEvidence: ['dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable'],
        executableEvidenceComplete: true,
        allRequiredExecutableEvidenceProvided: false,
        missingExecutableEvidence: ['dnsResolverExecutable', 'tunnelTransportExecutable', 'uiExecutable'],
        signedExecutableEvidenceCount: 1,
        signedExecutableEvidenceComplete: true,
        unsignedExecutableEvidence: [],
        failedExecutableEvidence: [],
      },
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsNetworkWfpDnsReport requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence' &&
        !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsCertificateExecutableReport requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service/UI/IKEv2 transport/protected-DNS hash-bound executable command evidence' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects malformed Windows evidence hashes', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'windows-network-wfp-dns-report.json'),
    `${JSON.stringify({
      ...machineReports['windows-network-wfp-dns-report.json'],
      networkAdaptersSha256: 'not-a-sha256-digest',
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'windows-certificate-executable-report.json'),
    `${JSON.stringify({
      ...machineReports['windows-certificate-executable-report.json'],
      localMachineCertificatesSha256: 'also-not-a-sha256-digest',
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });

  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsNetworkWfpDnsReport requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence' &&
        !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsCertificateExecutableReport requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service/UI/IKEv2 transport/protected-DNS hash-bound executable command evidence' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects missing or raw Windows command evidence maps', async () => {
  const bundleDirectory = await createBundle();
  const { networkCommands, ...networkWithoutCommandMap } = machineReports['windows-network-wfp-dns-report.json'];
  await writeFile(
    join(bundleDirectory, 'windows-network-wfp-dns-report.json'),
    `${JSON.stringify(networkWithoutCommandMap, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'windows-certificate-executable-report.json'),
    `${JSON.stringify({
      ...machineReports['windows-certificate-executable-report.json'],
      executableEvidence: {
        ...machineReports['windows-certificate-executable-report.json'].executableEvidence,
        uiExecutable: {
          ...machineReports['windows-certificate-executable-report.json'].executableEvidence.uiExecutable,
          stdout: '{"SignatureStatus":"Valid"}',
        },
      },
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });

  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsNetworkWfpDnsReport requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence' &&
        !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsCertificateExecutableReport requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service/UI/IKEv2 transport/protected-DNS hash-bound executable command evidence' &&
        !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects incomplete direct VIP/backend denial matrices', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'direct-vip-backend-denial-matrix.csv'),
    [
      'source_class,destination_class,observed_result,exception_authorized',
      'client_lan,protected_vip,denied,false',
      'client_lan,protected_backend,denied,false',
      'admin_network,protected_vip,allowed,true',
      '',
    ].join('\n'),
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'directVipBackendDenialMatrix denies client LAN and admin network direct VIP/backend paths without exceptions' &&
        !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'directVipBackendDenialMatrix records no authorized direct bypass exceptions' && !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects insufficient performance evidence', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'performance-latency-loss-throughput-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.performance-latency-loss-throughput-report.v1',
      result: 'pass',
      concurrentUsers: 199,
      protectedApplications: 1,
      trafficDurationMinutes: 10,
      measurements: {
        p95AddedLatencyMs: 12,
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
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'performanceLatencyLossThroughputReport covers at least 300 concurrent users, two protected apps, and sixty minutes' &&
        !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'performanceLatencyLossThroughputReport measurements stay within stated thresholds' && !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects incomplete entitlement and revocation behavior reports', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'entitlement-user-device-denial-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.entitlement-user-device-denial-report.v1',
      result: 'pass',
      nonEntitledUserDeniedThroughTunnel: true,
      nonEntitledDeviceDeniedThroughTunnel: false,
      deniedResponsesExposeNoBackendPool: true,
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'certificate-revocation-flow-termination-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.certificate-revocation-flow-termination-report.v1',
      result: 'pass',
      revokedCertificateThumbprintRecorded: true,
      affectedFlowsTerminated: true,
      newConnectionsDenied: false,
      gatewayLeaseOrSessionInvalidated: true,
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'entitlementUserDeviceDenialReport records required deny/termination behavior' && !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'certificateRevocationFlowTerminationReport records required deny/termination behavior' && !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects incomplete resilience no-bypass reports', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'firewall-restart-fail-closed-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.firewall-restart-fail-closed-report.v1',
      result: 'pass',
      firewallRestartObserved: true,
      defaultDropDuringRestart: false,
      recoveredOnlyAfterPolicyApply: true,
      noBypassDuringRestart: true,
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'node-loss-failover-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.node-loss-failover-report.v1',
      result: 'pass',
      nodeLossObserved: true,
      clientsReconnectedToDifferentGateway: true,
      staleEndpointNotAdvertised: false,
      noBypassDuringFailover: true,
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'client-crash-sleep-resume-no-bypass-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.client-crash-sleep-resume-no-bypass-report.v1',
      result: 'pass',
      serviceCrashMaintainedWfpDeny: true,
      sleepResumeMaintainedWfpDeny: true,
      adapterChangeMaintainedWfpDeny: true,
      noDirectProtectedAccessObserved: false,
    }, null, 2)}\n`,
    'utf8',
  );

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'firewallRestartFailClosedReport records required resilience/no-bypass behavior' && !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'nodeLossFailoverReport records required resilience/no-bypass behavior' && !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'clientCrashSleepResumeNoBypassReport records required resilience/no-bypass behavior' && !item.passed,
    ),
  );
});

test('target packet-path evidence bundle verifier rejects incomplete Windows IPsec, WFP/DNS, monitoring, and artifact-shape evidence', async () => {
  const bundleDirectory = await createBundle();
  await writeFile(
    join(bundleDirectory, 'windows-client-ipsec-version-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.windows-client-ipsec-version-report.v1',
      result: 'pass',
      ikev2IpsecDriver: {
        required: true,
        commissioned: false,
        versionRecorded: true,
        udp500And4500Only: true,
      },
      gatewayProfileBound: true,
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'wfp-filter-dns-transition-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.wfp-filter-dns-transition-report.v1',
      result: 'pass',
      finalWfpFiltersApplied: true,
      allProcessProtectedEndpointBlockApplied: true,
      protectedDnsResolversApplied: false,
      rollbackOnPartialFailureVerified: true,
      dnsLeakDeniedBeforeTunnelAndAfterDisconnect: true,
      encryptedDnsAndQuicBypassDenied: true,
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    join(bundleDirectory, 'monitoring-audit-correlation-report.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.monitoring-audit-correlation-report.v1',
      result: 'pass',
      packetTestsCorrelated: true,
      policyEpochsCorrelated: true,
      gatewayFirewallClientLogsCorrelated: false,
      siemOrAuditExportRecorded: true,
    }, null, 2)}\n`,
    'utf8',
  );
  await writeFile(join(bundleDirectory, 'packet-capture-tunnel-only-report.tar.zst'), 'not a zstd archive\n', 'utf8');
  await writeFile(join(bundleDirectory, 'signed-network-security-packet-path-acceptance.pdf'), 'not a PDF\n', 'utf8');

  const verification = await verifyTargetPacketPathEvidenceBundle({
    contractPath,
    bundleDirectory,
    outputPath: join(bundleDirectory, 'verification.json'),
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  });
  assert.equal(verification.result, 'fail');
  assert.ok(
    verification.checks.some(
      (item) =>
        item.name ===
          'windowsClientIpsecVersionReport requires commissioned Windows IKEv2/IPsec driver with recorded version, UDP 500/4500-only binding, and gateway-profile binding' &&
        !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'wfpFilterAndDnsTransitionReport records required WFP/protected-DNS no-bypass behavior' && !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some(
      (item) => item.name === 'monitoringAuditCorrelationReport records required packet/policy/audit correlation behavior' && !item.passed,
    ),
  );
  assert.ok(
    verification.checks.some((item) => item.name === 'packetCaptureTunnelOnlyReport is a non-empty zstd archive' && !item.passed),
  );
  assert.ok(
    verification.checks.some((item) => item.name === 'signedNetworkSecurityAcceptance is a PDF acceptance artifact' && !item.passed),
  );
});
