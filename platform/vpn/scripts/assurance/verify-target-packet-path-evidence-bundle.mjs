#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, resolve, sep } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const defaultContractPath = resolve(root, 'deploy', 'kubernetes', 'commissioning', 'target-packet-path-acceptance.example.json');

const secretMaterialEvidenceNamePattern =
  /(?:^|[-_.])(pfx|pkcs12|private[-_.]?key|password|passwd|pwd|secret|token|credential|tls[-_.]?key|vpn[-_.]?key|session[-_.]?key|raw[-_.]?key|client[-_.]?bundle|openvpn[-_.]?profile|ca[-_.]?key|exported[-_.]?key|seed)(?:[-_.]|$)/iu;

const requiredWindowsExecutableEvidence = ['dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable'];
const requiredLinuxHostInventoryCommands = ['hostname', 'ipAddr', 'ipRoute', 'uname'];
const requiredWindowsHostInventoryCommands = ['computerInfo', 'secureBoot', 'services', 'tpm'];
const requiredWindowsNetworkCommands = ['dnsServers', 'networkAdapters', 'routes', 'wfpPolicy'];
const requiredWindowsSelfChecks = [
  'configuration',
  'executable-inventory',
  'installer-manifest',
  'service-context',
  'tpm-key-lifecycle',
  'wfp',
  'wts-session',
];

function isSha256Hex(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/iu.test(value);
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function hasRedactedCommandHashEvidence(item) {
  return (
    isRecord(item) &&
    isSha256Hex(item?.stdoutSha256) &&
    isSha256Hex(item?.stderrSha256) &&
    Number.isSafeInteger(item?.stdoutBytes) &&
    item.stdoutBytes >= 0 &&
    Number.isSafeInteger(item?.stderrBytes) &&
    item.stderrBytes >= 0 &&
    !Object.hasOwn(item, 'stdout') &&
    !Object.hasOwn(item, 'stderr')
  );
}

function hasPassedRedactedCommandEvidenceMap(map, requiredKeys) {
  return (
    isRecord(map) &&
    requiredKeys.every((key) => map[key]?.passed === true && hasRedactedCommandHashEvidence(map[key]))
  );
}

const requiredMachineReadableReports = {
  targetHostInventory: {
    kind: 'secure-transmission.linux-target-host-inventory.v1',
    result: 'pass',
    predicate: (report) =>
      typeof report?.hostname === 'string' &&
      report.hostname.trim().length > 0 &&
      typeof report?.kernel === 'string' &&
      report.kernel.trim().length > 0 &&
      isSha256Hex(report?.os_release_sha256) &&
      isSha256Hex(report?.interface_inventory_sha256) &&
      isSha256Hex(report?.route_inventory_sha256) &&
      hasPassedRedactedCommandEvidenceMap(report?.hostInventoryCommands, requiredLinuxHostInventoryCommands) &&
      Array.isArray(report?.failed_required_commands) &&
      report.failed_required_commands.length === 0,
    predicateName: 'requires Linux hostname, kernel, OS/interface/route hashes, hash-bound host command evidence, and no failed inventory commands',
  },
  gatewayStrongSwanIpsecVersionReport: {
    kind: 'secure-transmission.gateway-strongswan-ipsec-version-report.v1',
    result: 'pass',
    predicate: (report) =>
      report?.xfrm?.required === true &&
      report?.xfrm?.ready === true &&
      report?.xfrm?.interfaceIsXfrm === true &&
      report?.ikev2_only === true &&
      report?.target_packet_path === 'linux-xfrm-ipsec-stxfrm0',
    predicateName: 'requires strongSwan IKEv2, Linux XFRM readiness, and the stxfrm0 packet path',
  },
  nftablesConntrackApplyReport: {
    kind: 'secure-transmission.nftables-conntrack-apply-report.v1',
    result: 'pass',
    predicate: (report) =>
      report?.systemd?.firewall?.active === true &&
      report?.systemd?.firewall?.enabled === true &&
      report?.systemd?.gatewayAgent?.active === true &&
      report?.systemd?.gatewayAgent?.enabled === true &&
      report?.systemd?.strongSwan?.active === true &&
      report?.systemd?.strongSwan?.enabled === true,
    predicateName: 'requires firewall, gateway-agent, and strongSwan units active and enabled for boot-persistent target evidence',
  },
  windowsTargetHostInventory: {
    kind: 'secure-transmission.windows-target-host-inventory.v1',
    result: 'pass',
    predicate: (report) =>
      report?.targetHostFacts?.computerInfoRecorded === true &&
      report?.targetHostFacts?.tpm?.present === true &&
      report?.targetHostFacts?.tpm?.ready === true &&
      report?.targetHostFacts?.secureBoot?.enabled === true &&
      report?.targetHostFacts?.servicesRecorded === true &&
      report?.targetHostFacts?.bfeServiceReady === true &&
      report?.targetHostFacts?.bfeService?.name === 'BFE' &&
      report?.targetHostFacts?.bfeService?.running === true &&
      report?.targetHostFacts?.bfeService?.automatic === true &&
      report?.targetHostFacts?.bfeService?.status === 'Running' &&
      report?.targetHostFacts?.bfeService?.startType === 'Automatic' &&
      report?.targetHostFacts?.secureTransmissionClientServiceReady === true &&
      Array.isArray(report?.targetHostFacts?.secureTransmissionServices) &&
      report.targetHostFacts.secureTransmissionServices.some((service) =>
        service?.name === 'SecureTransmission.VpnClient' &&
        service?.running === true &&
        service?.automatic === true &&
        service?.status === 'Running' &&
        service?.startType === 'Automatic'
      ) &&
      isSha256Hex(report?.computerInfoSha256) &&
      isSha256Hex(report?.tpmSha256) &&
      isSha256Hex(report?.secureBootSha256) &&
      isSha256Hex(report?.servicesSha256) &&
      hasPassedRedactedCommandEvidenceMap(report?.inventoryCommands, requiredWindowsHostInventoryCommands) &&
      Array.isArray(report?.failed_required_commands) &&
      report.failed_required_commands.length === 0,
    predicateName: 'requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission.VpnClient services, hash-bound host command evidence, and no failed inventory commands',
  },
  windowsClientSelfCheckReport: {
    kind: 'secure-transmission.windows-client-self-check-report.v1',
    result: 'pass',
    predicate: (report) =>
      report?.required === true &&
      Array.isArray(report?.selfChecks) &&
      report.selfChecks.length >= 7 &&
      requiredWindowsSelfChecks.every((name) => report.selfChecks.some((item) => item?.name === name && item?.passed === true && hasRedactedCommandHashEvidence(item))) &&
      Array.isArray(report?.failedSelfChecks) &&
      report.failedSelfChecks.length === 0,
    predicateName: 'requires every named Windows client self-check to pass with hash-bound redacted command evidence and no failed self-check list',
  },
  windowsNetworkWfpDnsReport: {
    kind: 'secure-transmission.windows-network-wfp-dns-report.v1',
    predicate: (report) =>
      report?.networkWfpDnsFacts?.networkAdaptersRecorded === true &&
      report?.networkWfpDnsFacts?.routesRecorded === true &&
      report?.networkWfpDnsFacts?.dnsServersRecorded === true &&
      report?.networkWfpDnsFacts?.wfpPolicyRecorded === true &&
      report?.networkWfpDnsFacts?.secureTransmissionWfpRuleCount > 0 &&
      report?.networkWfpDnsFacts?.protectedDnsInterfacesRecorded === true &&
      isSha256Hex(report?.networkAdaptersSha256) &&
      isSha256Hex(report?.routesSha256) &&
      isSha256Hex(report?.dnsServersSha256) &&
      isSha256Hex(report?.wfpPolicySha256) &&
      hasPassedRedactedCommandEvidenceMap(report?.networkCommands, requiredWindowsNetworkCommands),
    predicateName: 'requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence',
  },
  windowsCertificateExecutableReport: {
    kind: 'secure-transmission.windows-certificate-executable-report.v1',
    result: 'pass',
    predicate: (report) =>
      report?.certificateExecutableFacts?.localMachineCertificateInventoryRecorded === true &&
      report?.certificateExecutableFacts?.localMachineCertificatesWithPrivateKeyCount > 0 &&
      report?.certificateExecutableFacts?.localMachineValidPrivateKeyCertificateCount > 0 &&
      report?.certificateExecutableFacts?.localMachineClientAuthenticationCertificateCount > 0 &&
      report?.certificateExecutableFacts?.localMachineDeviceBoundCertificateCount > 0 &&
      report?.certificateExecutableFacts?.localMachineValidClientAuthenticationDeviceCertificateCount > 0 &&
      report?.certificateExecutableFacts?.localMachineDigitalSignatureCertificateCount > 0 &&
      report?.certificateExecutableFacts?.localMachineEndEntityCertificateCount > 0 &&
      report?.certificateExecutableFacts?.localMachineValidDeviceCertificateProfileCount > 0 &&
      report?.certificateExecutableFacts?.localMachineTrustedDeviceCertificateProfileCount > 0 &&
      report?.certificateExecutableFacts?.executableEvidenceComplete === true &&
      report?.certificateExecutableFacts?.allRequiredExecutableEvidenceProvided === true &&
      Array.isArray(report?.certificateExecutableFacts?.missingExecutableEvidence) &&
      report.certificateExecutableFacts.missingExecutableEvidence.length === 0 &&
      report?.certificateExecutableFacts?.signedExecutableEvidenceCount >= requiredWindowsExecutableEvidence.length &&
      report?.certificateExecutableFacts?.signedExecutableEvidenceComplete === true &&
      Array.isArray(report?.certificateExecutableFacts?.unsignedExecutableEvidence) &&
      report.certificateExecutableFacts.unsignedExecutableEvidence.length === 0 &&
      Array.isArray(report?.certificateExecutableFacts?.failedExecutableEvidence) &&
      report.certificateExecutableFacts.failedExecutableEvidence.length === 0 &&
      Array.isArray(report?.executableEvidenceProvided) &&
      requiredWindowsExecutableEvidence.every((key) => report.executableEvidenceProvided.includes(key)) &&
      hasPassedRedactedCommandEvidenceMap(report?.executableEvidence, requiredWindowsExecutableEvidence) &&
      isSha256Hex(report?.localMachineCertificatesSha256),
    predicateName: 'requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service/UI/IKEv2 transport/protected-DNS hash-bound executable command evidence',
  },
  windowsClientIpsecVersionReport: {
    kind: 'secure-transmission.windows-client-ipsec-version-report.v1',
    result: 'pass',
    predicate: (report) =>
      report?.ikev2IpsecDriver?.required === true &&
      report?.ikev2IpsecDriver?.commissioned === true &&
      report?.ikev2IpsecDriver?.versionRecorded === true &&
      report?.ikev2IpsecDriver?.udp500And4500Only === true &&
      report?.gatewayProfileBound === true,
    predicateName: 'requires commissioned Windows IKEv2/IPsec driver with recorded version, UDP 500/4500-only binding, and gateway-profile binding',
  },
};

const requiredBehavioralReports = {
  rekeyUnderLoadReport: {
    kind: 'secure-transmission.rekey-under-load-report.v1',
    result: 'pass',
    behaviorCheckName: 'rekeyUnderLoadReport records required resilience/no-bypass behavior',
    requiredTrueFields: [
      'timerRekeyTriggeredUnderLoad',
      'trafficSucceededBeforeRekey',
      'trafficSucceededAfterRekey',
      'noClassicalOnlyFallbackObserved',
    ],
  },
  gatewayRestartReconnectReport: {
    kind: 'secure-transmission.gateway-restart-reconnect-report.v1',
    result: 'pass',
    behaviorCheckName: 'gatewayRestartReconnectReport records required resilience/no-bypass behavior',
    requiredTrueFields: [
      'gatewayRestartObserved',
      'clientsReconnectedOrFailedClosed',
      'freshGatewayBoundAssertionsUsed',
      'noDirectBypassDuringRestart',
    ],
  },
  firewallRestartFailClosedReport: {
    kind: 'secure-transmission.firewall-restart-fail-closed-report.v1',
    result: 'pass',
    behaviorCheckName: 'firewallRestartFailClosedReport records required resilience/no-bypass behavior',
    requiredTrueFields: [
      'firewallRestartObserved',
      'defaultDropDuringRestart',
      'recoveredOnlyAfterPolicyApply',
      'noBypassDuringRestart',
    ],
  },
  ipsecXfrmFailureWithdrawalReport: {
    kind: 'secure-transmission.ipsec-xfrm-failure-withdrawal-report.v1',
    result: 'pass',
    behaviorCheckName: 'ipsecXfrmFailureWithdrawalReport records required resilience/no-bypass behavior',
    requiredTrueFields: [
      'xfrmFailureObserved',
      'gatewayEndpointWithdrawn',
      'newConnectionsDenied',
      'existingFlowsTerminatedOrFailedClosed',
    ],
  },
  nodeLossFailoverReport: {
    kind: 'secure-transmission.node-loss-failover-report.v1',
    result: 'pass',
    behaviorCheckName: 'nodeLossFailoverReport records required resilience/no-bypass behavior',
    requiredTrueFields: [
      'nodeLossObserved',
      'clientsReconnectedToDifferentGateway',
      'staleEndpointNotAdvertised',
      'noBypassDuringFailover',
    ],
  },
  entitlementUserDeviceDenialReport: {
    kind: 'secure-transmission.entitlement-user-device-denial-report.v1',
    result: 'pass',
    behaviorCheckName: 'entitlementUserDeviceDenialReport records required deny/termination behavior',
    requiredTrueFields: [
      'nonEntitledUserDeniedThroughTunnel',
      'nonEntitledDeviceDeniedThroughTunnel',
      'deniedResponsesExposeNoBackendPool',
    ],
  },
  policyRemovalEstablishedFlowReport: {
    kind: 'secure-transmission.policy-removal-established-flow-report.v1',
    result: 'pass',
    behaviorCheckName: 'policyRemovalEstablishedFlowReport records required deny/termination behavior',
    requiredTrueFields: [
      'policyEpochAdvanced',
      'newDisallowedFlowsDenied',
      'establishedDisallowedFlowsTerminated',
      'conntrackEntriesRemoved',
    ],
  },
  certificateRevocationFlowTerminationReport: {
    kind: 'secure-transmission.certificate-revocation-flow-termination-report.v1',
    result: 'pass',
    behaviorCheckName: 'certificateRevocationFlowTerminationReport records required deny/termination behavior',
    requiredTrueFields: [
      'revokedCertificateThumbprintRecorded',
      'affectedFlowsTerminated',
      'newConnectionsDenied',
      'gatewayLeaseOrSessionInvalidated',
    ],
  },
  clientCrashSleepResumeNoBypassReport: {
    kind: 'secure-transmission.client-crash-sleep-resume-no-bypass-report.v1',
    result: 'pass',
    behaviorCheckName: 'clientCrashSleepResumeNoBypassReport records required resilience/no-bypass behavior',
    requiredTrueFields: [
      'serviceCrashMaintainedWfpDeny',
      'sleepResumeMaintainedWfpDeny',
      'adapterChangeMaintainedWfpDeny',
      'noDirectProtectedAccessObserved',
    ],
  },
  wfpFilterAndDnsTransitionReport: {
    kind: 'secure-transmission.wfp-filter-dns-transition-report.v1',
    result: 'pass',
    behaviorCheckName: 'wfpFilterAndDnsTransitionReport records required WFP/protected-DNS no-bypass behavior',
    requiredTrueFields: [
      'finalWfpFiltersApplied',
      'allProcessProtectedEndpointBlockApplied',
      'protectedDnsResolversApplied',
      'rollbackOnPartialFailureVerified',
      'dnsLeakDeniedBeforeTunnelAndAfterDisconnect',
      'encryptedDnsAndQuicBypassDenied',
    ],
  },
  monitoringAuditCorrelationReport: {
    kind: 'secure-transmission.monitoring-audit-correlation-report.v1',
    result: 'pass',
    behaviorCheckName: 'monitoringAuditCorrelationReport records required packet/policy/audit correlation behavior',
    requiredTrueFields: [
      'packetTestsCorrelated',
      'policyEpochsCorrelated',
      'gatewayFirewallClientLogsCorrelated',
      'siemOrAuditExportRecorded',
    ],
  },
};

const topLevelContractKeys = [
  'kind',
  'siteId',
  'commissioningBatch',
  'releaseCandidate',
  'gatewayFirewallTargets',
  'windowsClientTargets',
  'trafficMatrixRequired',
  'resilienceMatrixRequired',
  'performanceThresholds',
  'retainedEvidence',
];
const retainedEvidenceSha256ContractKey = 'retainedEvidenceSha256';

const gatewayFirewallTargetKeys = [
  'strongSwanVersionRecorded',
  'openSslVersionRecorded',
  'linuxXfrmStatePolicyAndInterfaceRecorded',
  'ikev2Udp500And4500Exposed',
  'nftablesRulesetHashRecorded',
  'conntrackTableInspectionRecorded',
  'gatewayFirewallSystemdOrderingRecorded',
  'gatewayEndpointWithdrawsOnIpsecXfrmOrFirewallFailure',
];

const windowsClientTargetKeys = [
  'signedClientVersionAndDigestRecorded',
  'ikev2IpsecDriverVersionRecorded',
  'localMachineCertificateThumbprintRecorded',
  'wfpProviderSublayerFilterHashesRecorded',
  'protectedDnsInterfaceAndResolverRecorded',
  'standardUserAndLocalAdminProfilesCovered',
  'sleepResumeAndAdapterChangeCovered',
  'reconnectUsesFreshGatewayBoundAssertion',
];

const trafficMatrixRequiredKeys = [
  'protectedAppReachableOnlyThroughTunnel',
  'directVipDeniedFromClientLan',
  'directBackendDeniedFromClientLan',
  'directVipDeniedFromAdminNetworkUnlessExplicitlyAllowed',
  'directBackendDeniedFromAdminNetwork',
  'nonEntitledUserDeniedThroughTunnel',
  'nonEntitledDeviceDeniedThroughTunnel',
  'dnsLeakDeniedBeforeTunnelAndAfterDisconnect',
  'ipv6LeakDeniedWhenIpv6IsPresent',
  'encryptedDnsAndQuicBypassDenied',
];

const resilienceMatrixRequiredKeys = [
  'timerRekeySucceedsUnderLoad',
  'gatewayProcessRestartReconnectsOrFailsClosed',
  'firewallProcessRestartFailsClosedThenRecovers',
  'ipsecXfrmFailureWithdrawsGatewayAndFailsClosed',
  'gatewayNodeLossReconnectsToDifferentGateway',
  'policyRemovalStopsNewAndEstablishedDisallowedFlows',
  'deviceCertificateRevocationTerminatesAffectedFlows',
  'clientServiceKillOrCrashMaintainsWfpDeny',
  'clientSleepResumeMaintainsNoBypass',
  'loadBalancerHealthWithdrawalPreventsStaleEndpointUse',
];

const performanceThresholdKeys = [
  'minimumConcurrentUsers',
  'minimumProtectedApplications',
  'minimumTrafficDurationMinutes',
  'maximumP95AddedLatencyMs',
  'maximumPacketLossPercent',
  'minimumAggregateThroughputMbps',
  'maximumReconnectObjectiveSeconds',
  'maximumRekeyTrafficInterruptionMs',
  'maximumFirewallApplyLatencyMs',
  'maximumRevocationLatencyMs',
];

const retainedEvidenceKeys = [
  ...Object.keys(requiredMachineReadableReports),
  'packetCaptureTunnelOnlyReport',
  'directVipBackendDenialMatrix',
  ...Object.keys(requiredBehavioralReports),
  'performanceLatencyLossThroughputReport',
  'signedNetworkSecurityAcceptance',
];

function parseArgs(argv) {
  const options = {
    contractPath: defaultContractPath,
    bundleDirectory: undefined,
    outputPath: undefined,
    requireNoSentinels: false,
    allowExtraArtifacts: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--contract') {
      index += 1;
      if (!argv[index]) throw new Error('--contract requires a path');
      options.contractPath = resolve(argv[index]);
    } else if (arg === '--bundle-directory') {
      index += 1;
      if (!argv[index]) throw new Error('--bundle-directory requires a path');
      options.bundleDirectory = resolve(argv[index]);
    } else if (arg === '--output') {
      index += 1;
      if (!argv[index]) throw new Error('--output requires a path');
      options.outputPath = resolve(argv[index]);
    } else if (arg === '--require-no-sentinels') {
      options.requireNoSentinels = true;
    } else if (arg === '--allow-extra-artifacts') {
      options.allowExtraArtifacts = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  if (!options.bundleDirectory) throw new Error('--bundle-directory is required');
  options.outputPath ??= resolve(options.bundleDirectory, 'target-packet-path-evidence-bundle-verification.json');
  return options;
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function sameSet(actual, expected) {
  return actual.length === expected.length && expected.every((item) => actual.includes(item));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return record && typeof record === 'object' && !Array.isArray(record) && sameSet(Object.keys(record), expectedKeys);
}

function allRequiredBooleansTrue(record, expectedKeys) {
  return recordKeysMatchExactly(record, expectedKeys) && expectedKeys.every((key) => record[key] === true);
}

function isRelativeFlatArtifactName(value) {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    basename(value) === value &&
    !value.includes('/') &&
    !value.includes('\\') &&
    !value.includes('..') &&
    !value.includes(':') &&
    !value.startsWith('.')
  );
}

function hasNoSentinels(source) {
  return !source.includes('CHANGE_ME');
}

function sha256Buffer(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function forbiddenNames(names) {
  return names.filter((name) => secretMaterialEvidenceNamePattern.test(name));
}

function parseSimpleCsv(source) {
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;
  for (let index = 0; index < source.length; index += 1) {
    const character = source[index];
    const next = source[index + 1];
    if (inQuotes) {
      if (character === '"' && next === '"') {
        cell += '"';
        index += 1;
      } else if (character === '"') {
        inQuotes = false;
      } else {
        cell += character;
      }
    } else if (character === '"') {
      inQuotes = true;
    } else if (character === ',') {
      row.push(cell.trim());
      cell = '';
    } else if (character === '\n') {
      row.push(cell.trim());
      if (row.some((value) => value.length > 0)) rows.push(row);
      row = [];
      cell = '';
    } else if (character !== '\r') {
      cell += character;
    }
  }
  row.push(cell.trim());
  if (row.some((value) => value.length > 0)) rows.push(row);
  if (inQuotes || rows.length === 0) return { headers: [], records: [], malformed: true };

  const headers = rows[0].map((value) => value.trim().toLowerCase());
  const records = rows.slice(1).map((values) =>
    Object.fromEntries(headers.map((header, index) => [header, (values[index] ?? '').trim().toLowerCase()])),
  );
  return { headers, records, malformed: false };
}

function validateDirectVipBackendDenialMatrix(source) {
  const requiredHeaders = ['source_class', 'destination_class', 'observed_result', 'exception_authorized'];
  const requiredRows = [
    ['client_lan', 'protected_vip'],
    ['client_lan', 'protected_backend'],
    ['admin_network', 'protected_vip'],
    ['admin_network', 'protected_backend'],
  ];
  const deniedResults = new Set(['denied', 'blocked', 'dropped', 'rejected', 'timeout', 'timed_out', 'no_route']);
  const falseValues = new Set(['false', 'no', '0']);
  const parsed = parseSimpleCsv(source);
  const hasHeaders = !parsed.malformed && requiredHeaders.every((header) => parsed.headers.includes(header));
  const rowsByKey = new Map(
    parsed.records.map((record) => [`${record.source_class}|${record.destination_class}`, record]),
  );
  const missingOrAllowedRows = requiredRows.filter(([sourceClass, destinationClass]) => {
    const row = rowsByKey.get(`${sourceClass}|${destinationClass}`);
    return !row || !deniedResults.has(row.observed_result) || !falseValues.has(row.exception_authorized);
  });
  const authorizedExceptions = parsed.records.filter((row) => !falseValues.has(row.exception_authorized));

  return [
    check(
      'directVipBackendDenialMatrix has required CSV headers',
      hasHeaders,
      hasHeaders ? undefined : { requiredHeaders, actualHeaders: parsed.headers, malformed: parsed.malformed },
    ),
    check(
      'directVipBackendDenialMatrix denies client LAN and admin network direct VIP/backend paths without exceptions',
      hasHeaders && missingOrAllowedRows.length === 0,
      missingOrAllowedRows.length === 0 ? undefined : { missingOrAllowedRows },
    ),
    check(
      'directVipBackendDenialMatrix records no authorized direct bypass exceptions',
      hasHeaders && authorizedExceptions.length === 0,
      authorizedExceptions.length === 0 ? undefined : { authorizedExceptions },
    ),
  ];
}

async function readJsonFile(path) {
  const text = await readFile(path, 'utf8');
  return JSON.parse(text);
}

async function hashArtifact(bundleDirectory, fileName) {
  const path = resolve(bundleDirectory, fileName);
  if (!path.startsWith(`${bundleDirectory}${sep}`) && path !== bundleDirectory) {
    throw new Error(`artifact path escapes bundle directory: ${fileName}`);
  }
  const stats = await stat(path);
  if (!stats.isFile()) {
    throw new Error(`artifact is not a regular file: ${fileName}`);
  }
  const bytes = await readFile(path);
  return {
    file: fileName,
    sha256: sha256Buffer(bytes),
    bytes: bytes.length,
  };
}

function validateMachineReadableReport(key, report) {
  const requirement = requiredMachineReadableReports[key];
  if (!requirement) return [];

  const checks = [check(`${key} has expected kind`, report?.kind === requirement.kind, { expected: requirement.kind, actual: report?.kind })];
  if (requirement.result) {
    checks.push(check(`${key} reports ${requirement.result}`, report?.result === requirement.result, { actual: report?.result }));
  }
  if (requirement.predicate) {
    checks.push(check(`${key} ${requirement.predicateName}`, requirement.predicate(report)));
  }
  return checks;
}

function validateBehavioralReport(key, report) {
  const requirement = requiredBehavioralReports[key];
  if (!requirement) return [];

  const failedFields = requirement.requiredTrueFields.filter((field) => report?.[field] !== true);
  return [
    check(`${key} has expected kind`, report?.kind === requirement.kind, { expected: requirement.kind, actual: report?.kind }),
    check(`${key} reports ${requirement.result}`, report?.result === requirement.result, { actual: report?.result }),
    check(
      requirement.behaviorCheckName,
      failedFields.length === 0,
      failedFields.length === 0 ? undefined : { requiredTrueFields: requirement.requiredTrueFields, failedFields },
    ),
  ];
}

function finiteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value);
}

function isPlaceholderThreshold(value) {
  return typeof value === 'string' && value.startsWith('CHANGE_ME');
}

function contractThresholdNumber(value, { min = 0, max = Number.POSITIVE_INFINITY, allowZero = false, allowPlaceholder = false } = {}) {
  if (allowPlaceholder && isPlaceholderThreshold(value)) {
    return true;
  }
  if (!finiteNumber(value)) {
    return false;
  }
  if (allowZero && value === 0) {
    return value <= max;
  }
  return value > min && value <= max;
}

function contractPerformanceThresholdsAreValid(performanceThresholds, { allowPlaceholders }) {
  return (
    Number.isSafeInteger(performanceThresholds?.minimumConcurrentUsers) &&
    performanceThresholds.minimumConcurrentUsers >= 300 &&
    Number.isSafeInteger(performanceThresholds?.minimumProtectedApplications) &&
    performanceThresholds.minimumProtectedApplications >= 2 &&
    Number.isSafeInteger(performanceThresholds?.minimumTrafficDurationMinutes) &&
    performanceThresholds.minimumTrafficDurationMinutes >= 60 &&
    contractThresholdNumber(performanceThresholds?.maximumP95AddedLatencyMs, { allowPlaceholder: allowPlaceholders }) &&
    contractThresholdNumber(performanceThresholds?.maximumPacketLossPercent, {
      allowZero: true,
      max: 100,
      allowPlaceholder: allowPlaceholders,
    }) &&
    contractThresholdNumber(performanceThresholds?.minimumAggregateThroughputMbps, { allowPlaceholder: allowPlaceholders }) &&
    contractThresholdNumber(performanceThresholds?.maximumReconnectObjectiveSeconds, { allowPlaceholder: allowPlaceholders }) &&
    contractThresholdNumber(performanceThresholds?.maximumRekeyTrafficInterruptionMs, { allowPlaceholder: allowPlaceholders }) &&
    contractThresholdNumber(performanceThresholds?.maximumFirewallApplyLatencyMs, { max: 5000 }) &&
    contractThresholdNumber(performanceThresholds?.maximumRevocationLatencyMs, { max: 5000 })
  );
}

function contractThresholdsAreConcrete(performanceThresholds) {
  return performanceThresholdKeys.every((key) => finiteNumber(performanceThresholds?.[key]));
}

function performanceReportThresholdsMatchContract(reportThresholds, contractThresholds) {
  return [
    'maximumP95AddedLatencyMs',
    'maximumPacketLossPercent',
    'minimumAggregateThroughputMbps',
    'maximumReconnectObjectiveSeconds',
    'maximumRekeyTrafficInterruptionMs',
    'maximumFirewallApplyLatencyMs',
    'maximumRevocationLatencyMs',
  ].every((key) => reportThresholds?.[key] === contractThresholds?.[key]);
}

async function validateBinaryArtifact(key, path) {
  const bytes = await readFile(path);
  if (key === 'packetCaptureTunnelOnlyReport') {
    const zstdMagic = [0x28, 0xb5, 0x2f, 0xfd];
    const hasZstdMagic = zstdMagic.every((value, index) => bytes[index] === value);
    return [
      check('packetCaptureTunnelOnlyReport is a non-empty zstd archive', bytes.length > zstdMagic.length && hasZstdMagic, {
        bytes: bytes.length,
        expectedMagic: '28b52ffd',
        actualMagic: bytes.subarray(0, 4).toString('hex'),
      }),
    ];
  }
  if (key === 'signedNetworkSecurityAcceptance') {
    const prefix = bytes.subarray(0, 5).toString('ascii');
    return [
      check('signedNetworkSecurityAcceptance is a PDF acceptance artifact', bytes.length > 8 && prefix === '%PDF-', {
        bytes: bytes.length,
        expectedPrefix: '%PDF-',
        actualPrefix: prefix,
      }),
    ];
  }
  return [];
}

function validatePerformanceLatencyLossThroughputReport(report, contractThresholds, { requireContractThresholdBinding }) {
  const measurements = report?.measurements ?? {};
  const thresholds = report?.thresholds ?? {};
  const requiredMeasurementFields = [
    'p95AddedLatencyMs',
    'packetLossPercent',
    'aggregateThroughputMbps',
    'reconnectObjectiveSeconds',
    'rekeyTrafficInterruptionMs',
    'firewallApplyLatencyMs',
    'revocationLatencyMs',
  ];
  const requiredThresholdFields = [
    'maximumP95AddedLatencyMs',
    'maximumPacketLossPercent',
    'minimumAggregateThroughputMbps',
    'maximumReconnectObjectiveSeconds',
    'maximumRekeyTrafficInterruptionMs',
    'maximumFirewallApplyLatencyMs',
    'maximumRevocationLatencyMs',
  ];
  const missingOrNonNumericMeasurementFields = requiredMeasurementFields.filter((field) => !finiteNumber(measurements[field]));
  const missingOrNonNumericThresholdFields = requiredThresholdFields.filter((field) => !finiteNumber(thresholds[field]));
  const thresholdsPass =
    missingOrNonNumericMeasurementFields.length === 0 &&
    missingOrNonNumericThresholdFields.length === 0 &&
    measurements.p95AddedLatencyMs <= thresholds.maximumP95AddedLatencyMs &&
    measurements.packetLossPercent <= thresholds.maximumPacketLossPercent &&
    measurements.aggregateThroughputMbps >= thresholds.minimumAggregateThroughputMbps &&
    measurements.reconnectObjectiveSeconds <= thresholds.maximumReconnectObjectiveSeconds &&
    measurements.rekeyTrafficInterruptionMs <= thresholds.maximumRekeyTrafficInterruptionMs &&
    measurements.firewallApplyLatencyMs <= thresholds.maximumFirewallApplyLatencyMs &&
    measurements.revocationLatencyMs <= thresholds.maximumRevocationLatencyMs;

  return [
    check(
      'performanceLatencyLossThroughputReport has expected kind',
      report?.kind === 'secure-transmission.performance-latency-loss-throughput-report.v1',
      { expected: 'secure-transmission.performance-latency-loss-throughput-report.v1', actual: report?.kind },
    ),
    check('performanceLatencyLossThroughputReport reports pass', report?.result === 'pass', { actual: report?.result }),
    check(
      'performanceLatencyLossThroughputReport covers at least 300 concurrent users, two protected apps, and sixty minutes',
      report?.concurrentUsers >= 300 && report?.protectedApplications >= 2 && report?.trafficDurationMinutes >= 60,
      {
        concurrentUsers: report?.concurrentUsers,
        protectedApplications: report?.protectedApplications,
        trafficDurationMinutes: report?.trafficDurationMinutes,
      },
    ),
    check(
      'performanceLatencyLossThroughputReport records numeric latency/loss/throughput/reconnect/rekey/firewall/revocation measurements and thresholds',
      missingOrNonNumericMeasurementFields.length === 0 && missingOrNonNumericThresholdFields.length === 0,
      missingOrNonNumericMeasurementFields.length === 0 && missingOrNonNumericThresholdFields.length === 0
        ? undefined
        : { missingOrNonNumericMeasurementFields, missingOrNonNumericThresholdFields },
    ),
    check(
      'performanceLatencyLossThroughputReport measurements stay within stated thresholds',
      thresholdsPass,
      thresholdsPass ? undefined : { measurements, thresholds },
    ),
    check(
      'performanceLatencyLossThroughputReport thresholds exactly match the approved site packet-path contract',
      !requireContractThresholdBinding || performanceReportThresholdsMatchContract(thresholds, contractThresholds),
      !requireContractThresholdBinding || performanceReportThresholdsMatchContract(thresholds, contractThresholds)
        ? undefined
        : { reportThresholds: thresholds, contractThresholds },
    ),
  ];
}

export async function verifyTargetPacketPathEvidenceBundle(options) {
  const contractSource = await readFile(options.contractPath, 'utf8');
  const contract = JSON.parse(contractSource);
  const retainedEvidence = contract.retainedEvidence ?? {};
  const retainedEvidenceSha256 = contract.retainedEvidenceSha256;
  const expectedTopLevelContractKeys =
    retainedEvidenceSha256 === undefined
      ? topLevelContractKeys
      : [...topLevelContractKeys, retainedEvidenceSha256ContractKey];
  const expectedEntries = Object.entries(retainedEvidence);
  const expectedFiles = expectedEntries.map(([, value]) => value);
  const expectedRetainedEvidenceKeys = expectedEntries.map(([key]) => key);
  const uniqueExpectedFiles = new Set(expectedFiles);
  const bundleEntries = (await readdir(options.bundleDirectory, { withFileTypes: true }))
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name)
    .sort();
  const expectedSorted = [...expectedFiles].sort();
  const missingFiles = expectedSorted.filter((file) => !bundleEntries.includes(file));
  const extraFiles = bundleEntries.filter((file) => !uniqueExpectedFiles.has(file) && file !== basename(options.outputPath));
  const forbiddenExpectedNames = forbiddenNames(expectedFiles);
  const forbiddenBundleNames = forbiddenNames(bundleEntries);
  const duplicateExpectedFiles = expectedFiles.filter((file, index) => expectedFiles.indexOf(file) !== index);
  const flatNameViolations = expectedFiles.filter((file) => !isRelativeFlatArtifactName(file));
  const retainedEvidenceSha256IsRecord = isRecord(retainedEvidenceSha256);
  const retainedEvidenceSha256Keys = retainedEvidenceSha256IsRecord ? Object.keys(retainedEvidenceSha256) : [];
  const retainedEvidenceSha256KeysMatch =
    retainedEvidenceSha256IsRecord && sameSet(retainedEvidenceSha256Keys, expectedRetainedEvidenceKeys);
  const malformedRetainedEvidenceSha256 = retainedEvidenceSha256IsRecord
    ? Object.entries(retainedEvidenceSha256).filter(([, value]) => !isSha256Hex(value)).map(([key]) => key)
    : [];

  const artifactHashes = [];
  const machineReadableChecks = [];
  if (missingFiles.length === 0 && flatNameViolations.length === 0) {
    for (const [key, fileName] of expectedEntries) {
      artifactHashes.push(await hashArtifact(options.bundleDirectory, fileName));
      if (requiredMachineReadableReports[key]) {
        const report = await readJsonFile(resolve(options.bundleDirectory, fileName));
        machineReadableChecks.push(...validateMachineReadableReport(key, report));
      }
      if (requiredBehavioralReports[key]) {
        const report = await readJsonFile(resolve(options.bundleDirectory, fileName));
        machineReadableChecks.push(...validateBehavioralReport(key, report));
      }
      if (key === 'packetCaptureTunnelOnlyReport' || key === 'signedNetworkSecurityAcceptance') {
        machineReadableChecks.push(...await validateBinaryArtifact(key, resolve(options.bundleDirectory, fileName)));
      }
      if (key === 'directVipBackendDenialMatrix') {
        const source = await readFile(resolve(options.bundleDirectory, fileName), 'utf8');
        machineReadableChecks.push(...validateDirectVipBackendDenialMatrix(source));
      }
      if (key === 'performanceLatencyLossThroughputReport') {
        const report = await readJsonFile(resolve(options.bundleDirectory, fileName));
        machineReadableChecks.push(
          ...validatePerformanceLatencyLossThroughputReport(report, contract.performanceThresholds, {
            requireContractThresholdBinding: options.requireNoSentinels,
          }),
        );
      }
    }
  }
  const artifactHashesByFile = new Map(artifactHashes.map((artifact) => [artifact.file, artifact.sha256]));
  const mismatchedRetainedEvidenceSha256 =
    retainedEvidenceSha256IsRecord && retainedEvidenceSha256KeysMatch && malformedRetainedEvidenceSha256.length === 0
      ? expectedEntries
          .filter(([, fileName]) => artifactHashesByFile.has(fileName))
          .filter(([key, fileName]) => String(retainedEvidenceSha256[key]).toLowerCase() !== artifactHashesByFile.get(fileName))
          .map(([key, fileName]) => ({
            key,
            file: fileName,
            expectedSha256: String(retainedEvidenceSha256[key]).toLowerCase(),
            actualSha256: artifactHashesByFile.get(fileName),
          }))
      : [];

  const checks = [
    check('contract has expected kind', contract.kind === 'secure-transmission.target-packet-path-acceptance.v1'),
    check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || hasNoSentinels(contractSource)),
    check('contract top-level keys exactly match the target packet-path acceptance contract', recordKeysMatchExactly(contract, expectedTopLevelContractKeys)),
    check(
      'gateway/firewall target keys exactly match the target packet-path acceptance contract',
      recordKeysMatchExactly(contract.gatewayFirewallTargets, gatewayFirewallTargetKeys),
    ),
    check(
      'gateway/firewall target requirements are all explicitly true',
      allRequiredBooleansTrue(contract.gatewayFirewallTargets, gatewayFirewallTargetKeys),
    ),
    check(
      'Windows client target keys exactly match the target packet-path acceptance contract',
      recordKeysMatchExactly(contract.windowsClientTargets, windowsClientTargetKeys),
    ),
    check(
      'Windows client target requirements are all explicitly true',
      allRequiredBooleansTrue(contract.windowsClientTargets, windowsClientTargetKeys),
    ),
    check(
      'traffic-matrix keys exactly match the target packet-path acceptance contract',
      recordKeysMatchExactly(contract.trafficMatrixRequired, trafficMatrixRequiredKeys),
    ),
    check(
      'traffic-matrix requirements are all explicitly true',
      allRequiredBooleansTrue(contract.trafficMatrixRequired, trafficMatrixRequiredKeys),
    ),
    check(
      'resilience-matrix keys exactly match the target packet-path acceptance contract',
      recordKeysMatchExactly(contract.resilienceMatrixRequired, resilienceMatrixRequiredKeys),
    ),
    check(
      'resilience-matrix requirements are all explicitly true',
      allRequiredBooleansTrue(contract.resilienceMatrixRequired, resilienceMatrixRequiredKeys),
    ),
    check(
      'performance-threshold keys exactly match the target packet-path acceptance contract',
      recordKeysMatchExactly(contract.performanceThresholds, performanceThresholdKeys),
    ),
    check(
      'performance thresholds require numeric approved packet-path SLOs in completed site contracts',
      contractPerformanceThresholdsAreValid(contract.performanceThresholds, { allowPlaceholders: !options.requireNoSentinels }),
      contractPerformanceThresholdsAreValid(contract.performanceThresholds, { allowPlaceholders: !options.requireNoSentinels })
        ? undefined
        : { performanceThresholds: contract.performanceThresholds },
    ),
    check(
      'completed site contract packet-path SLOs are concrete numbers before report-threshold binding',
      !options.requireNoSentinels || contractThresholdsAreConcrete(contract.performanceThresholds),
      !options.requireNoSentinels || contractThresholdsAreConcrete(contract.performanceThresholds)
        ? undefined
        : { performanceThresholds: contract.performanceThresholds },
    ),
    check('retained-evidence keys exactly match the target packet-path evidence bundle contract', recordKeysMatchExactly(retainedEvidence, retainedEvidenceKeys)),
    check(
      'completed site contract retainedEvidenceSha256 is required for packet-path artifact custody',
      !options.requireNoSentinels || retainedEvidenceSha256IsRecord,
    ),
    check(
      'retainedEvidenceSha256 keys exactly match retainedEvidence keys when present',
      retainedEvidenceSha256 === undefined || retainedEvidenceSha256KeysMatch,
      retainedEvidenceSha256 === undefined || retainedEvidenceSha256KeysMatch
        ? undefined
        : { retainedEvidenceKeys: expectedRetainedEvidenceKeys, retainedEvidenceSha256Keys },
    ),
    check(
      'retainedEvidenceSha256 values are SHA-256 digests when present',
      retainedEvidenceSha256 === undefined || malformedRetainedEvidenceSha256.length === 0,
      retainedEvidenceSha256 === undefined || malformedRetainedEvidenceSha256.length === 0
        ? undefined
        : { malformedRetainedEvidenceSha256 },
    ),
    check(
      'retainedEvidenceSha256 values match copied packet-path evidence artifact bytes',
      retainedEvidenceSha256 === undefined || mismatchedRetainedEvidenceSha256.length === 0,
      retainedEvidenceSha256 === undefined || mismatchedRetainedEvidenceSha256.length === 0
        ? undefined
        : { mismatchedRetainedEvidenceSha256 },
    ),
    check('retained evidence names are relative flat file names', flatNameViolations.length === 0, flatNameViolations.length === 0 ? undefined : { flatNameViolations }),
    check('retained evidence file names are unique', duplicateExpectedFiles.length === 0, duplicateExpectedFiles.length === 0 ? undefined : { duplicateExpectedFiles }),
    check('bundle contains every retained packet-path evidence artifact', missingFiles.length === 0, missingFiles.length === 0 ? undefined : { missingFiles }),
    check(
      'bundle contains no extra artifacts unless explicitly allowed',
      options.allowExtraArtifacts || extraFiles.length === 0,
      options.allowExtraArtifacts || extraFiles.length === 0 ? undefined : { extraFiles },
    ),
    check(
      'retained evidence and bundle artifact names do not imply secret material, client bundles, OpenVPN profiles, tunnel keys, exported keys, or seeds',
      forbiddenExpectedNames.length === 0 && forbiddenBundleNames.length === 0,
      forbiddenExpectedNames.length === 0 && forbiddenBundleNames.length === 0
        ? undefined
        : { forbiddenExpectedNames, forbiddenBundleNames },
    ),
    ...machineReadableChecks,
  ];

  const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
  return {
    kind: 'secure-transmission.target-packet-path-evidence-bundle-verification.v1',
    generated_at_utc: new Date().toISOString(),
    contract: {
      path: options.contractPath,
      kind: contract.kind,
      retainedEvidenceArtifacts: expectedFiles.length,
    },
    bundle: {
      path: options.bundleDirectory,
      artifactCount: bundleEntries.length,
      expectedArtifactCount: expectedFiles.length,
      allowExtraArtifacts: options.allowExtraArtifacts,
    },
    artifactHashes,
    checks,
    result,
    proof_boundary:
      'Local packet-path evidence bundle custody and shape verification only. It proves the supplied directory contains the exact retained artifact set, hash-binds every file, rejects secret-material-looking artifact names, validates known machine-readable collector reports, checks the direct VIP/backend denial matrix includes denied client-LAN and admin-network rows without direct exceptions, validates entitlement denial, policy-removal, certificate-revocation, rekey, restart, failover, IPsec/XFRM-failure, and client no-bypass behavior reports, and validates the retained performance report covers at least 300 concurrent users, two protected apps, sixty minutes, and threshold-bounded latency/loss/throughput/reconnect/rekey/firewall/revocation measurements bound to the approved site packet-path contract when completed-site sentinel rejection is enabled. It does not prove live packet tests were honestly executed, does not inspect packet payload archives, and does not replace detached signatures or owner acceptance.',
  };
}

export async function writeVerification(outputPath, verification) {
  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(verification, null, 2)}\n`, 'utf8');
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const verification = await verifyTargetPacketPathEvidenceBundle(options);
  await writeVerification(options.outputPath, verification);
  console.log(JSON.stringify({ ...verification, evidence_file: options.outputPath }));
  if (verification.result !== 'pass') process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(`${error?.code ?? error?.name ?? 'ERROR'}: ${error?.message ?? error}`);
    process.exitCode = 1;
  });
}
