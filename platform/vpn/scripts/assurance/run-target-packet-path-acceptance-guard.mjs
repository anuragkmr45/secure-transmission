#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'target-packet-path-acceptance.example.json'),
    outputPath: undefined,
    requireNoSentinels: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--contract') {
      index += 1;
      if (!argv[index]) throw new Error('--contract requires a path');
      options.contractPath = resolve(argv[index]);
    } else if (arg === '--output') {
      index += 1;
      if (!argv[index]) throw new Error('--output requires a path');
      options.outputPath = resolve(argv[index]);
    } else if (arg === '--require-no-sentinels') {
      options.requireNoSentinels = true;
    } else if (!arg.startsWith('--') && options.outputPath === undefined) {
      options.outputPath = resolve(arg);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  return options;
}

const options = parseArgs(process.argv.slice(2));

const files = {
  contract: options.contractPath,
  productionDossier: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
  linuxDataplaneContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'linux-dataplane-target-commissioning.example.json'),
  vpnHaTrafficContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'vpn-ha-traffic-acceptance.example.json'),
  windowsClientBypassContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-bypass-acceptance.example.json'),
  localProofPack: resolve(root, 'scripts', 'assurance', 'run-local-proof-pack.ps1'),
  manifestWriter: resolve(root, 'scripts', 'assurance', 'write-demo-evidence-manifest.ps1'),
  manifestVerifier: resolve(root, 'scripts', 'assurance', 'verify-demo-evidence-manifest.ps1'),
  linuxTargetPacketPathCollector: resolve(root, 'scripts', 'assurance', 'collect-linux-target-packet-path-evidence.mjs'),
  integrationClient: resolve(root, 'deploy', 'local-strongswan', 'integration-client.sh'),
  windowsTargetEvidenceCollector: resolve(root, 'scripts', 'windows', 'collect-windows-client-target-evidence.mjs'),
  targetPacketPathEvidenceBundleAssembler: resolve(root, 'scripts', 'assurance', 'assemble-target-packet-path-evidence-bundle.mjs'),
  targetPacketPathEvidenceBundleVerifier: resolve(root, 'scripts', 'assurance', 'verify-target-packet-path-evidence-bundle.mjs'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  productCharter: resolve(root, 'Docs', 'ARCHITECTURE.md'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `target-packet-path-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function allTrue(record, keys) {
  return keys.every((key) => record?.[key] === true);
}

function exactStringSet(actual, expected) {
  if (!Array.isArray(actual) || actual.length !== expected.length) {
    return false;
  }
  const expectedSet = new Set(expected);
  return actual.every((item) => typeof item === 'string' && expectedSet.has(item));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return exactStringSet(Object.keys(record ?? {}).sort(), [...expectedKeys].sort());
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isSha256Hex(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/iu.test(value);
}

function countTrue(record) {
  return Object.values(record ?? {}).filter((value) => value === true).length;
}

function isFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value);
}

function isPlaceholderThreshold(value) {
  return typeof value === 'string' && value.startsWith('CHANGE_ME');
}

function thresholdNumber(value, { min = 0, max = Number.POSITIVE_INFINITY, allowZero = false } = {}) {
  if (!options.requireNoSentinels && isPlaceholderThreshold(value)) {
    return true;
  }
  if (!isFiniteNumber(value)) {
    return false;
  }
  if (allowZero && value === 0) {
    return value <= max;
  }
  return value > min && value <= max;
}

function siteThresholdValue(value) {
  return isFiniteNumber(value) ? value : null;
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  productionDossierSource,
  linuxDataplaneContractSource,
  vpnHaTrafficContractSource,
  windowsClientBypassContractSource,
  localProofPack,
  manifestWriter,
  manifestVerifier,
  linuxTargetPacketPathCollector,
  integrationClient,
  windowsTargetEvidenceCollector,
  targetPacketPathEvidenceBundleAssembler,
  targetPacketPathEvidenceBundleVerifier,
  kubernetesReadme,
  endToEndGuide,
  status,
  productCharter,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.productionDossier, 'utf8'),
  readFile(files.linuxDataplaneContract, 'utf8'),
  readFile(files.vpnHaTrafficContract, 'utf8'),
  readFile(files.windowsClientBypassContract, 'utf8'),
  readFile(files.localProofPack, 'utf8'),
  readFile(files.manifestWriter, 'utf8'),
  readFile(files.manifestVerifier, 'utf8'),
  readFile(files.linuxTargetPacketPathCollector, 'utf8'),
  readFile(files.integrationClient, 'utf8'),
  readFile(files.windowsTargetEvidenceCollector, 'utf8'),
  readFile(files.targetPacketPathEvidenceBundleAssembler, 'utf8'),
  readFile(files.targetPacketPathEvidenceBundleVerifier, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.productCharter, 'utf8'),
]);

let contract;
let productionDossier;
try {
  contract = JSON.parse(contractSource);
  productionDossier = JSON.parse(productionDossierSource);
} catch (error) {
  throw new Error(`target packet-path acceptance input is not valid JSON: ${error.message}`);
}

const gatewayFirewallKeys = [
  'strongSwanVersionRecorded',
  'openSslVersionRecorded',
  'linuxXfrmStatePolicyAndInterfaceRecorded',
  'ikev2Udp500And4500Exposed',
  'nftablesRulesetHashRecorded',
  'conntrackTableInspectionRecorded',
  'gatewayFirewallSystemdOrderingRecorded',
  'gatewayEndpointWithdrawsOnIpsecXfrmOrFirewallFailure',
];
const windowsClientKeys = [
  'signedClientVersionAndDigestRecorded',
  'ikev2IpsecDriverVersionRecorded',
  'localMachineCertificateThumbprintRecorded',
  'wfpProviderSublayerFilterHashesRecorded',
  'protectedDnsInterfaceAndResolverRecorded',
  'standardUserAndLocalAdminProfilesCovered',
  'sleepResumeAndAdapterChangeCovered',
  'reconnectUsesFreshGatewayBoundAssertion',
];
const trafficKeys = [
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
const resilienceKeys = [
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
const retainedEvidenceKeys = [
  'targetHostInventory',
  'gatewayStrongSwanIpsecVersionReport',
  'windowsTargetHostInventory',
  'windowsClientSelfCheckReport',
  'windowsNetworkWfpDnsReport',
  'windowsCertificateExecutableReport',
  'windowsClientIpsecVersionReport',
  'packetCaptureTunnelOnlyReport',
  'nftablesConntrackApplyReport',
  'wfpFilterAndDnsTransitionReport',
  'directVipBackendDenialMatrix',
  'entitlementUserDeviceDenialReport',
  'rekeyUnderLoadReport',
  'gatewayRestartReconnectReport',
  'firewallRestartFailClosedReport',
  'ipsecXfrmFailureWithdrawalReport',
  'nodeLossFailoverReport',
  'policyRemovalEstablishedFlowReport',
  'certificateRevocationFlowTerminationReport',
  'clientCrashSleepResumeNoBypassReport',
  'performanceLatencyLossThroughputReport',
  'monitoringAuditCorrelationReport',
  'signedNetworkSecurityAcceptance',
];
const expectedRetainedEvidence = {
  targetHostInventory: 'target-host-inventory.json',
  gatewayStrongSwanIpsecVersionReport: 'gateway-strongswan-ipsec-version-report.json',
  windowsTargetHostInventory: 'windows-target-host-inventory.json',
  windowsClientSelfCheckReport: 'windows-client-self-check-report.json',
  windowsNetworkWfpDnsReport: 'windows-network-wfp-dns-report.json',
  windowsCertificateExecutableReport: 'windows-certificate-executable-report.json',
  windowsClientIpsecVersionReport: 'windows-client-ipsec-version-report.json',
  packetCaptureTunnelOnlyReport: 'packet-capture-tunnel-only-report.tar.zst',
  nftablesConntrackApplyReport: 'nftables-conntrack-apply-report.json',
  wfpFilterAndDnsTransitionReport: 'wfp-filter-dns-transition-report.json',
  directVipBackendDenialMatrix: 'direct-vip-backend-denial-matrix.csv',
  entitlementUserDeviceDenialReport: 'entitlement-user-device-denial-report.json',
  rekeyUnderLoadReport: 'rekey-under-load-report.json',
  gatewayRestartReconnectReport: 'gateway-restart-reconnect-report.json',
  firewallRestartFailClosedReport: 'firewall-restart-fail-closed-report.json',
  ipsecXfrmFailureWithdrawalReport: 'ipsec-xfrm-failure-withdrawal-report.json',
  nodeLossFailoverReport: 'node-loss-failover-report.json',
  policyRemovalEstablishedFlowReport: 'policy-removal-established-flow-report.json',
  certificateRevocationFlowTerminationReport: 'certificate-revocation-flow-termination-report.json',
  clientCrashSleepResumeNoBypassReport: 'client-crash-sleep-resume-no-bypass-report.json',
  performanceLatencyLossThroughputReport: 'performance-latency-loss-throughput-report.json',
  monitoringAuditCorrelationReport: 'monitoring-audit-correlation-report.json',
  signedNetworkSecurityAcceptance: 'signed-network-security-packet-path-acceptance.pdf',
};
const secretMaterialEvidenceNamePattern =
  /(?:^|[-_.])(pfx|pkcs12|private[-_.]?key|password|passwd|pwd|secret|token|credential|tls[-_.]?key|vpn[-_.]?key|session[-_.]?key|raw[-_.]?key|client[-_.]?bundle|openvpn[-_.]?profile|ca[-_.]?key)(?:[-_.]|$)/iu;

function hasExactRetainedEvidence(retainedEvidence) {
  const entries = Object.entries(retainedEvidence ?? {});
  const expectedEntries = Object.entries(expectedRetainedEvidence);
  return (
    entries.length === expectedEntries.length &&
    expectedEntries.every(([key, value]) => retainedEvidence?.[key] === value)
  );
}

function hasUniqueRetainedEvidenceValues(retainedEvidence) {
  const values = Object.values(retainedEvidence ?? {});
  return new Set(values).size === values.length;
}

function forbiddenSecretMaterialEvidence(retainedEvidence) {
  return Object.values(retainedEvidence ?? {}).filter((value) =>
    typeof value === 'string' && secretMaterialEvidenceNamePattern.test(value),
  );
}

const staticGuards = productionDossier.staticGuardEvidenceRequired ?? {};
const liveEvidence = productionDossier.liveAcceptanceEvidenceRequired ?? {};
const retainedDossierArtifacts = productionDossier.retainedProductionDossierArtifacts ?? [];
const forbiddenSecretMaterialArtifacts = forbiddenSecretMaterialEvidence(contract.retainedEvidence);
const retainedEvidenceSha256 = contract.retainedEvidenceSha256;
const expectedTopLevelContractKeys =
  retainedEvidenceSha256 === undefined
    ? topLevelContractKeys
    : [...topLevelContractKeys, 'retainedEvidenceSha256'];
const retainedEvidenceSha256IsRecord = isRecord(retainedEvidenceSha256);
const retainedEvidenceSha256Keys = retainedEvidenceSha256IsRecord ? Object.keys(retainedEvidenceSha256) : [];
const retainedEvidenceSha256MissingKeys = retainedEvidenceSha256IsRecord
  ? retainedEvidenceKeys.filter((key) => !retainedEvidenceSha256Keys.includes(key))
  : [];
const retainedEvidenceSha256StaleKeys = retainedEvidenceSha256IsRecord
  ? retainedEvidenceSha256Keys.filter((key) => !retainedEvidenceKeys.includes(key))
  : [];
const malformedRetainedEvidenceSha256Keys = retainedEvidenceSha256IsRecord
  ? Object.entries(retainedEvidenceSha256).filter(([, value]) => !isSha256Hex(value)).map(([key]) => key)
  : [];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.target-packet-path-acceptance.v1'),
  check('contract top-level keys exactly match the target packet-path contract', recordKeysMatchExactly(contract, expectedTopLevelContractKeys)),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('gateway/firewall target matrix records strongSwan, OpenSSL, Linux XFRM, IKEv2 UDP 500/4500, nftables, conntrack, systemd ordering, and endpoint withdrawal evidence', allTrue(contract.gatewayFirewallTargets, gatewayFirewallKeys)),
  check('gateway/firewall target matrix keys exactly match the target packet-path contract', recordKeysMatchExactly(contract.gatewayFirewallTargets, gatewayFirewallKeys)),
  check('Windows target matrix records signed client, IKEv2/IPsec driver, machine certificate, WFP hashes, protected DNS, user profiles, sleep/adapter change, and fresh gateway-bound reconnect evidence', allTrue(contract.windowsClientTargets, windowsClientKeys)),
  check('Windows target matrix keys exactly match the target packet-path contract', recordKeysMatchExactly(contract.windowsClientTargets, windowsClientKeys)),
  check('traffic matrix proves protected apps are reachable only through tunnel and direct VIP/backend paths are denied', allTrue(contract.trafficMatrixRequired, trafficKeys)),
  check('traffic matrix keys exactly match the target packet-path contract', recordKeysMatchExactly(contract.trafficMatrixRequired, trafficKeys)),
  check('resilience matrix covers rekey, gateway restart, firewall restart, IPsec/XFRM failure, node loss, policy removal, revocation, client crash, sleep/resume, and load-balancer withdrawal', allTrue(contract.resilienceMatrixRequired, resilienceKeys)),
  check('resilience matrix keys exactly match the target packet-path contract', recordKeysMatchExactly(contract.resilienceMatrixRequired, resilienceKeys)),
  check('performance threshold keys exactly match the target packet-path contract', recordKeysMatchExactly(contract.performanceThresholds, performanceThresholdKeys)),
  check(
    'performance thresholds retain 300 users, two protected apps, sixty-minute traffic, and numeric latency/loss/throughput/reconnect/rekey/firewall/revocation objectives in completed site contracts',
    contract.performanceThresholds?.minimumConcurrentUsers >= 300 &&
      contract.performanceThresholds?.minimumProtectedApplications >= 2 &&
      contract.performanceThresholds?.minimumTrafficDurationMinutes >= 60 &&
      thresholdNumber(contract.performanceThresholds?.maximumP95AddedLatencyMs) &&
      thresholdNumber(contract.performanceThresholds?.maximumPacketLossPercent, { allowZero: true, max: 100 }) &&
      thresholdNumber(contract.performanceThresholds?.minimumAggregateThroughputMbps) &&
      thresholdNumber(contract.performanceThresholds?.maximumReconnectObjectiveSeconds) &&
      thresholdNumber(contract.performanceThresholds?.maximumRekeyTrafficInterruptionMs, { allowZero: true }) &&
      thresholdNumber(contract.performanceThresholds?.maximumFirewallApplyLatencyMs, { max: 5000 }) &&
      thresholdNumber(contract.performanceThresholds?.maximumRevocationLatencyMs, { max: 5000 }),
  ),
  check('retained evidence includes every required target inventory, strongSwan/IPsec version, packet capture, nft/conntrack, WFP/DNS, no-bypass, entitlement, rekey, restart, failover, revocation, performance, audit, and signed acceptance key', retainedEvidenceKeys.every((key) => typeof contract.retainedEvidence?.[key] === 'string' && contract.retainedEvidence[key].length > 0)),
  check('retained evidence keys exactly match the target packet-path contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check(
    'completed site contract includes retainedEvidenceSha256 for target packet-path artifact custody',
    !options.requireNoSentinels || retainedEvidenceSha256IsRecord,
  ),
  check(
    'retainedEvidenceSha256 keys exactly match retained evidence keys in completed site contracts',
    !options.requireNoSentinels ||
      (
        retainedEvidenceSha256IsRecord &&
        retainedEvidenceSha256MissingKeys.length === 0 &&
        retainedEvidenceSha256StaleKeys.length === 0 &&
        exactStringSet(retainedEvidenceSha256Keys.sort(), [...retainedEvidenceKeys].sort())
      ),
    !options.requireNoSentinels ||
      (
        retainedEvidenceSha256IsRecord &&
        retainedEvidenceSha256MissingKeys.length === 0 &&
        retainedEvidenceSha256StaleKeys.length === 0 &&
        exactStringSet(retainedEvidenceSha256Keys.sort(), [...retainedEvidenceKeys].sort())
      )
      ? undefined
      : { retainedEvidenceSha256MissingKeys, retainedEvidenceSha256StaleKeys },
  ),
  check(
    'retainedEvidenceSha256 values are SHA-256 digests in completed site contracts',
    !options.requireNoSentinels || malformedRetainedEvidenceSha256Keys.length === 0,
    !options.requireNoSentinels || malformedRetainedEvidenceSha256Keys.length === 0
      ? undefined
      : { malformedRetainedEvidenceSha256Keys },
  ),
  check('retained packet-path evidence exactly names the approved artifact set', hasExactRetainedEvidence(contract.retainedEvidence)),
  check('retained packet-path evidence artifact names are unique', hasUniqueRetainedEvidenceValues(contract.retainedEvidence)),
  check(
    'retained packet-path evidence artifact names do not imply retained secret material, client bundles, OpenVPN profiles, or tunnel keys',
    forbiddenSecretMaterialArtifacts.length === 0,
    forbiddenSecretMaterialArtifacts.length === 0 ? undefined : { forbiddenSecretMaterialArtifacts },
  ),
  check('Linux data-plane commissioning contract already requires strongSwan/IPsec XFRM, nftables/conntrack, endpoint withdrawal, and no-bypass evidence', /strongswan-ipsec-xfrm-packet-path/u.test(linuxDataplaneContractSource) && /nftables-policy-readback/u.test(linuxDataplaneContractSource) && /conntrack-cleanup/u.test(linuxDataplaneContractSource) && /gateway-readiness-withdrawal/u.test(linuxDataplaneContractSource) && /protectedVipDirectAccessDeniedFromEveryNonTunnelClass/u.test(linuxDataplaneContractSource)),
  check('VPN HA traffic contract already requires 300-session N+1, rekey, reconnect storm, policy removal, revocation, performance, no-bypass, and soak evidence', /requiredConcurrentSessionsAfterFailure/u.test(vpnHaTrafficContractSource) && /timerRekeyCompletesUnder300SessionLoad/u.test(vpnHaTrafficContractSource) && /reconnectStormStaysWithinConfiguredObjective/u.test(vpnHaTrafficContractSource) && /directVipAndBackendAccessDeniedThroughoutLoad/u.test(vpnHaTrafficContractSource) && /twentyFourToSeventyTwoHourSoakCompletedWithoutLeaks/u.test(vpnHaTrafficContractSource)),
  check('Windows client bypass contract already requires IKEv2/IPsec binding, WFP/DNS leak denial, local-admin/sleep/process bypass, and no-PFX enrollment evidence', /ikev2IpsecExactGatewayBindingProof/u.test(windowsClientBypassContractSource) && /dnsBootstrapToProtectedDnsTransitionVerified/u.test(windowsClientBypassContractSource) && /dohDotDoqQuicDeniedUnlessExplicitlyAllowed/u.test(windowsClientBypassContractSource) && /localAdminBypassAttemptsAuditedAndDenied/u.test(windowsClientBypassContractSource) && /noPfxNoPasswordEnrollment/u.test(windowsClientBypassContractSource)),
  check('production dossier requires target packet-path static guard, live strongSwan/IPsec report, VPN HA soak report, Windows bypass reports, and packet-path evidence bundle', typeof staticGuards.targetPacketPathAcceptanceGuard === 'string' && typeof liveEvidence.strongSwanIpsecTargetPacketPathReport === 'object' && typeof liveEvidence.vpnHa300UserFailoverSoakReport === 'object' && typeof liveEvidence.windowsClientTpmWfpBypassReport === 'object' && retainedDossierArtifacts.includes('target-packet-path-acceptance.site.json') && retainedDossierArtifacts.includes('packet-path-and-ipsec-evidence.tar.zst')),
  check('local proof pack runs and summarizes target packet-path acceptance before production dossier', /run-target-packet-path-acceptance-guard\.mjs/u.test(localProofPack) && /target_packet_path_acceptance_guard/u.test(localProofPack)),
  check('manifest writer and verifier retain target packet-path acceptance artifact hashes', /TargetPacketPathAcceptanceGuardEvidenceFile/u.test(manifestWriter) && /target_packet_path_acceptance_guard/u.test(manifestWriter) && /target_packet_path_acceptance_guard/u.test(manifestVerifier) && /secure-transmission\.target-packet-path-acceptance-guard-result\.v1/u.test(manifestVerifier)),
  check(
    'Linux target packet-path collector writes exact inventory, strongSwan/IPsec XFRM version, and nftables/conntrack reports without secret-bearing artifacts',
    /secure-transmission\.linux-target-packet-path-evidence-collection\.v1/u.test(linuxTargetPacketPathCollector) &&
      /target-host-inventory\.json/u.test(linuxTargetPacketPathCollector) &&
      /gateway-strongswan-ipsec-version-report\.json/u.test(linuxTargetPacketPathCollector) &&
      /nftables-conntrack-apply-report\.json/u.test(linuxTargetPacketPathCollector) &&
      /swanctl', \['--version'/u.test(linuxTargetPacketPathCollector) &&
      /openssl', \['version', '-a'/u.test(linuxTargetPacketPathCollector) &&
      /ip', \['xfrm', 'state', 'count'\]/u.test(linuxTargetPacketPathCollector) &&
      /ip', \['xfrm', 'policy', 'count'\]/u.test(linuxTargetPacketPathCollector) &&
      !/'xfrm', '(?:state|policy)'(?!, 'count'\])/u.test(linuxTargetPacketPathCollector) &&
      /ip', \['-d', '-j', 'link', 'show', 'dev'/u.test(linuxTargetPacketPathCollector) &&
      /ip xfrm state count\)/u.test(integrationClient) &&
      /ip xfrm policy count\)/u.test(integrationClient) &&
      !/ip xfrm (?:state|policy)(?! count\))/u.test(integrationClient) &&
      /exec >\/dev\/null 2>&1/u.test(integrationClient) &&
      !/firstLine:|parseError: error\.message/u.test(linuxTargetPacketPathCollector) &&
      /nft -j list ruleset/u.test(linuxTargetPacketPathCollector) &&
      /conntrack -S/u.test(linuxTargetPacketPathCollector) &&
      /systemctl', \['is-enabled'/u.test(linuxTargetPacketPathCollector) &&
      /systemdState/u.test(linuxTargetPacketPathCollector) &&
      /allRequiredServicesActiveAndEnabled/u.test(linuxTargetPacketPathCollector) &&
      /--require-xfrm/u.test(linuxTargetPacketPathCollector) &&
      /linux-xfrm-ipsec-stxfrm0/u.test(linuxTargetPacketPathCollector),
  ),
  check(
    'Windows target evidence collector writes exact host, self-check, network/WFP/DNS, and certificate/executable reports without raw command payloads',
    /secure-transmission\.windows-client-target-evidence-collection\.v1/u.test(windowsTargetEvidenceCollector) &&
      /windows-target-host-inventory\.json/u.test(windowsTargetEvidenceCollector) &&
      /windows-client-self-check-report\.json/u.test(windowsTargetEvidenceCollector) &&
      /windows-network-wfp-dns-report\.json/u.test(windowsTargetEvidenceCollector) &&
      /windows-certificate-executable-report\.json/u.test(windowsTargetEvidenceCollector) &&
      /Get-Tpm/u.test(windowsTargetEvidenceCollector) &&
      /Confirm-SecureBootUEFI/u.test(windowsTargetEvidenceCollector) &&
      /Get-DnsClientServerAddress/u.test(windowsTargetEvidenceCollector) &&
      /Get-AuthenticodeSignature/u.test(windowsTargetEvidenceCollector) &&
      /--require-self-checks/u.test(windowsTargetEvidenceCollector) &&
      /stdoutSha256/u.test(windowsTargetEvidenceCollector) &&
      /stderrSha256/u.test(windowsTargetEvidenceCollector) &&
      /targetHostFacts/u.test(windowsTargetEvidenceCollector) &&
      /secureTransmissionClientServiceReady/u.test(windowsTargetEvidenceCollector) &&
      /SecureTransmission\\.VpnClient/u.test(windowsTargetEvidenceCollector) &&
      /networkWfpDnsFacts/u.test(windowsTargetEvidenceCollector) &&
      /certificateExecutableFacts/u.test(windowsTargetEvidenceCollector) &&
      /localMachineValidPrivateKeyCertificateCount/u.test(windowsTargetEvidenceCollector) &&
      /localMachineValidClientAuthenticationDeviceCertificateCount/u.test(windowsTargetEvidenceCollector) &&
      /localMachineValidDeviceCertificateProfileCount/u.test(windowsTargetEvidenceCollector) &&
      /localMachineTrustedDeviceCertificateProfileCount/u.test(windowsTargetEvidenceCollector) &&
      /requiredExecutableEvidenceKeys/u.test(windowsTargetEvidenceCollector) &&
      /allRequiredExecutableEvidenceProvided/u.test(windowsTargetEvidenceCollector) &&
      /missingExecutableEvidence/u.test(windowsTargetEvidenceCollector) &&
      /signedExecutableEvidenceComplete/u.test(windowsTargetEvidenceCollector) &&
      /unsignedExecutableEvidence/u.test(windowsTargetEvidenceCollector) &&
      /EnhancedKeyUsageOids/u.test(windowsTargetEvidenceCollector) &&
      /KeyUsages/u.test(windowsTargetEvidenceCollector) &&
      /BasicConstraintsCertificateAuthority/u.test(windowsTargetEvidenceCollector) &&
      /ChainBuildSucceeded/u.test(windowsTargetEvidenceCollector) &&
      /ChainStatus/u.test(windowsTargetEvidenceCollector) &&
      /SubjectAlternativeName/u.test(windowsTargetEvidenceCollector) &&
      /Get-NetFirewallRule/u.test(windowsTargetEvidenceCollector),
  ),
  check(
    'target packet-path evidence bundle assembler copies exact retained artifacts from collector/manual evidence directories before verification',
    /secure-transmission\.target-packet-path-evidence-bundle-assembly\.v1/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /verifyTargetPacketPathEvidenceBundle/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /--linux-directory/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /--windows-directory/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /--evidence-directory/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /--allow-non-production-source-directories/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /source directories are commissioned target evidence directories/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /completed site contract provides retainedEvidenceSha256 for every retained packet-path artifact/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /retainedEvidenceSha256 keys exactly match retainedEvidence keys in completed site contracts/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /copied retained packet-path artifacts match retainedEvidenceSha256/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /every retained evidence artifact has exactly one source match/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /copied every retained evidence artifact into the flat bundle/u.test(targetPacketPathEvidenceBundleAssembler) &&
      /allowExtraArtifacts: false/u.test(targetPacketPathEvidenceBundleAssembler),
  ),
  check(
    'target packet-path evidence bundle verifier requires exact retained artifacts, hashes every file, validates collector report kinds, Windows IKEv2/IPsec/WFP/DNS/capture/acceptance shape, direct VIP/backend denial rows, entitlement/revocation/resilience behavior, and 300-user performance evidence, and rejects secret-bearing names',
    /secure-transmission\.target-packet-path-evidence-bundle-verification\.v1/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /bundle contains every retained packet-path evidence artifact/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /bundle contains no extra artifacts unless explicitly allowed/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /contract top-level keys exactly match the target packet-path acceptance contract/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /gateway\/firewall target keys exactly match the target packet-path acceptance contract/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /Windows client target keys exactly match the target packet-path acceptance contract/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /traffic-matrix keys exactly match the target packet-path acceptance contract/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /resilience-matrix keys exactly match the target packet-path acceptance contract/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /performance-threshold keys exactly match the target packet-path acceptance contract/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /retained-evidence keys exactly match the target packet-path evidence bundle contract/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /completed site contract retainedEvidenceSha256 is required for packet-path artifact custody/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /retainedEvidenceSha256 keys exactly match retainedEvidence keys when present/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /retainedEvidenceSha256 values match copied packet-path evidence artifact bytes/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /traffic-matrix requirements are all explicitly true/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /resilience-matrix requirements are all explicitly true/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /artifactHashes/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /secure-transmission\.gateway-strongswan-ipsec-version-report\.v1/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /secure-transmission\.windows-target-host-inventory\.v1/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /secure-transmission\.windows-client-self-check-report\.v1/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /secure-transmission\.windows-network-wfp-dns-report\.v1/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /secure-transmission\.windows-certificate-executable-report\.v1/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requires Linux hostname, kernel, OS\/interface\/route hashes, hash-bound host command evidence, and no failed inventory commands/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requiredLinuxHostInventoryCommands/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requires strongSwan IKEv2, Linux XFRM readiness, and the stxfrm0 packet path/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requires firewall, gateway-agent, and strongSwan units active and enabled for boot-persistent target evidence/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission\.VpnClient services, hash-bound host command evidence, and no failed inventory commands/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requires every named Windows client self-check to pass with hash-bound redacted command evidence and no failed self-check list/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requiredWindowsSelfChecks/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /hasRedactedCommandHashEvidence/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /hasPassedRedactedCommandEvidenceMap/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requiredWindowsHostInventoryCommands/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requiredWindowsNetworkCommands/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /isSha256Hex/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service\/UI\/IKEv2 transport\/protected-DNS hash-bound executable command evidence/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requiredWindowsExecutableEvidence/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /allRequiredExecutableEvidenceProvided/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /missingExecutableEvidence/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /signedExecutableEvidenceComplete/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /unsignedExecutableEvidence/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /requires commissioned Windows IKEv2\/IPsec driver with recorded version, UDP 500\/4500-only binding, and gateway-profile binding/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /wfpFilterAndDnsTransitionReport records required WFP\/protected-DNS no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /monitoringAuditCorrelationReport records required packet\/policy\/audit correlation behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /packetCaptureTunnelOnlyReport is a non-empty zstd archive/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /signedNetworkSecurityAcceptance is a PDF acceptance artifact/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /directVipBackendDenialMatrix has required CSV headers/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /directVipBackendDenialMatrix denies client LAN and admin network direct VIP\/backend paths without exceptions/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /directVipBackendDenialMatrix records no authorized direct bypass exceptions/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /entitlementUserDeviceDenialReport records required deny\/termination behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /rekeyUnderLoadReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /gatewayRestartReconnectReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /firewallRestartFailClosedReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /ipsecXfrmFailureWithdrawalReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /nodeLossFailoverReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /policyRemovalEstablishedFlowReport records required deny\/termination behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /certificateRevocationFlowTerminationReport records required deny\/termination behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /clientCrashSleepResumeNoBypassReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /performanceLatencyLossThroughputReport covers at least 300 concurrent users, two protected apps, and sixty minutes/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /performanceLatencyLossThroughputReport measurements stay within stated thresholds/u.test(targetPacketPathEvidenceBundleVerifier) &&
      /OpenVPN profiles, tunnel keys, exported keys, or seeds/u.test(targetPacketPathEvidenceBundleVerifier),
  ),
  check('Kubernetes README documents target packet-path acceptance, collectors, bundle assembly, verification, and production archive before production', /target packet-path\s+acceptance/iu.test(kubernetesReadme) && /run-target-packet-path-acceptance-guard\.mjs/u.test(kubernetesReadme) && /strongSwan\/IPsec/iu.test(kubernetesReadme) && /XFRM/iu.test(kubernetesReadme) && /nftables\/conntrack/u.test(kubernetesReadme) && /collect-windows-client-target-evidence\.mjs/u.test(kubernetesReadme) && /assemble-target-packet-path-evidence-bundle\.mjs/u.test(kubernetesReadme) && /verify-target-packet-path-evidence-bundle\.mjs/u.test(kubernetesReadme) && /packet-path-and-ipsec-evidence\.tar\.zst/u.test(kubernetesReadme)),
  check('end-to-end guide documents target packet-path acceptance, no-bypass target evidence, collectors, bundle assembly, and bundle verification', /target packet-path\s+acceptance/iu.test(endToEndGuide) && /run-target-packet-path-acceptance-guard\.mjs/u.test(endToEndGuide) && /protected app reachable only through the tunnel/iu.test(endToEndGuide) && /IPsec\/XFRM failure/iu.test(endToEndGuide) && /collect-windows-client-target-evidence\.mjs/u.test(endToEndGuide) && /assemble-target-packet-path-evidence-bundle\.mjs/u.test(endToEndGuide) && /verify-target-packet-path-evidence-bundle\.mjs/u.test(endToEndGuide)),
  check('status page records target packet-path proof, bundle verifier, and production blocker boundary', /Target packet-path acceptance/u.test(status) && /targetPacketPathAcceptanceGuard/u.test(status) && /target packet-path proof/iu.test(status) && /verify-target-packet-path-evidence-bundle\.mjs/u.test(status) && /strongSwan\/IPsec XFRM remains external evidence/u.test(status)),
  check('product charter keeps VPN tunnel/no-bypass and 200+ concurrent-user scope explicit', /All application traffic must go through the tunnel/u.test(productCharter) && /protected application\s+must not be reachable outside the tunnel/u.test(productCharter) && /200/u.test(productCharter)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.target-packet-path-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    gateway_firewall_target_requirements: countTrue(contract.gatewayFirewallTargets),
    windows_client_target_requirements: countTrue(contract.windowsClientTargets),
    traffic_matrix_requirements: countTrue(contract.trafficMatrixRequired),
    resilience_matrix_requirements: countTrue(contract.resilienceMatrixRequired),
    minimum_concurrent_users: Number(contract.performanceThresholds?.minimumConcurrentUsers ?? 0),
    maximum_p95_added_latency_ms: siteThresholdValue(contract.performanceThresholds?.maximumP95AddedLatencyMs),
    maximum_packet_loss_percent: siteThresholdValue(contract.performanceThresholds?.maximumPacketLossPercent),
    minimum_aggregate_throughput_mbps: siteThresholdValue(contract.performanceThresholds?.minimumAggregateThroughputMbps),
    maximum_reconnect_objective_seconds: siteThresholdValue(contract.performanceThresholds?.maximumReconnectObjectiveSeconds),
    maximum_rekey_traffic_interruption_ms: siteThresholdValue(contract.performanceThresholds?.maximumRekeyTrafficInterruptionMs),
    maximum_firewall_apply_latency_ms: siteThresholdValue(contract.performanceThresholds?.maximumFirewallApplyLatencyMs),
    maximum_revocation_latency_ms: siteThresholdValue(contract.performanceThresholds?.maximumRevocationLatencyMs),
    retained_evidence_artifacts: Object.keys(contract.retainedEvidence ?? {}).length,
    unique_retained_evidence_artifacts: new Set(Object.values(contract.retainedEvidence ?? {})).size,
    retained_evidence_sha256_artifacts: retainedEvidenceSha256IsRecord ? Object.keys(retainedEvidenceSha256).length : 0,
    malformed_retained_evidence_sha256_artifacts: malformedRetainedEvidenceSha256Keys.length,
    forbidden_secret_material_evidence_artifacts: forbiddenSecretMaterialArtifacts.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local target packet-path acceptance evidence. It proves the release package now requires production target-host strongSwan/IKEv2/IPsec, Linux XFRM, nftables/conntrack, WFP/protected-DNS, tunnel-only reachability, direct VIP/backend denial, entitlement denial, rekey/reconnect/restart/failover/revocation behavior, performance thresholds, monitoring correlation, exact retained packet-path evidence artifact names, uniqueness, rejection of secret-material/client-bundle/OpenVPN-profile/tunnel-key artifact names, and signed acceptance evidence. It does not replace live target gateway/firewall/client execution, real XFRM/IPsec measurements, packet captures, or independent no-bypass testing.',
  evidence_file: outputPath,
};

await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(evidence, null, 2)}\n`);

if (result !== 'pass') {
  console.error(JSON.stringify(evidence, null, 2));
  process.exitCode = 1;
} else {
  console.log(JSON.stringify(evidence));
}
