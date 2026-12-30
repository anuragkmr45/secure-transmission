#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'linux-dataplane-target-commissioning.example.json'),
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
  firewallOperations: resolve(root, 'firewall-reconciler', 'docs', 'OPERATIONS.md'),
  firewallUnit: resolve(root, 'firewall-reconciler', 'examples', 'secure-transmission-firewall.service'),
  gatewayAgentUnit: resolve(root, 'gateway-agent', 'deploy', 'secure-transmission-gateway-agent.service'),
  strongSwanDropIn: resolve(root, 'gateway-agent', 'deploy', 'strongswan.service.d', '20-gateway-agent-coupling.conf'),
  firewallDropIn: resolve(root, 'gateway-agent', 'deploy', 'secure-transmission-firewall.service.d', '20-gateway-policy-inbox.conf'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `linux-dataplane-commissioning-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function requireTrueObject(object, keys) {
  return keys.every((key) => object?.[key] === true);
}

function includesEveryName(items, names) {
  const found = new Set(items.map((item) => item.name));
  return names.every((name) => found.has(name));
}

function recordKeysMatchExactly(record, expectedKeys) {
  if (record === null || typeof record !== 'object' || Array.isArray(record)) return false;
  const actualKeys = Object.keys(record);
  return (
    actualKeys.length === expectedKeys.length
    && expectedKeys.every((key) => Object.hasOwn(record, key))
    && actualKeys.every((key) => expectedKeys.includes(key))
  );
}

function recordsKeysMatchExactly(records, expectedKeys) {
  return Array.isArray(records) && records.every((record) => recordKeysMatchExactly(record, expectedKeys));
}

const contractKeys = [
  'kind',
  'siteId',
  'commissioningBatch',
  'targetHost',
  'commissionedPaths',
  'selfChecksRequired',
  'systemdEvidenceRequired',
  'firewallKernelEvidenceRequired',
  'tunnelGatewayEvidenceRequired',
  'haNoBypassEvidenceRequired',
  'packageEvidenceRequired',
  'retainedEvidence',
];
const targetHostKeys = [
  'gatewayId',
  'nodeName',
  'zone',
  'requiresDedicatedGatewayFirewallNode',
  'requiresTaintedKubernetesWorker',
  'requiresNodeResidentSystemdDataPlane',
  'requiresNtpSynchronizedBeforeStart',
  'requiresNoOrdinaryWorkloads',
  'requiresPersistentLocalFirewallState',
];
const commissionedPathKeys = [
  'firewallUnit',
  'gatewayAgentUnit',
  'strongSwanUnit',
  'firewallConfig',
  'gatewayAgentConfig',
  'strongSwanConfig',
  'xfrmInterface',
  'firewallAckPrivateKey',
  'firewallAckPublicKey',
  'firewallAckKeyring',
  'policyInbox',
  'firewallApplyAcknowledgement',
  'firewallStateDirectory',
];
const selfCheckKeys = ['name', 'command', 'mutatesHostState', 'expectedExitCode'];
const systemdEvidenceKeys = [
  'firewallBeforeStrongSwanAndGatewayAgent',
  'strongSwanBoundToGatewayAgentAndFirewall',
  'gatewayAgentRequiresFirewallAndStrongSwan',
  'firewallEnforcesBaselineBeforeWatch',
  'gatewayAdvertisesOnlyAfterFreshFirewallAck',
  'fatalFirewallExitWithdrawsGatewayEndpoint',
  'restartKeepsDenyAllUntilPolicyVerified',
  'ackPrivateKeyDeliveredOnlyViaSystemdCredential',
];
const firewallKernelEvidenceKeys = [
  'nftCheckForIpv4Ipv6TcpUdpEmptyAndMaximumPolicies',
  'defaultDropBeforeProtectedInterfaceAdvertised',
  'allowedTuplePassesAndEveryMismatchDrops',
  'removedTupleDropsAfterAtomicCommit',
  'matchingConntrackEntryDeletedForEveryRemovedTuple',
  'snapshotExpiryBecomesDenyAllWithinWatchdog',
  'invalidSignatureWrongGatewayReplayMalformedJsonNeverAddsAccess',
  'stateCorruptionAndCrashRecoveryNeverRestoreOlderPolicy',
  'acknowledgementTamperNeverCreatesReadiness',
];
const tunnelGatewayEvidenceKeys = [
  'reviewedStrongSwanIkev2Build',
  'linuxXfrmPacketPathExercised',
  'hybridPqIkeProfileOrApprovedClassicalException',
  'udp500And4500Only',
  'timerRekeyAndPostRekeyTrafficProof',
  'clientCertificateAndCrlEnforced',
  'brokerAssignedAddressingOnly',
  'gatewayIdBoundAssertionPerFailoverAttempt',
  'disconnectRevocationStopsNewAndExistingSessionsWithinBounds',
];
const haNoBypassEvidenceKeys = [
  'fourGatewayFirewallWorkersAcrossThreeZones',
  'oneNodeLossRetainsAtLeast300Sessions',
  'externalLoadBalancerAdvertisesOnlyReadyLocalGatewayEndpoints',
  'localFirewallFailureWithdrawsEndpoint',
  'protectedVipDirectAccessDeniedFromEveryNonTunnelClass',
  'backendDirectAccessDeniedFromEveryNonGatewayPath',
  'hostInputFirewallDoesNotCreateAdminBypass',
  'cniKubeProxyBgpAndPhysicalAclComposeWithoutBypass',
  'twentyFourToSeventyTwoHourSoakCompleted',
];
const packageEvidenceKeys = [
  'pinnedOsKernelStrongSwanXfrmNftConntrackBuild',
  'checksumVerifiedOfflineBundle',
  'rootOwnedReadOnlyExecutables',
  'protectedConfigAndStatePermissions',
  'uniquePerGatewayAckPrivateKey',
  'ackKeyRotationOverlapAndRetirementTested',
  'rollbackPreservesHighWaterGeneration',
  'auditAndMonitoringExportConfigured',
];
const retainedEvidenceKeys = [
  'systemdAnalyzeDotOrCriticalChain',
  'nftListRulesetBeforeAndAfterPolicy',
  'conntrackDeletionLog',
  'strongSwanIpsecPacketPathLog',
  'loadBalancerWithdrawalLog',
  'negativeNoBypassTestLog',
  'nPlusOneFailoverReport',
  'soakReport',
];

const expectedRetainedEvidence = {
  systemdAnalyzeDotOrCriticalChain: 'systemd-critical-chain-report.txt',
  nftListRulesetBeforeAndAfterPolicy: 'nftables-ruleset-before-after-policy.txt',
  conntrackDeletionLog: 'conntrack-deletion-log.json',
  strongSwanIpsecPacketPathLog: 'strongswan-ipsec-xfrm-packet-path-log.json',
  loadBalancerWithdrawalLog: 'load-balancer-withdrawal-log.json',
  negativeNoBypassTestLog: 'negative-no-bypass-test-log.json',
  nPlusOneFailoverReport: 'n-plus-one-failover-report.json',
  soakReport: 'linux-dataplane-soak-report.json',
};
const secretMaterialEvidenceNamePattern =
  /(?:^|[-_.])(pfx|pkcs12|private[-_.]?key|password|passwd|pwd|secret|token|credential|ack[-_.]?key|tls[-_.]?key|vpn[-_.]?key|session[-_.]?key|client[-_.]?bundle|openvpn[-_.]?profile|ca[-_.]?key)(?:[-_.]|$)/iu;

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

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  firewallOperations,
  firewallUnit,
  gatewayAgentUnit,
  strongSwanDropIn,
  firewallDropIn,
  kubernetesReadme,
  endToEndGuide,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.firewallOperations, 'utf8'),
  readFile(files.firewallUnit, 'utf8'),
  readFile(files.gatewayAgentUnit, 'utf8'),
  readFile(files.strongSwanDropIn, 'utf8'),
  readFile(files.firewallDropIn, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`Linux data-plane commissioning contract is not valid JSON: ${error.message}`);
}

const requiredSelfChecks = [
  'systemd-ordering',
  'firewall-default-drop',
  'nftables-policy-readback',
  'conntrack-cleanup',
  'strongswan-ipsec-xfrm-packet-path',
  'gateway-readiness-withdrawal',
  'no-bypass-negative-routes',
  'ha-n-plus-one-failover',
];
const selfChecks = contract.selfChecksRequired ?? [];
const forbiddenSecretMaterialArtifacts = forbiddenSecretMaterialEvidence(contract.retainedEvidence);

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.linux-dataplane-target-commissioning.v1'),
  check('contract top-level keys exactly match the Linux target-host commissioning contract', recordKeysMatchExactly(contract, contractKeys)),
  check('target-host keys exactly match the commissioned node identity and posture contract', recordKeysMatchExactly(contract.targetHost, targetHostKeys)),
  check('commissioned path keys exactly match the node-resident data-plane file contract', recordKeysMatchExactly(contract.commissionedPaths, commissionedPathKeys)),
  check('self-check row keys exactly match the non-mutating command contract', recordsKeysMatchExactly(selfChecks, selfCheckKeys)),
  check('systemd evidence keys exactly match the fail-closed ordering contract', recordKeysMatchExactly(contract.systemdEvidenceRequired, systemdEvidenceKeys)),
  check('firewall kernel evidence keys exactly match the nftables and conntrack contract', recordKeysMatchExactly(contract.firewallKernelEvidenceRequired, firewallKernelEvidenceKeys)),
  check('tunnel gateway evidence keys exactly match the strongSwan/IPsec and revocation contract', recordKeysMatchExactly(contract.tunnelGatewayEvidenceRequired, tunnelGatewayEvidenceKeys)),
  check('HA no-bypass evidence keys exactly match the local-health withdrawal and no-direct-path contract', recordKeysMatchExactly(contract.haNoBypassEvidenceRequired, haNoBypassEvidenceKeys)),
  check('package evidence keys exactly match the target-host package and rollback contract', recordKeysMatchExactly(contract.packageEvidenceRequired, packageEvidenceKeys)),
  check('retained evidence keys exactly match the target-host artifact retention contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('target host is a dedicated node-resident gateway/firewall worker', contract.targetHost?.requiresDedicatedGatewayFirewallNode === true && contract.targetHost?.requiresNodeResidentSystemdDataPlane === true && contract.targetHost?.requiresNoOrdinaryWorkloads === true),
  check('target host requires taint, NTP, and persistent local firewall state', contract.targetHost?.requiresTaintedKubernetesWorker === true && contract.targetHost?.requiresNtpSynchronizedBeforeStart === true && contract.targetHost?.requiresPersistentLocalFirewallState === true),
  check('commissioned paths include systemd units, strongSwan config, XFRM interface, ACK keys, policy inbox, ACK file, and durable state', Boolean(contract.commissionedPaths?.firewallUnit && contract.commissionedPaths?.gatewayAgentUnit && contract.commissionedPaths?.strongSwanUnit && contract.commissionedPaths?.strongSwanConfig && contract.commissionedPaths?.xfrmInterface && contract.commissionedPaths?.firewallAckPrivateKey && contract.commissionedPaths?.firewallAckKeyring && contract.commissionedPaths?.policyInbox && contract.commissionedPaths?.firewallApplyAcknowledgement && contract.commissionedPaths?.firewallStateDirectory)),
  check('all required Linux target-host self-check names are present', includesEveryName(selfChecks, requiredSelfChecks)),
  check('all Linux target-host self-checks are non-mutating and require exit code zero', selfChecks.every((item) => item.mutatesHostState === false && item.expectedExitCode === 0)),
  check('contract requires fail-closed systemd ordering and gateway withdrawal evidence', requireTrueObject(contract.systemdEvidenceRequired, ['firewallBeforeStrongSwanAndGatewayAgent', 'strongSwanBoundToGatewayAgentAndFirewall', 'gatewayAgentRequiresFirewallAndStrongSwan', 'firewallEnforcesBaselineBeforeWatch', 'gatewayAdvertisesOnlyAfterFreshFirewallAck', 'fatalFirewallExitWithdrawsGatewayEndpoint', 'restartKeepsDenyAllUntilPolicyVerified', 'ackPrivateKeyDeliveredOnlyViaSystemdCredential'])),
  check('contract requires nftables default-drop, tuple, conntrack, expiry, replay, crash, and tamper evidence', requireTrueObject(contract.firewallKernelEvidenceRequired, ['nftCheckForIpv4Ipv6TcpUdpEmptyAndMaximumPolicies', 'defaultDropBeforeProtectedInterfaceAdvertised', 'allowedTuplePassesAndEveryMismatchDrops', 'removedTupleDropsAfterAtomicCommit', 'matchingConntrackEntryDeletedForEveryRemovedTuple', 'snapshotExpiryBecomesDenyAllWithinWatchdog', 'invalidSignatureWrongGatewayReplayMalformedJsonNeverAddsAccess', 'stateCorruptionAndCrashRecoveryNeverRestoreOlderPolicy', 'acknowledgementTamperNeverCreatesReadiness'])),
  check('contract requires reviewed strongSwan/IKEv2, XFRM, PQ/rekey, CRL, broker-address, assertion, and revocation evidence', requireTrueObject(contract.tunnelGatewayEvidenceRequired, ['reviewedStrongSwanIkev2Build', 'linuxXfrmPacketPathExercised', 'hybridPqIkeProfileOrApprovedClassicalException', 'udp500And4500Only', 'timerRekeyAndPostRekeyTrafficProof', 'clientCertificateAndCrlEnforced', 'brokerAssignedAddressingOnly', 'gatewayIdBoundAssertionPerFailoverAttempt', 'disconnectRevocationStopsNewAndExistingSessionsWithinBounds'])),
  check('contract requires HA, local-health withdrawal, and no-bypass evidence', requireTrueObject(contract.haNoBypassEvidenceRequired, ['fourGatewayFirewallWorkersAcrossThreeZones', 'oneNodeLossRetainsAtLeast300Sessions', 'externalLoadBalancerAdvertisesOnlyReadyLocalGatewayEndpoints', 'localFirewallFailureWithdrawsEndpoint', 'protectedVipDirectAccessDeniedFromEveryNonTunnelClass', 'backendDirectAccessDeniedFromEveryNonGatewayPath', 'hostInputFirewallDoesNotCreateAdminBypass', 'cniKubeProxyBgpAndPhysicalAclComposeWithoutBypass', 'twentyFourToSeventyTwoHourSoakCompleted'])),
  check('contract requires pinned package, permissions, unique ACK key, rollback, rotation, and monitoring evidence', requireTrueObject(contract.packageEvidenceRequired, ['pinnedOsKernelStrongSwanXfrmNftConntrackBuild', 'checksumVerifiedOfflineBundle', 'rootOwnedReadOnlyExecutables', 'protectedConfigAndStatePermissions', 'uniquePerGatewayAckPrivateKey', 'ackKeyRotationOverlapAndRetirementTested', 'rollbackPreservesHighWaterGeneration', 'auditAndMonitoringExportConfigured'])),
  check('retained target-host evidence exactly names systemd, nftables, conntrack, XFRM/IPsec, load-balancer withdrawal, no-bypass, failover, and soak artifacts', hasExactRetainedEvidence(contract.retainedEvidence)),
  check('retained target-host evidence artifact names are unique', hasUniqueRetainedEvidenceValues(contract.retainedEvidence)),
  check(
    'retained target-host evidence artifact names do not imply retained secret material, ACK keys, tunnel profiles, or client bundles',
    forbiddenSecretMaterialArtifacts.length === 0,
    forbiddenSecretMaterialArtifacts.length === 0 ? undefined : { forbiddenSecretMaterialArtifacts },
  ),
  check('firewall unit starts before strongSwan and gateway agent', /^Before=network-pre\.target strongswan\.service secure-transmission-gateway-agent\.service$/mu.test(firewallUnit)),
  check('firewall unit enforces default-drop baseline before watch', /^ExecStartPre=\/usr\/bin\/node .*firewall-reconciler\.mjs enforce --config \/etc\/secure-transmission\/firewall\.json$/mu.test(firewallUnit)),
  check('firewall unit exposes ACK private key only through systemd credential', /^LoadCredential=firewall-ack-private-key\.pem:\/etc\/secure-transmission\/secrets\/firewall-ack-private-key\.pem$/mu.test(firewallUnit)),
  check('firewall unit has only CAP_NET_ADMIN and protected write paths', /^CapabilityBoundingSet=CAP_NET_ADMIN$[\s\S]*^AmbientCapabilities=CAP_NET_ADMIN$/mu.test(firewallUnit) && /^ReadWritePaths=\/var\/lib\/secure-transmission\/firewall \/run\/secure-transmission$/mu.test(firewallUnit)),
  check('gateway agent requires and binds to firewall and strongSwan', /^Requires=.*strongswan\.service.*secure-transmission-firewall\.service$/mu.test(gatewayAgentUnit) && /^BindsTo=.*strongswan\.service.*secure-transmission-firewall\.service$/mu.test(gatewayAgentUnit)),
  check('gateway agent runs unprivileged without Linux capabilities', /^User=st-gateway-agent$[\s\S]*^Group=st-gateway-agent$/mu.test(gatewayAgentUnit) && /^CapabilityBoundingSet=$[\s\S]*^AmbientCapabilities=$/mu.test(gatewayAgentUnit)),
  check('strongSwan drop-in cannot outlive authorization agent or firewall', /^BindsTo=secure-transmission-firewall\.service secure-transmission-gateway-agent\.service$/mu.test(strongSwanDropIn)),
  check('strongSwan drop-in starts after firewall and before gateway agent', /^After=secure-transmission-firewall\.service$[\s\S]*^Before=secure-transmission-gateway-agent\.service$/mu.test(strongSwanDropIn)),
  check('firewall drop-in watches gateway-owned policy inbox', /--snapshot \/run\/secure-transmission-gateway-agent\/gateway-policy\.json/u.test(firewallDropIn)),
  check('firewall operations require deny-all before VPN accepts clients', /deny-all table must be installed before the VPN service starts accepting\s+clients/u.test(firewallOperations)),
  check('firewall operations require unique per-gateway ACK private key', /its own acknowledgement private key and key ID; never copy a private\s+acknowledgement key between gateways/u.test(firewallOperations)),
  check('firewall operations require 300-tunnel N-1 workload and soak evidence', /target 300-tunnel\/N-1 workload/u.test(firewallOperations) && /24(?:\u2013|-)72 hour soak thresholds/u.test(firewallOperations)),
  check('firewall operations require CNI, kube-proxy, load-balancer/BGP, and physical no-bypass composition', /CNI, kube-proxy, load-balancer\/BGP, host-input firewall, and this base chain\s+compose without a bypass/u.test(firewallOperations)),
  check('Kubernetes runbook prefers node-resident systemd data plane for production', /Set `dataPlane\.kubernetesManaged=false` and\s+`dataPlane\.nodeResidentSystemdFirewallInstalled=true`/u.test(kubernetesReadme)),
  check('Kubernetes runbook warns NetworkPolicy cannot isolate host-network traffic', /NetworkPolicy\s+cannot be assumed to isolate host-network traffic/u.test(kubernetesReadme)),
  check('end-to-end guide requires node-resident data-plane services in first release', /Keep the first release in acceptance and use node-resident data-plane services/u.test(endToEndGuide)),
  check('end-to-end guide requires direct VIP/backend denial acceptance', /direct application VIP\/backend attempts from every non-tunnel network/u.test(endToEndGuide)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.linux-dataplane-commissioning-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    self_checks: selfChecks.length,
    required_self_checks: requiredSelfChecks.length,
    systemd_evidence_requirements: Object.values(contract.systemdEvidenceRequired ?? {}).filter(Boolean).length,
    firewall_kernel_evidence_requirements: Object.values(contract.firewallKernelEvidenceRequired ?? {}).filter(Boolean).length,
    tunnel_gateway_evidence_requirements: Object.values(contract.tunnelGatewayEvidenceRequired ?? {}).filter(Boolean).length,
    ha_no_bypass_evidence_requirements: Object.values(contract.haNoBypassEvidenceRequired ?? {}).filter(Boolean).length,
    package_evidence_requirements: Object.values(contract.packageEvidenceRequired ?? {}).filter(Boolean).length,
    retained_evidence_artifacts: Object.keys(contract.retainedEvidence ?? {}).length,
    unique_retained_evidence_artifacts: new Set(Object.values(contract.retainedEvidence ?? {})).size,
    forbidden_secret_material_evidence_artifacts: forbiddenSecretMaterialArtifacts.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local Linux gateway/firewall commissioning evidence. It proves the shipped contract, systemd units, Kubernetes runbook, firewall operations guide, and end-to-end guide retain target-host acceptance requirements for fail-closed systemd ordering, nftables/conntrack behavior, strongSwan/IPsec/XFRM packet path, per-gateway readiness withdrawal, N+1 HA, no-bypass evidence, exact retained target-host evidence artifact names, uniqueness, and rejection of secret-material/ACK-key/tunnel-profile/client-bundle artifact names. It does not replace commissioned Linux hardware, live kernel nftables/conntrack/XFRM execution, external load-balancer/BGP withdrawal, physical ACL tests, or long soak evidence.',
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
