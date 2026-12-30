#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'vpn-ha-traffic-acceptance.example.json'),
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
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  acceptance: resolve(root, 'Docs', 'OPERATIONS.md'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  firewallOperations: resolve(root, 'firewall-reconciler', 'docs', 'OPERATIONS.md'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `vpn-ha-traffic-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function countTrue(object) {
  return Object.values(object ?? {}).filter((value) => value === true).length;
}

function hasAllTrue(object, keys) {
  return keys.every((key) => object?.[key] === true);
}

function exactStringSet(values, expected) {
  return (
    Array.isArray(values) &&
    values.length === expected.length &&
    expected.every((value) => values.includes(value)) &&
    values.every((value) => expected.includes(value))
  );
}

function recordKeysMatchExactly(record, names) {
  return (
    record !== null &&
    typeof record === 'object' &&
    !Array.isArray(record) &&
    exactStringSet(Object.keys(record), names)
  );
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
const [contractSource, endToEndGuide, status, acceptance, kubernetesReadme, firewallOperations] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.acceptance, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.firewallOperations, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`VPN HA traffic acceptance contract is not valid JSON: ${error.message}`);
}

const topologyKeys = [
  'gatewayFirewallWorkers',
  'failureDomains',
  'sessionsPerGatewayWorkerLimit',
  'requiredConcurrentSessionsBeforeFailure',
  'failedGatewayWorkersDuringTest',
  'requiredConcurrentSessionsAfterFailure',
  'sharedUdpVipAllowed',
  'perGatewayEndpointMappingImmutable',
];

const workloadProfileKeys = [
  'productionEquivalentApplications',
  'minimumProtectedApplications',
  'minimumApplicationFlowsPerSession',
  'minimumTestDurationMinutes',
  'soakDurationHours',
  'requiresTimerRekeyDuringLoad',
  'requiresReconnectStormAfterGatewayLoss',
  'requiresPolicyRemovalDuringLoad',
  'requiresCertificateRevocationDuringLoad',
];

const performanceThresholdKeys = [
  'maximumP95AddedLatencyMs',
  'maximumPacketLossPercent',
  'minimumAggregateThroughputMbps',
  'maximumGatewayCpuPercent',
  'maximumGatewayMemoryPercent',
  'maximumFirewallApplyLatencyMs',
  'maximumRevocationLatencyMs',
  'maximumReconnectObjectiveSeconds',
  'maximumPolicyQueueDepth',
];
const topLevelContractKeys = [
  'kind',
  'siteId',
  'commissioningBatch',
  'topology',
  'workloadProfile',
  'performanceThresholds',
  'acceptanceEvidenceRequired',
  'retainedEvidence',
];

const requiredAcceptanceEvidence = [
  'controlPlaneAdmitsExactly300AndRejectsOverCapacity',
  'fourGatewayWorkersRetain300SessionsAfterOneLoss',
  'gatewayLossTriggersEndpointWithdrawalBeforeReconnect',
  'freshGatewayBoundAssertionIssuedForEveryFailoverAttempt',
  'reconnectStormStaysWithinConfiguredObjective',
  'timerRekeyCompletesUnder300SessionLoad',
  'applicationPolicyRemovalDropsOnlyRemovedApplicationTuples',
  'deviceOrCertificateRevocationTerminatesAffectedSessions',
  'throughputLatencyPacketLossAndQueueDepthWithinThresholds',
  'cpuMemoryNicDcoAndNftablesHeadroomRecorded',
  'directVipAndBackendAccessDeniedThroughoutLoad',
  'monitoringAndAuditEventsExportedForEveryInjectedFailure',
  'twentyFourToSeventyTwoHourSoakCompletedWithoutLeaks',
];

const expectedRetainedEvidence = {
  loadGeneratorInventory: 'load-generator-inventory.json',
  trafficProfileDefinition: 'production-equivalent-traffic-profile.json',
  beforeFailure300SessionReport: 'before-failure-300-session-report.json',
  gatewayFailureInjectionReport: 'gateway-failure-injection-report.json',
  afterFailure300SessionReport: 'after-failure-300-session-report.json',
  reconnectStormReport: 'reconnect-storm-report.json',
  timerRekeyUnderLoadReport: 'timer-rekey-under-load-report.json',
  policyRemovalUnderLoadReport: 'policy-removal-under-load-report.json',
  revocationUnderLoadReport: 'revocation-under-load-report.json',
  throughputLatencyPacketLossReport: 'throughput-latency-packet-loss-report.json',
  resourceHeadroomReport: 'resource-headroom-report.json',
  directNoBypassDuringLoadReport: 'direct-no-bypass-during-load-report.json',
  monitoringAuditExportReport: 'monitoring-audit-export-report.json',
  soakReport: 'twenty-four-hour-soak-report.json',
  signedAcceptanceRecord: 'signed-vpn-ha-traffic-acceptance-record.pdf',
};
const retainedEvidenceKeys = Object.keys(expectedRetainedEvidence);

const secretMaterialEvidenceNamePattern =
  /(?:^|[-_.])(pfx|pkcs12|private[-_.]?key|password|passwd|pwd|secret|token|credential|raw[-_.]?qrng|dummy[-_.]?seed|vpn[-_.]?key|tls[-_.]?key|session[-_.]?key|client[-_.]?bundle|openvpn[-_.]?profile)(?:[-_.]|$)/iu;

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

const forbiddenSecretMaterialArtifacts = forbiddenSecretMaterialEvidence(contract.retainedEvidence);
const gatewayFirewallWorkers = contract.topology?.gatewayFirewallWorkers;
const sessionsPerGatewayWorkerLimit = contract.topology?.sessionsPerGatewayWorkerLimit;
const failedGatewayWorkersDuringTest = contract.topology?.failedGatewayWorkersDuringTest;
const requiredConcurrentSessionsBeforeFailure = contract.topology?.requiredConcurrentSessionsBeforeFailure;
const requiredConcurrentSessionsAfterFailure = contract.topology?.requiredConcurrentSessionsAfterFailure;

function positiveSafeInteger(value) {
  return Number.isSafeInteger(value) && value > 0;
}

function capacityAfterFailure() {
  if (
    !positiveSafeInteger(gatewayFirewallWorkers) ||
    !positiveSafeInteger(sessionsPerGatewayWorkerLimit) ||
    !positiveSafeInteger(failedGatewayWorkersDuringTest)
  ) {
    return null;
  }
  const survivingGatewayWorkers = gatewayFirewallWorkers - failedGatewayWorkersDuringTest;
  if (survivingGatewayWorkers <= 0) {
    return null;
  }
  return survivingGatewayWorkers * sessionsPerGatewayWorkerLimit;
}

function capacityBeforeFailure() {
  if (!positiveSafeInteger(gatewayFirewallWorkers) || !positiveSafeInteger(sessionsPerGatewayWorkerLimit)) {
    return null;
  }
  return gatewayFirewallWorkers * sessionsPerGatewayWorkerLimit;
}

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.vpn-ha-traffic-acceptance.v1'),
  check('contract top-level keys exactly match the VPN HA traffic contract', recordKeysMatchExactly(contract, topLevelContractKeys)),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('topology requires four gateway/firewall workers across at least three failure domains', contract.topology?.gatewayFirewallWorkers >= 4 && contract.topology?.failureDomains >= 3),
  check('topology requires 300 sessions before and after one gateway loss', contract.topology?.requiredConcurrentSessionsBeforeFailure >= 300 && contract.topology?.failedGatewayWorkersDuringTest >= 1 && contract.topology?.requiredConcurrentSessionsAfterFailure >= 300),
  check(
    'topology capacity math proves configured per-gateway session limits can carry the required pre-failure and post-failure loads',
    capacityBeforeFailure() !== null &&
      capacityAfterFailure() !== null &&
      positiveSafeInteger(requiredConcurrentSessionsBeforeFailure) &&
      positiveSafeInteger(requiredConcurrentSessionsAfterFailure) &&
      capacityBeforeFailure() >= requiredConcurrentSessionsBeforeFailure &&
      capacityAfterFailure() >= requiredConcurrentSessionsAfterFailure,
    {
      configuredGatewayFirewallWorkers: gatewayFirewallWorkers,
      configuredSessionsPerGatewayWorkerLimit: sessionsPerGatewayWorkerLimit,
      configuredFailedGatewayWorkersDuringTest: failedGatewayWorkersDuringTest,
      computedCapacityBeforeFailure: capacityBeforeFailure(),
      computedCapacityAfterFailure: capacityAfterFailure(),
      requiredConcurrentSessionsBeforeFailure,
      requiredConcurrentSessionsAfterFailure,
    },
  ),
  check('topology forbids shared UDP VIP and requires immutable per-gateway endpoint mapping', contract.topology?.sharedUdpVipAllowed === false && contract.topology?.perGatewayEndpointMappingImmutable === true),
  check('topology keys exactly match the VPN HA traffic contract', recordKeysMatchExactly(contract.topology, topologyKeys)),
  check('workload profile requires production-equivalent multi-application traffic', contract.workloadProfile?.minimumProtectedApplications >= 2 && contract.workloadProfile?.minimumApplicationFlowsPerSession >= 2 && contract.workloadProfile?.minimumTestDurationMinutes >= 60),
  check('workload profile requires rekey, reconnect storm, policy removal, and revocation under load', hasAllTrue(contract.workloadProfile, ['requiresTimerRekeyDuringLoad', 'requiresReconnectStormAfterGatewayLoss', 'requiresPolicyRemovalDuringLoad', 'requiresCertificateRevocationDuringLoad'])),
  check('workload profile keys exactly match the VPN HA traffic contract', recordKeysMatchExactly(contract.workloadProfile, workloadProfileKeys)),
  check(
    'performance thresholds include numeric latency, loss, throughput, reconnect, queue, and resource ceilings in completed site contracts',
    thresholdNumber(contract.performanceThresholds?.maximumP95AddedLatencyMs) &&
      thresholdNumber(contract.performanceThresholds?.maximumPacketLossPercent, { allowZero: true, max: 100 }) &&
      thresholdNumber(contract.performanceThresholds?.minimumAggregateThroughputMbps) &&
      thresholdNumber(contract.performanceThresholds?.maximumReconnectObjectiveSeconds) &&
      thresholdNumber(contract.performanceThresholds?.maximumPolicyQueueDepth, { allowZero: true }) &&
      thresholdNumber(contract.performanceThresholds?.maximumGatewayCpuPercent, { max: 100 }) &&
      thresholdNumber(contract.performanceThresholds?.maximumGatewayMemoryPercent, { max: 100 }),
  ),
  check('performance threshold keys exactly match the VPN HA traffic contract', recordKeysMatchExactly(contract.performanceThresholds, performanceThresholdKeys)),
  check('firewall apply and revocation targets remain bounded to five seconds', contract.performanceThresholds?.maximumFirewallApplyLatencyMs <= 5000 && contract.performanceThresholds?.maximumRevocationLatencyMs <= 5000),
  check('all required acceptance evidence switches are retained', hasAllTrue(contract.acceptanceEvidenceRequired, requiredAcceptanceEvidence)),
  check('acceptance evidence keys exactly match the VPN HA traffic contract', recordKeysMatchExactly(contract.acceptanceEvidenceRequired, requiredAcceptanceEvidence)),
  check('retained evidence keys exactly match the VPN HA traffic contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained evidence exactly names load, traffic-profile, failover, reconnect, rekey, policy, revocation, performance, no-bypass, audit, soak, and signed acceptance artifacts', hasExactRetainedEvidence(contract.retainedEvidence)),
  check('retained evidence artifact names are unique', hasUniqueRetainedEvidenceValues(contract.retainedEvidence)),
  check(
    'retained evidence artifact names do not imply retained secret material, client bundles, or raw tunnel keys',
    forbiddenSecretMaterialArtifacts.length === 0,
    forbiddenSecretMaterialArtifacts.length === 0 ? undefined : { forbiddenSecretMaterialArtifacts },
  ),
  check('end-to-end guide requires 300 concurrent production-equivalent tunnels after one gateway loss', /300 concurrent production-equivalent tunnels[\s\S]*after one gateway[\s\S]*loss/u.test(endToEndGuide)),
  check('end-to-end guide requires reconnect storm, rekey, policy removal, revocation, throughput, latency, packet loss, and soak', /reconnect storm, rekey,[\s\S]*policy removal, revocation,[\s\S]*throughput, latency, packet loss, queue depth, and[\s\S]*a 24-72 hour soak/u.test(endToEndGuide)),
  check('end-to-end guide separates software capacity from packet-path and N+1 acceptance', /software-only\s+300-session control-plane test is useful evidence but does not replace this\s+packet-path and N\+1 acceptance/u.test(endToEndGuide)),
  check('status page does not promote local control-plane capacity into VPN throughput proof', /control-plane-only measurements, not VPN packet throughput, latency, loss, IPsec\/XFRM,\s+integrated firewall apply, reconnect-storm, or HA claims/u.test(status)),
  check('status page records four-node N+1 and soak as production blockers', /four-node N\+1 acceptance with 300 live production-equivalent tunnels,[\s\S]*failover, rekey, reconnect storm, throughput, packet loss, and a 24-72 hour[\s\S]*soak/iu.test(status)),
  check('acceptance guide requires numeric latency and capacity thresholds', /numeric SLO, maximum failover, RPO, RTO, policy-propagation,\s+log-loss, latency, and capacity thresholds/u.test(acceptance)),
  check('Kubernetes runbook documents 300-session surviving capacity after one gateway loss', /After loss of one node, three nodes retain 300-session\s+capacity/u.test(kubernetesReadme)),
  check('Kubernetes runbook requires 300 sessions, loss of one gateway, and 24-72 hour soak before production', /300 concurrent authenticated tunnels[\s\S]*Loss of any one gateway[\s\S]*24[\s\S]{0,8}72 hour soak/u.test(kubernetesReadme)),
  check('firewall operations require 300-tunnel N-1 workload and soak thresholds', /target 300-tunnel\/N-1 workload/u.test(firewallOperations) && /24[\s\S]{0,8}72 hour soak thresholds/u.test(firewallOperations)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    gateway_firewall_workers: Number(contract.topology?.gatewayFirewallWorkers ?? 0),
    failure_domains: Number(contract.topology?.failureDomains ?? 0),
    sessions_per_gateway_worker_limit: Number(contract.topology?.sessionsPerGatewayWorkerLimit ?? 0),
    computed_capacity_before_failure: capacityBeforeFailure(),
    computed_capacity_after_failure: capacityAfterFailure(),
    required_sessions_before_failure: Number(contract.topology?.requiredConcurrentSessionsBeforeFailure ?? 0),
    failed_gateway_workers: Number(contract.topology?.failedGatewayWorkersDuringTest ?? 0),
    required_sessions_after_failure: Number(contract.topology?.requiredConcurrentSessionsAfterFailure ?? 0),
    minimum_protected_applications: Number(contract.workloadProfile?.minimumProtectedApplications ?? 0),
    minimum_application_flows_per_session: Number(contract.workloadProfile?.minimumApplicationFlowsPerSession ?? 0),
    soak_duration_hours: Number(contract.workloadProfile?.soakDurationHours ?? 0),
    maximum_p95_added_latency_ms: siteThresholdValue(contract.performanceThresholds?.maximumP95AddedLatencyMs),
    maximum_packet_loss_percent: siteThresholdValue(contract.performanceThresholds?.maximumPacketLossPercent),
    minimum_aggregate_throughput_mbps: siteThresholdValue(contract.performanceThresholds?.minimumAggregateThroughputMbps),
    maximum_gateway_cpu_percent: siteThresholdValue(contract.performanceThresholds?.maximumGatewayCpuPercent),
    maximum_gateway_memory_percent: siteThresholdValue(contract.performanceThresholds?.maximumGatewayMemoryPercent),
    maximum_reconnect_objective_seconds: siteThresholdValue(contract.performanceThresholds?.maximumReconnectObjectiveSeconds),
    maximum_policy_queue_depth: siteThresholdValue(contract.performanceThresholds?.maximumPolicyQueueDepth),
    acceptance_evidence_requirements: countTrue(contract.acceptanceEvidenceRequired),
    retained_evidence_artifacts: Object.keys(contract.retainedEvidence ?? {}).length,
    unique_retained_evidence_artifacts: new Set(Object.values(contract.retainedEvidence ?? {})).size,
    forbidden_secret_material_evidence_artifacts: forbiddenSecretMaterialArtifacts.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local VPN HA traffic acceptance guard. It proves the shipped contract and runbooks retain the required production-equivalent 300-session/N+1/reconnect/rekey/revocation/performance/no-bypass/soak evidence requirements, checks configured per-gateway session-limit capacity math before and after the declared gateway loss, exact retained evidence artifact names, uniqueness, and rejection of secret-material/client-bundle/raw-tunnel-key artifact names. It does not replace commissioned multi-host load generation, real strongSwan/IPsec XFRM packet path, live gateway failure, physical network, monitoring, or signed customer acceptance evidence.',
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
