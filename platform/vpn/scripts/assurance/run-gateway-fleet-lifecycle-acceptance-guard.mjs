#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'gateway-fleet-lifecycle-acceptance.example.json'),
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
  tunnelRoutes: resolve(root, 'server', 'src', 'routes', 'tunnel.ts'),
  tunnelTests: resolve(root, 'server', 'test', 'tunnel-routes.test.ts'),
  configTests: resolve(root, 'server', 'test', 'config.test.ts'),
  gatewayConfigGuard: resolve(root, 'scripts', 'assurance', 'run-gateway-production-config-guard.mjs'),
  externalAccessContract: resolve(root, 'deploy', 'kubernetes', 'external-access', 'external-access-commissioning.example.json'),
  vpnHaContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'vpn-ha-traffic-acceptance.example.json'),
  productionDossier: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  localProofPack: resolve(root, 'scripts', 'assurance', 'run-local-proof-pack.ps1'),
  manifestWriter: resolve(root, 'scripts', 'assurance', 'write-demo-evidence-manifest.ps1'),
  manifestVerifier: resolve(root, 'scripts', 'assurance', 'verify-demo-evidence-manifest.ps1'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `gateway-fleet-lifecycle-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function allTrue(record, keys) {
  return keys.every((key) => record?.[key] === true);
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

function countTrue(record) {
  return Object.values(record ?? {}).filter((value) => value === true).length;
}

function positiveFiniteNumberAtMost(value, maximum) {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 && value <= maximum;
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  tunnelRoutes,
  tunnelTests,
  configTests,
  gatewayConfigGuard,
  externalAccessSource,
  vpnHaSource,
  productionDossierSource,
  kubernetesReadme,
  endToEndGuide,
  status,
  localProofPack,
  manifestWriter,
  manifestVerifier,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.tunnelRoutes, 'utf8'),
  readFile(files.tunnelTests, 'utf8'),
  readFile(files.configTests, 'utf8'),
  readFile(files.gatewayConfigGuard, 'utf8'),
  readFile(files.externalAccessContract, 'utf8'),
  readFile(files.vpnHaContract, 'utf8'),
  readFile(files.productionDossier, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.localProofPack, 'utf8'),
  readFile(files.manifestWriter, 'utf8'),
  readFile(files.manifestVerifier, 'utf8'),
]);

let contract;
let externalAccess;
let vpnHa;
let productionDossier;
try {
  contract = JSON.parse(contractSource);
  externalAccess = JSON.parse(externalAccessSource);
  vpnHa = JSON.parse(vpnHaSource);
  productionDossier = JSON.parse(productionDossierSource);
} catch (error) {
  throw new Error(`gateway fleet lifecycle acceptance input is not valid JSON: ${error.message}`);
}

const topologyKeys = [
  'perGatewayEndpointAdvertisement',
  'sharedUdpVipForbidden',
  'uniqueGatewayIdAndEndpointBinding',
  'gatewayIdBoundAssertions',
  'nonOverlappingCapacitySizedPoolsPerGateway',
];
const fleetTopologyContractKeys = [
  'minimumGatewayFirewallWorkers',
  'minimumFailureDomains',
  'sessionsPerGatewayWorkerLimit',
  ...topologyKeys,
];
const adminLifecycleKeys = [
  'newGatewaysDefaultDisabled',
  'adminActivateClearsStaleReadinessUntilHeartbeat',
  'adminDrainStopsNewAdmission',
  'adminDisableTerminatesOrRejectsSessions',
  'namedMfaAdminRequiredForStateChange',
  'adminOperationsAuditChained',
  'optimisticVersionConflictsAudited',
  'disabledGatewayRedemptionRejected',
];
const readinessKeys = [
  'runtimeHeartbeatRequired',
  'heartbeatMaximumSessionsMatchesCommissionedCapacity',
  'acceptsNewSessionsOnlyWhenActiveReadyLeaseCurrentAckFreshAndBelowCapacity',
  'firewallAckGenerationAndPayloadFreshnessRequired',
  'staleLeaseWithdrawsEndpointBeforeAdmission',
  'localFirewallDcoListenerAndProtectedInterfaceHealthRequired',
];
const readinessLeaseCapacityContractKeys = [
  'runtimeHeartbeatRequired',
  'heartbeatIntervalMaximumSeconds',
  'leaseMaximumSeconds',
  'heartbeatMaximumSessionsMatchesCommissionedCapacity',
  'acceptsNewSessionsOnlyWhenActiveReadyLeaseCurrentAckFreshAndBelowCapacity',
  'firewallAckGenerationAndPayloadFreshnessRequired',
  'staleLeaseWithdrawsEndpointBeforeAdmission',
  'localFirewallDcoListenerAndProtectedInterfaceHealthRequired',
];
const failoverKeys = [
  'freshGatewayBoundAssertionPerFailoverAttempt',
  'noArbitraryGatewaySelection',
  'revokedGatewayTokenInvalidatesRuntimeLease',
  'gatewayLossTriggersEndpointWithdrawalBeforeReconnect',
  'survivingGatewaysMaintain300Sessions',
  'directVipAndBackendNoBypassDuringFailover',
  'monitoringAndAuditExportForEveryLifecycleEvent',
];
const retainedEvidenceKeys = [
  'gatewayFleetInventoryAndEndpointMap',
  'gatewayPoolCapacityAndOverlapReport',
  'adminActivateDrainDisableAuditReport',
  'newGatewayDisabledByDefaultReport',
  'runtimeHeartbeatLeaseFreshnessReport',
  'firewallAckFreshnessAndGenerationReport',
  'gatewayTokenRevocationLeaseInvalidationReport',
  'gatewayEndpointWithdrawalReport',
  'freshGatewayBoundAssertionFailoverReport',
  'capacityAdmissionAndOverCapacityRejectionReport',
  'directNoBypassDuringGatewayFailoverReport',
  'monitoringAuditExportReport',
  'signedNetworkOwnerAcceptance',
  'signedPlatformOwnerAcceptance',
];
const expectedRetainedEvidence = {
  gatewayFleetInventoryAndEndpointMap: 'gateway-fleet-inventory-endpoint-map.json',
  gatewayPoolCapacityAndOverlapReport: 'gateway-pool-capacity-overlap-report.json',
  adminActivateDrainDisableAuditReport: 'admin-activate-drain-disable-audit-report.json',
  newGatewayDisabledByDefaultReport: 'new-gateway-disabled-by-default-report.json',
  runtimeHeartbeatLeaseFreshnessReport: 'runtime-heartbeat-lease-freshness-report.json',
  firewallAckFreshnessAndGenerationReport: 'firewall-ack-freshness-generation-report.json',
  gatewayTokenRevocationLeaseInvalidationReport: 'gateway-revocation-lease-invalidation-report.json',
  gatewayEndpointWithdrawalReport: 'gateway-endpoint-withdrawal-report.json',
  freshGatewayBoundAssertionFailoverReport: 'fresh-gateway-bound-assertion-failover-report.json',
  capacityAdmissionAndOverCapacityRejectionReport: 'capacity-admission-overcapacity-rejection-report.json',
  directNoBypassDuringGatewayFailoverReport: 'direct-no-bypass-during-gateway-failover-report.json',
  monitoringAuditExportReport: 'gateway-fleet-monitoring-audit-export-report.json',
  signedNetworkOwnerAcceptance: 'signed-network-owner-gateway-fleet-acceptance.pdf',
  signedPlatformOwnerAcceptance: 'signed-platform-owner-gateway-fleet-acceptance.pdf',
};
const secretMaterialEvidenceNamePattern =
  /(?:^|[-_.])(pfx|pkcs12|private[-_.]?key|password|passwd|pwd|secret|token|credential|gateway[-_.]?token|bearer|ack[-_.]?key|signing[-_.]?key|client[-_.]?bundle|openvpn[-_.]?profile|vpn[-_.]?key)(?:[-_.]|$)/iu;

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

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.gateway-fleet-lifecycle-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('fleet topology requires four gateway/firewall workers, three failure domains, 100-session worker cap, per-gateway endpoints, and no shared UDP VIP', contract.fleetTopologyRequired?.minimumGatewayFirewallWorkers >= 4 && contract.fleetTopologyRequired?.minimumFailureDomains >= 3 && contract.fleetTopologyRequired?.sessionsPerGatewayWorkerLimit === 100 && allTrue(contract.fleetTopologyRequired, topologyKeys)),
  check('fleet topology keys exactly match the gateway fleet lifecycle contract', recordKeysMatchExactly(contract.fleetTopologyRequired, fleetTopologyContractKeys)),
  check('admin lifecycle requires disabled-by-default gateways, activate/drain/disable, MFA admin, audit, optimistic conflict, and disabled redemption rejection', allTrue(contract.adminLifecycleRequired, adminLifecycleKeys)),
  check('admin lifecycle keys exactly match the gateway fleet lifecycle contract', recordKeysMatchExactly(contract.adminLifecycleRequired, adminLifecycleKeys)),
  check(
    'readiness, lease, capacity, and ACK requirements have positive finite heartbeat/lease bounds and fail closed',
    allTrue(contract.readinessLeaseCapacityRequired, readinessKeys) &&
      positiveFiniteNumberAtMost(contract.readinessLeaseCapacityRequired?.heartbeatIntervalMaximumSeconds, 5) &&
      positiveFiniteNumberAtMost(contract.readinessLeaseCapacityRequired?.leaseMaximumSeconds, 20) &&
      contract.readinessLeaseCapacityRequired.leaseMaximumSeconds > contract.readinessLeaseCapacityRequired.heartbeatIntervalMaximumSeconds,
  ),
  check('readiness, lease, capacity, and ACK keys exactly match the gateway fleet lifecycle contract', recordKeysMatchExactly(contract.readinessLeaseCapacityRequired, readinessLeaseCapacityContractKeys)),
  check('failover policy requires fresh gateway assertions, no arbitrary selection, token revocation, endpoint withdrawal, 300 surviving sessions, no bypass, and audit export', allTrue(contract.failoverPolicyRequired, failoverKeys)),
  check('failover policy keys exactly match the gateway fleet lifecycle contract', recordKeysMatchExactly(contract.failoverPolicyRequired, failoverKeys)),
  check('retained evidence includes every required gateway inventory, pools, admin lifecycle, heartbeat, ACK, revocation, withdrawal, failover, capacity, no-bypass, audit, and signed owner key', retainedEvidenceKeys.every((key) => typeof contract.retainedEvidence?.[key] === 'string' && contract.retainedEvidence[key].length > 0)),
  check('retained evidence keys exactly match the gateway fleet lifecycle contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained evidence exactly names gateway fleet lifecycle artifacts', hasExactRetainedEvidence(contract.retainedEvidence)),
  check('retained evidence artifact names are unique', hasUniqueRetainedEvidenceValues(contract.retainedEvidence)),
  check(
    'retained evidence artifact names do not imply retained secret material, gateway tokens, ACK keys, or client bundles',
    forbiddenSecretMaterialArtifacts.length === 0,
    forbiddenSecretMaterialArtifacts.length === 0 ? undefined : { forbiddenSecretMaterialArtifacts },
  ),
  check('server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state', /state\.desired_state !== 'active'/u.test(tunnelRoutes) && /state\.reported_state !== 'ready'/u.test(tunnelRoutes) && /state\.active_sessions >= state\.maximum_sessions/u.test(tunnelRoutes) && /state\.firewall_generation !== state\.policy_generation/u.test(tunnelRoutes) && /lease_expires_at/u.test(tunnelRoutes)),
  check('server route code implements admin drain/disable and clears stale readiness on disable', /tunnel\.gateway\.desired_state\.set/u.test(tunnelRoutes) && /setGatewayDesiredState/u.test(tunnelRoutes) && /desired_state === 'disabled'/u.test(tunnelRoutes) && /gateway_disabled/u.test(tunnelRoutes) && /terminateTunnelSessionsForGateway/u.test(tunnelRoutes)),
  check('server route code requires current MFA administrator evidence before gateway lifecycle mutation', /app\.patch<\{ Params: GatewayIdParams; Body: GatewayDesiredStateBody \}>\('\/tunnel\/gateways\/:gateway_id'[\s\S]*const principal = requireSessionPrincipal\(request\.principal\)/u.test(tunnelRoutes)),
  check('server tests retain gateway admission, runtime heartbeat, capacity, policy freshness, and MFA-gated lifecycle coverage', /UNSAFE_GATEWAY_READINESS/u.test(tunnelTests) && /NO_HEALTHY_GATEWAY/u.test(tunnelTests) && /policy_generation/u.test(tunnelTests) && /firewall_generation/u.test(tunnelTests) && /requires a fresh authenticated heartbeat after gateway reactivation/u.test(tunnelTests) && /lets a named administrator drain a gateway/u.test(tunnelTests) && /rejects gateway lifecycle mutation without current administrator MFA evidence/u.test(tunnelTests)),
  check('config tests require one non-overlapping capacity-sized IP pool per approved gateway', /one non-overlapping, capacity-sized IP pool per approved gateway/u.test(configTests)),
  check('gateway production config guard preserves heartbeat, SignedEnvelopeV2 ACK, policy, and revocation freshness bounds', /runtime heartbeat interval and lease/u.test(gatewayConfigGuard) && /FIREWALL_ACK_STALENESS_TOO_LOOSE/u.test(gatewayConfigGuard) && /FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED/u.test(gatewayConfigGuard) && /firewall_ack_signature_algorithm/u.test(gatewayConfigGuard) && /REVOCATION_FRESHNESS_TOO_LOOSE/u.test(gatewayConfigGuard)),
  check(
    'external access contract requires per-gateway endpoints and local firewall/IKEv2/NAT-T/XFRM/listener/lease/interface health',
    externalAccess.gatewayAdvertisement?.mode === 'per-gateway-endpoints' &&
      externalAccess.gatewayAdvertisement?.sharedUdpVipAllowed === false &&
      externalAccess.gatewayAdvertisement?.healthSignals?.firewallLeaseFresh === true &&
      externalAccess.gatewayAdvertisement?.healthSignals?.ikev2ListenerHealthy === true &&
      externalAccess.gatewayAdvertisement?.healthSignals?.natTraversalListenerHealthy === true &&
      externalAccess.gatewayAdvertisement?.healthSignals?.xfrmHealthy === true,
  ),
  check('VPN HA contract preserves N+1 300-session failover, endpoint withdrawal, fresh assertion, and no-bypass load evidence', vpnHa.topology?.gatewayFirewallWorkers >= 4 && vpnHa.topology?.requiredConcurrentSessionsAfterFailure >= 300 && vpnHa.acceptanceEvidenceRequired?.gatewayLossTriggersEndpointWithdrawalBeforeReconnect === true && vpnHa.acceptanceEvidenceRequired?.freshGatewayBoundAssertionIssuedForEveryFailoverAttempt === true && vpnHa.acceptanceEvidenceRequired?.directVipAndBackendAccessDeniedThroughoutLoad === true),
  check('production dossier requires gateway fleet lifecycle static guard, live failover report, and retained evidence bundle', typeof staticGuards.gatewayFleetLifecycleAcceptanceGuard === 'string' && typeof liveEvidence.gatewayFleetLifecycleFailoverReport === 'object' && retainedDossierArtifacts.includes('gateway-fleet-lifecycle-acceptance.site.json') && retainedDossierArtifacts.includes('gateway-fleet-lifecycle-evidence.tar.zst')),
  check('Kubernetes README documents gateway fleet lifecycle acceptance before production', /gateway fleet lifecycle acceptance/u.test(kubernetesReadme) && /run-gateway-fleet-lifecycle-acceptance-guard\.mjs/u.test(kubernetesReadme) && /activate\/drain\/disable/u.test(kubernetesReadme)),
  check('end-to-end guide documents gateway fleet lifecycle acceptance and stop conditions', /gateway fleet lifecycle acceptance/u.test(endToEndGuide) && /run-gateway-fleet-lifecycle-acceptance-guard\.mjs/u.test(endToEndGuide) && /administrator activate\/drain\/disable/u.test(endToEndGuide)),
  check('status page records gateway fleet lifecycle proof and production blocker boundary', /Gateway fleet lifecycle acceptance/u.test(status) && /gatewayFleetLifecycleAcceptanceGuard/u.test(status) && /gateway fleet lifecycle proof/u.test(status)),
  check('local proof pack runs and summarizes gateway fleet lifecycle acceptance before production dossier', /run-gateway-fleet-lifecycle-acceptance-guard\.mjs/u.test(localProofPack) && /gateway_fleet_lifecycle_acceptance_guard/u.test(localProofPack)),
  check('manifest writer and verifier retain gateway fleet lifecycle acceptance artifact hashes', /GatewayFleetLifecycleAcceptanceGuardEvidenceFile/u.test(manifestWriter) && /gateway_fleet_lifecycle_acceptance_guard/u.test(manifestWriter) && /gateway_fleet_lifecycle_acceptance_guard/u.test(manifestVerifier) && /secure-transmission\.gateway-fleet-lifecycle-acceptance-guard-result\.v1/u.test(manifestVerifier)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    fleet_topology_requirements: countTrue(contract.fleetTopologyRequired),
    admin_lifecycle_requirements: countTrue(contract.adminLifecycleRequired),
    readiness_lease_capacity_requirements: countTrue(contract.readinessLeaseCapacityRequired),
    heartbeat_interval_maximum_seconds: Number(contract.readinessLeaseCapacityRequired?.heartbeatIntervalMaximumSeconds ?? 0),
    lease_maximum_seconds: Number(contract.readinessLeaseCapacityRequired?.leaseMaximumSeconds ?? 0),
    failover_policy_requirements: countTrue(contract.failoverPolicyRequired),
    retained_evidence_artifacts: Object.keys(contract.retainedEvidence ?? {}).length,
    unique_retained_evidence_artifacts: new Set(Object.values(contract.retainedEvidence ?? {})).size,
    forbidden_secret_material_evidence_artifacts: forbiddenSecretMaterialArtifacts.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local gateway fleet lifecycle acceptance evidence. It proves the release package now requires per-gateway endpoint mapping, disabled-by-default gateways, named-MFA admin activate/drain/disable, audit-chained lifecycle operations, bounded runtime heartbeat lease, exact firewall ACK freshness, commissioned capacity matching, endpoint withdrawal, fresh gateway-bound failover assertions, token revocation, 300 surviving sessions, no-bypass during failover, monitoring export, exact retained lifecycle evidence artifact names, rejection of secret-material/gateway-token/ACK-key/client-bundle artifact names, and signed owner acceptance. It does not replace live target load-balancer, gateway, firewall, IKEv2/NAT-T, XFRM, kernel, packet, or failover evidence.',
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
