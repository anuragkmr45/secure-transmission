#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'external-ha-services-acceptance.example.json'),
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
  onpremDependenciesContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'onprem-dependencies-commissioning.example.json'),
  operationsContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'operations-resilience-acceptance.example.json'),
  productionIdentityPkiContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-identity-pki-acceptance.example.json'),
  brokerEdgeContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'broker-edge-mtls-crl-acceptance.example.json'),
  externalAccessContract: resolve(root, 'deploy', 'kubernetes', 'external-access', 'external-access-commissioning.example.json'),
  productionDossier: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
  siteValuesExample: resolve(root, 'deploy', 'kubernetes', 'site-values.example.yaml'),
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
    `external-ha-services-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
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

function countTrue(record) {
  return Object.values(record ?? {}).filter((value) => value === true).length;
}

function retainedStrings(record, keys) {
  return keys.every((key) => typeof record?.[key] === 'string' && record[key].length > 0);
}

function hasUniqueValues(values) {
  return Array.isArray(values) && new Set(values).size === values.length;
}

function retainedArtifactLooksLikeForbiddenSecretBundle(name) {
  return /(?:^|[-_.])(pfx|privatekey|private-key|password|bundle-password)(?:[-_.]|$)/iu.test(String(name));
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  onpremSource,
  operationsSource,
  identityPkiSource,
  brokerEdgeSource,
  externalAccessSource,
  productionDossierSource,
  siteValuesExample,
  kubernetesReadme,
  endToEndGuide,
  status,
  localProofPack,
  manifestWriter,
  manifestVerifier,
] = await Promise.all(Object.values(files).map((file) => readFile(file, 'utf8')));

let contract;
let onprem;
let operations;
let identityPki;
let brokerEdge;
let externalAccess;
let productionDossier;
try {
  contract = JSON.parse(contractSource);
  onprem = JSON.parse(onpremSource);
  operations = JSON.parse(operationsSource);
  identityPki = JSON.parse(identityPkiSource);
  brokerEdge = JSON.parse(brokerEdgeSource);
  externalAccess = JSON.parse(externalAccessSource);
  productionDossier = JSON.parse(productionDossierSource);
} catch (error) {
  throw new Error(`external HA services acceptance input is not valid JSON: ${error.message}`);
}

const postgresKeys = [
  'threeFailureDomainHaTopologyOrApprovedException',
  'tlsVerifyCaPinnedFromEveryApiReplica',
  'writerFailoverDuringGatewayPolicyChangeTested',
  'readinessWithdrawsDuringDatabaseLoss',
  'isolatedRestoreFromEncryptedBackupTested',
  'pitrOrEquivalentRecoveryWindowAccepted',
  'poolCapacityAndConnectionStormMeasuredForThreeApiReplicas',
  'rpoRtoSignedByPlatformAndCustomerOwners',
];
const identityPkiKeys = [
  'authoritativeIdpMfaNotDemoStore',
  'oidcJwksIssuerAudienceAndClaimContractBehaviorallyAccepted',
  'mfaFreshnessAndAdminReauthProved',
  'idpOutageAndJwksRotationFailClosedTested',
  'hsmOrApprovedOfflineCaKeyProtectionAccepted',
  'deviceCaRaTpmAttestationPathAccepted',
  'crlOcspPublicationRolloverAndExpiryAlertsTested',
  'revokedDeviceCertificateDeniedAtEveryBrokerReplica',
];
const dnsNtpKeys = [
  'authoritativeDnsFailoverTested',
  'resolverFailoverAndSplitHorizonAnswersTested',
  'protectedApplicationNamesResolveOnlyToControlledVips',
  'unauthorizedAxfrRecursionAndExternalResolutionDenied',
  'ntpSourceFailoverAndClockSkewAlertTested',
  'certificateAuditAndJwtClockSkewWithinPolicy',
];
const kubernetesNetworkKeys = [
  'kubernetesApiHaFailoverAndEtcdRestoreTested',
  'cniNetworkPolicyDefaultDenyAndEgressAllowlistTested',
  'portalBrokerLoadBalancerPreservesSniAndClientIp',
  'brokerTlsPassthroughPreservesClientCertificateValidation',
  'perGatewayUdpEndpointHealthWithdrawalTested',
  'adminPortalSourceCidrsEnforcedByLoadBalancerAndIngress',
  'protectedVipAndBackendDirectAccessDeniedFromAllNonTunnelClasses',
  'physicalRouterSwitchOrFirewallAclEvidenceRetained',
];
const registryMonitoringKeys = [
  'offlineRegistryHaAndNoInternetPullsTested',
  'offlineBundleImportChainOfCustodyAndDigestVerificationRetained',
  'monitoringDashboardsCoverApiBrokerGatewayFirewallCaIdpDnsNtpDatabaseCniAndLoadBalancers',
  'siemWormAuditExportAndAuditChainAnchorTested',
  'supportBundleCollectionRedactionAndEncryptionTested',
  'backupRestoreRollbackAndBreakGlassDrillsCompleted',
  'alertRulesForBypassDroppedEventsExpiryCapacityAndDependencyHealthFired',
  'signedExternalServicesAcceptanceRecordRetained',
];
const targetMatrixKeys = [
  'minimumThreeAvailabilityZonesOrFailureDomainsCovered',
  'normalFailoverMaintenanceAndDisasterModesCovered',
  'loadAndReconnectStormDuringDependencyFailoverCovered',
  'negativeFailClosedBehaviorCoveredForEveryDependency',
  'customerPlatformIdentityNetworkAndOperationsOwnersSigned',
];
const retainedEvidenceKeys = [
  'postgresHaFailoverRestoreEvidence',
  'idpMfaJwksClaimEvidence',
  'caHsmRaCrlOcspEvidence',
  'dnsNtpBehaviorEvidence',
  'kubernetesApiEtcdCniEvidence',
  'loadBalancerSniClientIpEvidence',
  'perGatewayEndpointHealthEvidence',
  'physicalNoBypassAclEvidence',
  'offlineRegistryInstallEvidence',
  'monitoringSiemWormEvidence',
  'backupRestoreRollbackBreakGlassEvidence',
  'supportBundleRedactionEvidence',
  'dependencyFailClosedNegativeMatrix',
  'signedExternalHaServicesAcceptance',
];
const retainedEvidenceArtifacts = {
  postgresHaFailoverRestoreEvidence: 'postgres-ha-failover-restore-evidence.json',
  idpMfaJwksClaimEvidence: 'idp-mfa-jwks-claim-evidence.json',
  caHsmRaCrlOcspEvidence: 'ca-hsm-ra-crl-ocsp-evidence.json',
  dnsNtpBehaviorEvidence: 'dns-ntp-behavior-evidence.json',
  kubernetesApiEtcdCniEvidence: 'kubernetes-api-etcd-cni-evidence.json',
  loadBalancerSniClientIpEvidence: 'load-balancer-sni-client-ip-evidence.json',
  perGatewayEndpointHealthEvidence: 'per-gateway-endpoint-health-evidence.json',
  physicalNoBypassAclEvidence: 'physical-no-bypass-acl-evidence.json',
  offlineRegistryInstallEvidence: 'offline-registry-install-evidence.json',
  monitoringSiemWormEvidence: 'monitoring-siem-worm-evidence.json',
  backupRestoreRollbackBreakGlassEvidence: 'backup-restore-rollback-break-glass-evidence.json',
  supportBundleRedactionEvidence: 'support-bundle-redaction-evidence.json',
  dependencyFailClosedNegativeMatrix: 'dependency-fail-closed-negative-matrix.json',
  signedExternalHaServicesAcceptance: 'signed-external-ha-services-acceptance.pdf',
};

const staticGuards = productionDossier.staticGuardEvidenceRequired ?? {};
const liveEvidence = productionDossier.liveAcceptanceEvidenceRequired ?? {};
const retainedDossierArtifacts = productionDossier.retainedProductionDossierArtifacts ?? [];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.external-ha-services-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('PostgreSQL external HA acceptance retains topology, TLS, failover, readiness withdrawal, restore, PITR, capacity, and RPO/RTO requirements', allTrue(contract.postgresRequired, postgresKeys)),
  check('PostgreSQL external HA keys exactly match the external services contract', recordKeysMatchExactly(contract.postgresRequired, postgresKeys)),
  check('identity/PKI acceptance retains production IdP/MFA, OIDC/JWKS claim behavior, MFA/admin freshness, fail-closed outage, CA key protection, TPM/RA, CRL/OCSP, and broker denial requirements', allTrue(contract.identityPkiRequired, identityPkiKeys)),
  check('identity/PKI keys exactly match the external services contract', recordKeysMatchExactly(contract.identityPkiRequired, identityPkiKeys)),
  check('DNS/NTP acceptance retains authoritative and resolver failover, controlled VIP answers, AXFR/recursion denial, NTP failover, and clock-skew requirements', allTrue(contract.dnsNtpRequired, dnsNtpKeys)),
  check('DNS/NTP keys exactly match the external services contract', recordKeysMatchExactly(contract.dnsNtpRequired, dnsNtpKeys)),
  check('Kubernetes/network acceptance retains API/etcd, CNI, load-balancer SNI/client IP, broker mTLS passthrough, per-gateway endpoint health, admin CIDR, no-bypass, and physical ACL requirements', allTrue(contract.kubernetesNetworkRequired, kubernetesNetworkKeys)),
  check('Kubernetes/network keys exactly match the external services contract', recordKeysMatchExactly(contract.kubernetesNetworkRequired, kubernetesNetworkKeys)),
  check('offline registry/monitoring/backup acceptance retains registry HA, chain of custody, dashboards, SIEM/WORM, support bundle, backup/rollback/break-glass, alert firing, and signed acceptance requirements', allTrue(contract.offlineRegistryMonitoringBackupRequired, registryMonitoringKeys)),
  check('offline registry/monitoring/backup keys exactly match the external services contract', recordKeysMatchExactly(contract.offlineRegistryMonitoringBackupRequired, registryMonitoringKeys)),
  check('target matrix covers failure domains, normal/failover/disaster modes, reconnect storm under dependency failover, negative fail-closed behavior, and owner signatures', allTrue(contract.targetMatrixRequired, targetMatrixKeys)),
  check('target matrix keys exactly match the external services contract', recordKeysMatchExactly(contract.targetMatrixRequired, targetMatrixKeys)),
  check('retained evidence names every external dependency report, negative matrix, and signed acceptance artifact exactly once', Object.keys(contract.retainedEvidence ?? {}).length === retainedEvidenceKeys.length && retainedStrings(contract.retainedEvidence, retainedEvidenceKeys) && retainedEvidenceKeys.every((key) => contract.retainedEvidence?.[key] === retainedEvidenceArtifacts[key]) && hasUniqueValues(Object.values(contract.retainedEvidence ?? {}))),
  check('retained evidence keys exactly match the external services contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained external HA services evidence does not name PFX, password, or private-key bundle artifacts', !Object.values(contract.retainedEvidence ?? {}).some(retainedArtifactLooksLikeForbiddenSecretBundle)),
  check('on-prem dependency gate remains linked to HA PostgreSQL, CA, IdP, DNS/NTP, registry, monitoring, and no-bypass prerequisites', onprem.sitePrerequisites?.postgresHAReady === true && onprem.sitePrerequisites?.caHAReady === true && onprem.sitePrerequisites?.idpMfaHAReady === true && onprem.sitePrerequisites?.dnsNtpHAReady === true && onprem.sitePrerequisites?.offlineRegistryReady === true && onprem.monitoringAuditEvidenceRequired?.siemOrWormExportConfigured === true && onprem.networkNoBypassEvidenceRequired?.physicalOrUpstreamAclEvidenceRetained === true),
  check('operations and identity/PKI guards already require backup/restore, SIEM/WORM, IdP/MFA, RA/TPM, CRL/OCSP, and broker revoked-certificate denial evidence', operations.backupRestoreRequired?.postgresRestoreToIsolatedTopologyTested === true && operations.observabilityAuditRequired?.auditChainHeadAnchoredToWormOrSiem === true && identityPki.identityMfaAcceptanceRequired?.productionIdpIsAuthoritative === true && identityPki.deviceCertificateAcceptanceRequired?.raSignedTpmAttestationVerifierCommissioned === true && identityPki.pkiRevocationMonitoringAcceptanceRequired?.revokedSerialRejectedAtBrokerEdge === true),
  check('broker edge and external access guards already require per-replica CRL behavior, SNI pass-through, source IP preservation, endpoint health withdrawal, and physical no-bypass reports', brokerEdge.revocationRolloverRequired?.revokedSerialRejectedOnEveryReplica === true && brokerEdge.sniLoadBalancerRequired?.l4TlsPassthrough === true && externalAccess.protectedApplicationNoBypass?.requiresLoadBalancerSourceIpPreservation === true && externalAccess.gatewayAdvertisement?.requiresReadyLocalEndpoint === true && externalAccess.evidenceRequiredBeforeProduction?.gatewayEndpointWithdrawalOnUnhealthyLocalFirewall === true && externalAccess.protectedApplicationNoBypass?.directAccessTestMatrix?.every((entry) => entry.expected === 'deny')),
  check('site values keeps production prerequisites false until evidence is attached', /Set true only after attaching the named commissioning evidence/u.test(siteValuesExample) && /externalApiLoadBalancerReady: false/u.test(siteValuesExample) && /postgresHAReady: false/u.test(siteValuesExample) && /idpMfaHAReady: false/u.test(siteValuesExample)),
  check('production dossier requires external HA services static guard, live external service reports, and retained evidence bundle', typeof staticGuards.externalHaServicesAcceptanceGuard === 'string' && typeof liveEvidence.externalHaServicesAcceptanceReport === 'object' && typeof liveEvidence.externalPostgresHaRestoreReport === 'object' && typeof liveEvidence.idpMfaClaimAcceptanceReport === 'object' && typeof liveEvidence.hsmCaCrlOcspRevocationReport === 'object' && retainedDossierArtifacts.includes('external-ha-services-acceptance.site.json') && retainedDossierArtifacts.includes('external-ha-services-evidence.tar.zst')),
  check('Kubernetes README documents the external HA services acceptance gate and its production boundary', /external HA services acceptance/iu.test(kubernetesReadme) && /run-external-ha-services-acceptance-guard\.mjs/u.test(kubernetesReadme) && /PostgreSQL, IdP\/MFA, CA\/CRL\/OCSP\/HSM, DNS\/NTP/u.test(kubernetesReadme)),
  check('end-to-end guide documents the external HA services acceptance gate before production', /external HA services acceptance/u.test(endToEndGuide) && /run-external-ha-services-acceptance-guard\.mjs/u.test(endToEndGuide) && /dependency\s+fail-closed negative matrix/u.test(endToEndGuide)),
  check('status page records external HA services proof and production blocker boundary', /external HA services acceptance/iu.test(status) && /externalHaServicesAcceptanceGuard/u.test(status) && /External HA services acceptance/u.test(status)),
  check('local proof pack runs and summarizes external HA services acceptance before production dossier', /run-external-ha-services-acceptance-guard\.mjs/u.test(localProofPack) && /external_ha_services_acceptance_guard/u.test(localProofPack)),
  check('manifest writer and verifier retain external HA services artifact hashes', /ExternalHaServicesAcceptanceGuardEvidenceFile/u.test(manifestWriter) && /external_ha_services_acceptance_guard/u.test(manifestWriter) && /external_ha_services_acceptance_guard/u.test(manifestVerifier) && /secure-transmission\.external-ha-services-acceptance-guard-result\.v1/u.test(manifestVerifier)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.external-ha-services-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    postgres_requirements: countTrue(contract.postgresRequired),
    identity_pki_requirements: countTrue(contract.identityPkiRequired),
    dns_ntp_requirements: countTrue(contract.dnsNtpRequired),
    kubernetes_network_requirements: countTrue(contract.kubernetesNetworkRequired),
    registry_monitoring_backup_requirements: countTrue(contract.offlineRegistryMonitoringBackupRequired),
    target_matrix_requirements: countTrue(contract.targetMatrixRequired),
    retained_evidence_artifacts: Object.keys(contract.retainedEvidence ?? {}).length,
    unique_retained_evidence_artifacts: new Set(Object.values(contract.retainedEvidence ?? {})).size,
    forbidden_secret_bundle_retained_artifacts: Object.values(contract.retainedEvidence ?? {}).filter(retainedArtifactLooksLikeForbiddenSecretBundle).length,
  },
  checks,
  result,
  proof_boundary:
    'Static local external HA services acceptance evidence. It proves the production package now requires signed live acceptance evidence for HA PostgreSQL, IdP/MFA, CA/CRL/OCSP/HSM, DNS/NTP, Kubernetes API/etcd/CNI, portal/broker and gateway load balancers, offline registry, monitoring/SIEM/WORM, support-bundle handling, backup/restore/rollback/break-glass, dependency fail-closed negative tests, and owner acceptance. It does not replace the commissioned on-prem service failover, restore, packet, routing, or signed owner evidence.',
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
