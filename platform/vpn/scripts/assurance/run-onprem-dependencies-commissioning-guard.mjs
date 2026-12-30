#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'onprem-dependencies-commissioning.example.json'),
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
  siteValuesExample: resolve(root, 'deploy', 'kubernetes', 'site-values.example.yaml'),
  chartValues: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.yaml'),
  chartSchema: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.schema.json'),
  chartHelpers: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', '_helpers.tpl'),
  rootReadme: resolve(root, 'README.md'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  acceptance: resolve(root, 'Docs', 'OPERATIONS.md'),
  operations: resolve(root, 'Docs', 'OPERATIONS.md'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `onprem-dependencies-commissioning-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function requireTrueObject(object, keys) {
  return keys.every((key) => object?.[key] === true);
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

function countTrue(object) {
  return Object.values(object ?? {}).filter(Boolean).length;
}

function hasUniqueValues(values) {
  return Array.isArray(values) && new Set(values).size === values.length;
}

function retainedArtifactLooksLikeForbiddenSecretMaterial(name) {
  return /(?:^|[-_.])(pfx|privatekey|private-key|password|bundle-password|raw-secret|secret-dump|database-dump|ca-private-key|idp-secret|registry-credential)(?:[-_.]|$)/iu.test(String(name));
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  siteValuesExample,
  chartValues,
  chartSchema,
  chartHelpers,
  rootReadme,
  kubernetesReadme,
  endToEndGuide,
  acceptance,
  operations,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.siteValuesExample, 'utf8'),
  readFile(files.chartValues, 'utf8'),
  readFile(files.chartSchema, 'utf8'),
  readFile(files.chartHelpers, 'utf8'),
  readFile(files.rootReadme, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.acceptance, 'utf8'),
  readFile(files.operations, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`on-prem dependency commissioning contract is not valid JSON: ${error.message}`);
}

const prerequisiteKeys = [
  'externalApiLoadBalancerReady',
  'cniNetworkPolicyEnforcementValidated',
  'postgresHAReady',
  'caHAReady',
  'idpMfaHAReady',
  'dnsNtpHAReady',
  'offlineRegistryReady',
  'noBypassRoutingValidated',
];
const retainedEvidenceKeys = [
  'postgresFailoverReport',
  'postgresRestoreReport',
  'caCeremonyRecord',
  'crlRolloutReport',
  'idpMfaAcceptanceReport',
  'dnsNtpAcceptanceReport',
  'offlineBundleVerificationReport',
  'siemExportReport',
  'networkNoBypassReport',
  'signedApprovalRecord',
];
const retainedEvidenceArtifacts = {
  postgresFailoverReport: 'postgres-ha-failover-report.json',
  postgresRestoreReport: 'postgres-ha-restore-report.json',
  caCeremonyRecord: 'ca-revocation-ceremony-record.pdf',
  crlRolloutReport: 'crl-rollout-monitoring-report.json',
  idpMfaAcceptanceReport: 'idp-mfa-acceptance-report.json',
  dnsNtpAcceptanceReport: 'dns-ntp-acceptance-report.json',
  offlineBundleVerificationReport: 'offline-bundle-verification-report.json',
  siemExportReport: 'siem-worm-export-report.json',
  networkNoBypassReport: 'network-no-bypass-report.json',
  signedApprovalRecord: 'signed-onprem-dependencies-approval.pdf',
};

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.onprem-dependencies-commissioning.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('contract requires every chart site prerequisite', requireTrueObject(contract.sitePrerequisites, prerequisiteKeys)),
  check('site prerequisite keys exactly match the on-prem dependency contract', recordKeysMatchExactly(contract.sitePrerequisites, prerequisiteKeys)),
  check('PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO/RTO', requireTrueObject(contract.postgresHAEvidenceRequired, ['threeOrMoreFailureDomainDesignOrApprovedTwoNodeException', 'tlsVerifyCaWithPinnedCaBundle', 'migration001Through015Applied', 'failoverRunbookRetained', 'backupRestoreTestWithinChangeWindow', 'poolCapacityForThreeApiReplicas', 'rpoRtoApproved'])),
  check('PostgreSQL HA evidence keys exactly match the on-prem dependency contract', recordKeysMatchExactly(contract.postgresHAEvidenceRequired, ['threeOrMoreFailureDomainDesignOrApprovedTwoNodeException', 'tlsVerifyCaWithPinnedCaBundle', 'migration001Through015Applied', 'failoverRunbookRetained', 'backupRestoreTestWithinChangeWindow', 'poolCapacityForThreeApiReplicas', 'rpoRtoApproved'])),
  check('CA/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL, monitoring, key protection, and compromise runbook', requireTrueObject(contract.caRevocationEvidenceRequired, ['offlineRootCeremonyRecordRetained', 'issuingCaHAOrApprovedManualFailover', 'deviceCaMaterialCommissionedForLifecycleRoutes', 'crlPublicationAndRolloutTested', 'ocspOrCrlMonitoringConfigured', 'privateKeysInHsmOrApprovedOfflineProtection', 'keyCompromiseRunbookApproved'])),
  check('CA/revocation evidence keys exactly match the on-prem dependency contract', recordKeysMatchExactly(contract.caRevocationEvidenceRequired, ['offlineRootCeremonyRecordRetained', 'issuingCaHAOrApprovedManualFailover', 'deviceCaMaterialCommissionedForLifecycleRoutes', 'crlPublicationAndRolloutTested', 'ocspOrCrlMonitoringConfigured', 'privateKeysInHsmOrApprovedOfflineProtection', 'keyCompromiseRunbookApproved'])),
  check('IdP/MFA evidence covers production IdP, token contract, MFA freshness, admin MFA, mappings, fail-closed, and break-glass', requireTrueObject(contract.idpMfaEvidenceRequired, ['productionIdpNotDemoPasswordStore', 'oidcOrLdapIssuerAndAudienceContractApproved', 'mfaFreshnessPolicyConfigured', 'adminMfaRequiredForPrivilegedRoutes', 'userGroupMappingOwnerNamed', 'idpFailureModeFailsClosed', 'breakGlassProcedureApprovedAndAudited'])),
  check('IdP/MFA evidence keys exactly match the on-prem dependency contract', recordKeysMatchExactly(contract.idpMfaEvidenceRequired, ['productionIdpNotDemoPasswordStore', 'oidcOrLdapIssuerAndAudienceContractApproved', 'mfaFreshnessPolicyConfigured', 'adminMfaRequiredForPrivilegedRoutes', 'userGroupMappingOwnerNamed', 'idpFailureModeFailsClosed', 'breakGlassProcedureApprovedAndAudited'])),
  check('DNS/NTP evidence covers redundancy, controlled VIP names, AXFR/recursion denial, NTP redundancy, and clock skew', requireTrueObject(contract.dnsNtpEvidenceRequired, ['twoAuthoritativeDnsServers', 'twoResolverEndpoints', 'applicationNamesResolveOnlyToControlledVips', 'unauthorizedAxfrDenied', 'externalRecursionDenied', 'twoApprovedNtpSources', 'certificateAndAuditClockSkewWithinPolicy'])),
  check('DNS/NTP evidence keys exactly match the on-prem dependency contract', recordKeysMatchExactly(contract.dnsNtpEvidenceRequired, ['twoAuthoritativeDnsServers', 'twoResolverEndpoints', 'applicationNamesResolveOnlyToControlledVips', 'unauthorizedAxfrDenied', 'externalRecursionDenied', 'twoApprovedNtpSources', 'certificateAndAuditClockSkewWithinPolicy'])),
  check('offline registry evidence covers image digests, tool pins, bundle verification, chain of custody, no Internet pulls, and SBOM review', requireTrueObject(contract.offlineRegistryEvidenceRequired, ['allImagesPinnedByDigest', 'helmAndKubernetesToolVersionsPinned', 'offlineBundleChecksumVerified', 'importMediaChainOfCustodyRetained', 'productionNodesDoNotPullFromInternet', 'sbomAndVulnerabilityExceptionReviewRetained'])),
  check('offline registry evidence keys exactly match the on-prem dependency contract', recordKeysMatchExactly(contract.offlineRegistryEvidenceRequired, ['allImagesPinnedByDigest', 'helmAndKubernetesToolVersionsPinned', 'offlineBundleChecksumVerified', 'importMediaChainOfCustodyRetained', 'productionNodesDoNotPullFromInternet', 'sbomAndVulnerabilityExceptionReviewRetained'])),
  check('monitoring/audit evidence covers SIEM/WORM, gateway/firewall logs, dependency health, time/cert alerts, retention, and support bundles', requireTrueObject(contract.monitoringAuditEvidenceRequired, ['siemOrWormExportConfigured', 'gatewayFirewallAuditEventsShipped', 'caDnsIdpDatabaseAndKubernetesHealthMonitored', 'timeSyncAndCertificateExpiryAlertsConfigured', 'retentionMeetsApprovedPolicy', 'supportBundleCollectionTested'])),
  check('monitoring/audit evidence keys exactly match the on-prem dependency contract', recordKeysMatchExactly(contract.monitoringAuditEvidenceRequired, ['siemOrWormExportConfigured', 'gatewayFirewallAuditEventsShipped', 'caDnsIdpDatabaseAndKubernetesHealthMonitored', 'timeSyncAndCertificateExpiryAlertsConfigured', 'retentionMeetsApprovedPolicy', 'supportBundleCollectionTested'])),
  check('network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints, VIP/backend denies, ACLs, and CNI default deny', requireTrueObject(contract.networkNoBypassEvidenceRequired, ['externalApiLoadBalancerHasThreeControlPlaneBackends', 'portalBrokerTlsPassthroughPreservesClientCertificateValidation', 'fourPerGatewayUdpEndpointsAcrossThreeZones', 'protectedVipDirectAccessDeniedFromEveryNonTunnelClass', 'backendDirectAccessDeniedFromEveryNonGatewayPath', 'physicalOrUpstreamAclEvidenceRetained', 'cniNetworkPolicyDefaultDenyValidated'])),
  check('network no-bypass evidence keys exactly match the on-prem dependency contract', recordKeysMatchExactly(contract.networkNoBypassEvidenceRequired, ['externalApiLoadBalancerHasThreeControlPlaneBackends', 'portalBrokerTlsPassthroughPreservesClientCertificateValidation', 'fourPerGatewayUdpEndpointsAcrossThreeZones', 'protectedVipDirectAccessDeniedFromEveryNonTunnelClass', 'backendDirectAccessDeniedFromEveryNonGatewayPath', 'physicalOrUpstreamAclEvidenceRetained', 'cniNetworkPolicyDefaultDenyValidated'])),
  check('retained evidence names every PostgreSQL, CA/CRL, IdP/MFA, DNS/NTP, offline bundle, SIEM/WORM, no-bypass, and signed approval artifact exactly once', Object.keys(contract.retainedEvidence ?? {}).length === retainedEvidenceKeys.length && retainedEvidenceKeys.every((key) => contract.retainedEvidence?.[key] === retainedEvidenceArtifacts[key]) && hasUniqueValues(Object.values(contract.retainedEvidence ?? {}))),
  check('retained evidence keys exactly match the on-prem dependency contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained on-prem dependency evidence does not name PFX, password, private-key, raw-secret, database-dump, CA private-key, IdP secret, or registry credential artifacts', !Object.values(contract.retainedEvidence ?? {}).some(retainedArtifactLooksLikeForbiddenSecretMaterial)),
  check('site-values example lists all prerequisites as evidence-backed booleans', prerequisiteKeys.every((key) => new RegExp(`^  ${key}: false$`, 'mu').test(siteValuesExample)) && /Set true only after attaching the named commissioning evidence/u.test(siteValuesExample)),
  check('chart values lists all prerequisites', prerequisiteKeys.every((key) => new RegExp(`^  ${key}: false$`, 'mu').test(chartValues))),
  check('schema requires all prerequisite keys', prerequisiteKeys.every((key) => chartSchema.includes(`"${key}"`))),
  check('chart helper fails render on any unmet prerequisite', /range \$name, \$ready := \.Values\.sitePrerequisites/u.test(chartHelpers) && /site prerequisite %s must be independently completed and acknowledged/u.test(chartHelpers)),
  check('root README states production requires HA PostgreSQL, DNS, CA, gateway, proxy, firewall, logging, and backup services', /production requires separate failure domains plus HA PostgreSQL, DNS,\s+CA\/revocation, gateway, proxy, firewall, logging, and backup services/u.test(rootReadme)),
  check('Kubernetes README says production nodes must not download during install', /Never let a production node improvise versions or download during install/u.test(kubernetesReadme)),
  check('Kubernetes README requires completing site prerequisite evidence before production values', /sitePrerequisites[\s\S]*named commissioning evidence is attached/u.test(kubernetesReadme) && /Set true only after attaching/u.test(siteValuesExample)),
  check('end-to-end guide requires proof pack after LAN acceptance, packet-path, and capacity proofs', /proof pack after the LAN acceptance collector, packet-path, and capacity proofs/u.test(endToEndGuide)),
  check('end-to-end guide keeps production boundary for HA database, CA, IdP, DNS, load-balancer, strongSwan/IPsec, and no-bypass evidence', /HA database\/CA\/IdP\/DNS/u.test(endToEndGuide) && /physical no-bypass/u.test(endToEndGuide)),
  check('acceptance doc requires DNS and HA acceptance', /## DNS Acceptance/u.test(acceptance) && /## HA Acceptance/u.test(acceptance)),
  check('operations doc monitors DNS, CA, database, SIEM, and certificate expiry', /DNS service health/u.test(operations) && /CA\/OCSP\/CRL health/u.test(operations) && /certificate expirations/u.test(operations) && /SIEM/u.test(operations)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.onprem-dependencies-commissioning-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    site_prerequisites: prerequisiteKeys.length,
    postgres_ha_evidence_requirements: countTrue(contract.postgresHAEvidenceRequired),
    ca_revocation_evidence_requirements: countTrue(contract.caRevocationEvidenceRequired),
    idp_mfa_evidence_requirements: countTrue(contract.idpMfaEvidenceRequired),
    dns_ntp_evidence_requirements: countTrue(contract.dnsNtpEvidenceRequired),
    offline_registry_evidence_requirements: countTrue(contract.offlineRegistryEvidenceRequired),
    monitoring_audit_evidence_requirements: countTrue(contract.monitoringAuditEvidenceRequired),
    network_no_bypass_evidence_requirements: countTrue(contract.networkNoBypassEvidenceRequired),
    retained_evidence_artifacts: Object.keys(contract.retainedEvidence ?? {}).length,
    unique_retained_evidence_artifacts: new Set(Object.values(contract.retainedEvidence ?? {})).size,
    forbidden_secret_material_retained_artifacts: Object.values(contract.retainedEvidence ?? {}).filter(retainedArtifactLooksLikeForbiddenSecretMaterial).length,
  },
  checks,
  result,
  proof_boundary:
    'Static local on-prem dependency commissioning evidence. It proves the shipped contract, chart values/schema/helper, and runbooks retain production prerequisite evidence requirements for HA PostgreSQL including migrations through 015, CA/revocation, IdP/MFA, DNS/NTP, offline registry, monitoring/audit, and network no-bypass dependencies. It does not replace commissioned service failover, restore, HSM/CA ceremonies, IdP acceptance, DNS/NTP packet tests, offline media chain-of-custody, SIEM/WORM retention, or physical network evidence.',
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
