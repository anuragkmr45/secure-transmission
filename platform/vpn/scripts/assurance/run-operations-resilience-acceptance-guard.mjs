#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'operations-resilience-acceptance.example.json'),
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
  onpremDependenciesContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'onprem-dependencies-commissioning.example.json'),
  securityAssuranceContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'security-assurance-acceptance.example.json'),
  vpnHaContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'vpn-ha-traffic-acceptance.example.json'),
  supportBundle: resolve(root, 'scripts', 'operations', 'support-bundle.sh'),
  operationsGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  fdeManual: resolve(root, 'Docs', 'OPERATIONS.md'),
  handoverChecklist: resolve(root, 'Docs', 'OPERATIONS.md'),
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
    `operations-resilience-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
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

function hasUniqueValues(values) {
  return Array.isArray(values) && new Set(values).size === values.length;
}

function retainedArtifactLooksLikeForbiddenSecretBundle(name) {
  return /(?:^|[-_.])(pfx|privatekey|private-key|password|bundle-password)(?:[-_.]|$)/iu.test(String(name));
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  productionDossierSource,
  onpremDependenciesSource,
  securityAssuranceSource,
  vpnHaSource,
  supportBundle,
  operationsGuide,
  fdeManual,
  handoverChecklist,
  kubernetesReadme,
  endToEndGuide,
  status,
  localProofPack,
  manifestWriter,
  manifestVerifier,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.productionDossier, 'utf8'),
  readFile(files.onpremDependenciesContract, 'utf8'),
  readFile(files.securityAssuranceContract, 'utf8'),
  readFile(files.vpnHaContract, 'utf8'),
  readFile(files.supportBundle, 'utf8'),
  readFile(files.operationsGuide, 'utf8'),
  readFile(files.fdeManual, 'utf8'),
  readFile(files.handoverChecklist, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.localProofPack, 'utf8'),
  readFile(files.manifestWriter, 'utf8'),
  readFile(files.manifestVerifier, 'utf8'),
]);

let contract;
let productionDossier;
let onpremDependencies;
let securityAssurance;
let vpnHa;
try {
  contract = JSON.parse(contractSource);
  productionDossier = JSON.parse(productionDossierSource);
  onpremDependencies = JSON.parse(onpremDependenciesSource);
  securityAssurance = JSON.parse(securityAssuranceSource);
  vpnHa = JSON.parse(vpnHaSource);
} catch (error) {
  throw new Error(`operations resilience acceptance input is not valid JSON: ${error.message}`);
}

const observabilityKeys = [
  'gatewayFirewallApiBrokerHealthDashboards',
  'caDnsIdpDatabaseLoadBalancerHealthDashboards',
  'directBypassDeniedAttemptAlert',
  'auditChainVerificationScheduled',
  'auditChainHeadAnchoredToWormOrSiem',
  'siemExportForAdminGatewayFirewallAndClientEvents',
  'droppedEventAndCollectorBackpressureAlerts',
  'timeSyncCertificateCrlAndOcspExpiryAlerts',
];
const backupRestoreKeys = [
  'postgresHaBackupRestoreRunbookApproved',
  'postgresRestoreToIsolatedTopologyTested',
  'etcdSnapshotRestoreTestedForControlPlane',
  'releaseBundleAndSiteValuesRecoverableFromOfflineMedia',
  'caHsmOrApprovedKeyBackupRecoveryTested',
  'dnsZoneRestoreTested',
  'rpoRtoMeasuredAndAccepted',
  'restoredAuditChainContinuityVerified',
];
const rollbackBreakGlassKeys = [
  'offlineBundleRollbackDrillPassed',
  'helmValuesRollbackDrillPassed',
  'databaseRestoreRollbackDrillPassed',
  'firewallHighWaterNeverRollsBack',
  'retiredSigningAndAckKeysCannotBeReused',
  'breakGlassDualControlTimeBoundedAndLogged',
  'breakGlassAccessRemovedAndRotatedAfterDrill',
  'customerOperationsHandoverSigned',
];
const supportIncidentKeys = [
  'supportBundleEncryptedToApprovedRecipient',
  'supportBundleExcludesSecretsPrivateKeysAndDatabaseRows',
  'supportBundleRedactsAuthorizationCookiePasswordSecretTokenAndPrivateKey',
  'incidentRecordIncludesCorrelationDecisionAuditIds',
  'supportTransferUsesApprovedIncidentChannel',
  'postIncidentReviewAndEvidenceRetentionDefined',
];
const retainedEvidenceKeys = [
  'observabilityDashboardExport',
  'alertRuleExport',
  'siemWormAuditExportReport',
  'auditChainHeadAnchorReport',
  'backupRestoreDrillReport',
  'rpoRtoMeasurementReport',
  'rollbackBreakGlassDrillReport',
  'highWaterRollbackNegativeTest',
  'supportBundleRedactionReport',
  'customerOperationsHandover',
  'signedOperationsAcceptance',
];
const retainedEvidenceArtifacts = {
  observabilityDashboardExport: 'operations-observability-dashboard-export.json',
  alertRuleExport: 'operations-alert-rule-export.json',
  siemWormAuditExportReport: 'siem-worm-audit-export-report.json',
  auditChainHeadAnchorReport: 'audit-chain-head-anchor-report.json',
  backupRestoreDrillReport: 'backup-restore-drill-report.json',
  rpoRtoMeasurementReport: 'rpo-rto-measurement-report.json',
  rollbackBreakGlassDrillReport: 'rollback-break-glass-drill-report.json',
  highWaterRollbackNegativeTest: 'high-water-rollback-negative-test.json',
  supportBundleRedactionReport: 'support-bundle-redaction-report.json',
  customerOperationsHandover: 'customer-operations-handover.pdf',
  signedOperationsAcceptance: 'signed-operations-resilience-acceptance.pdf',
};

const staticGuards = productionDossier.staticGuardEvidenceRequired ?? {};
const liveEvidence = productionDossier.liveAcceptanceEvidenceRequired ?? {};
const retainedDossierArtifacts = productionDossier.retainedProductionDossierArtifacts ?? [];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.operations-resilience-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('observability/audit acceptance retains dashboard, alert, audit-chain, SIEM/WORM, dropped-event, time-sync, certificate, CRL, and OCSP requirements', allTrue(contract.observabilityAuditRequired, observabilityKeys)),
  check('observability/audit keys exactly match the operations resilience contract', recordKeysMatchExactly(contract.observabilityAuditRequired, observabilityKeys)),
  check('backup/restore acceptance retains PostgreSQL, isolated restore, etcd, release media, CA/HSM, DNS, RPO/RTO, and audit continuity requirements', allTrue(contract.backupRestoreRequired, backupRestoreKeys)),
  check('backup/restore keys exactly match the operations resilience contract', recordKeysMatchExactly(contract.backupRestoreRequired, backupRestoreKeys)),
  check('rollback/break-glass acceptance retains offline bundle, Helm values, database restore, high-water, retired key, dual-control, cleanup, and handover requirements', allTrue(contract.rollbackBreakGlassRequired, rollbackBreakGlassKeys)),
  check('rollback/break-glass keys exactly match the operations resilience contract', recordKeysMatchExactly(contract.rollbackBreakGlassRequired, rollbackBreakGlassKeys)),
  check('support/incident acceptance retains encrypted bundle, secret exclusion, redaction, incident identifiers, approved channel, and post-incident retention requirements', allTrue(contract.supportIncidentRequired, supportIncidentKeys)),
  check('support/incident keys exactly match the operations resilience contract', recordKeysMatchExactly(contract.supportIncidentRequired, supportIncidentKeys)),
  check('retained evidence names every dashboard, alert, SIEM/WORM, audit anchor, restore, RPO/RTO, rollback, high-water, support bundle, handover, and signed acceptance artifact exactly once', Object.keys(contract.retainedEvidence ?? {}).length === retainedEvidenceKeys.length && retainedEvidenceKeys.every((key) => contract.retainedEvidence?.[key] === retainedEvidenceArtifacts[key]) && hasUniqueValues(Object.values(contract.retainedEvidence ?? {}))),
  check('retained evidence keys exactly match the operations resilience contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained operations evidence does not name PFX, password, or private-key bundle artifacts', !Object.values(contract.retainedEvidence ?? {}).some(retainedArtifactLooksLikeForbiddenSecretBundle)),
  check('on-prem dependency contract already requires monitoring/audit, support bundle, PostgreSQL restore, DNS/NTP, and network no-bypass evidence', onpremDependencies.monitoringAuditEvidenceRequired?.siemOrWormExportConfigured === true && onpremDependencies.monitoringAuditEvidenceRequired?.supportBundleCollectionTested === true && onpremDependencies.postgresHAEvidenceRequired?.backupRestoreTestWithinChangeWindow === true && onpremDependencies.dnsNtpEvidenceRequired?.certificateAndAuditClockSkewWithinPolicy === true && onpremDependencies.networkNoBypassEvidenceRequired?.protectedVipDirectAccessDeniedFromEveryNonTunnelClass === true),
  check('security assurance contract requires database restore, rollback, break-glass, backup escrow, and monitoring retention acceptance', securityAssurance.failureRollbackDrillsRequired?.databaseRestoreDrillPassed === true && securityAssurance.failureRollbackDrillsRequired?.policyRollbackHighWaterDrillPassed === true && securityAssurance.failureRollbackDrillsRequired?.breakGlassAccessDrillPassed === true && securityAssurance.keyCeremonyAndSecretsRequired?.backupEscrowRestoreAndDestructionTested === true && securityAssurance.riskAndCustomerAcceptanceRequired?.monitoringAndAuditRetentionAccepted === true),
  check('VPN HA contract requires monitoring/audit export for injected failures', vpnHa.acceptanceEvidenceRequired?.monitoringAndAuditEventsExportedForEveryInjectedFailure === true && typeof vpnHa.retainedEvidence?.monitoringAuditExportReport === 'string'),
  check('support bundle script encrypts to age recipient, writes manifest, redacts sensitive headers/fields, and excludes secret/private-key/database material', /SUPPORT_AGE_RECIPIENT/u.test(supportBundle) && /age --recipient/u.test(supportBundle) && /MANIFEST\.sha256/u.test(supportBundle) && /authorization: \*\(bearer\|basic\)/u.test(supportBundle) && /cookie:/iu.test(supportBundle) && /password\|secret\|token\|private_key/u.test(supportBundle) && /excludes secret files, TLS private\s+keys, signing private keys, database rows, and raw environment secrets/u.test(supportBundle)),
  check('operations guide defines daily/weekly/monthly monitoring, restore, rollback, break-glass, and backup requirements', /Daily Operations/u.test(operationsGuide) && /Validate backup restore sample/u.test(operationsGuide) && /Run a documented rollback drill/u.test(operationsGuide) && /break-glass credential escrow/u.test(operationsGuide) && /Backups must be encrypted and tested/u.test(operationsGuide)),
  check('FDE manual requires no secrets in support tickets, external HA backup evidence, isolated restore, RPO/RTO, recovery gates, and SIEM missing-log response', /Never copy secrets, database dumps, private keys, or raw audit data into a normal support ticket/u.test(fdeManual) && /commissioned external(?:-HA)? backup/u.test(fdeManual) && /isolated restore/u.test(fdeManual) && /RPO\/RTO/u.test(fdeManual) && /durable gate files/u.test(fdeManual) && /Audit events or SIEM logs are missing/u.test(fdeManual)),
  check('handover checklist requires backup/restore guide, high-water backup/disable procedure, SIEM/WORM audit-chain anchor, and operational failover tests', /Backup\/restore guide/u.test(handoverChecklist) && /Artifact-consumer high-water state\/backup and disable procedure/u.test(handoverChecklist) && /Audit-chain head exported\/anchored in SIEM or WORM archive/u.test(handoverChecklist) && /VPN failover tested/u.test(handoverChecklist)),
  check('production dossier requires operations resilience static guard and existing live SIEM/backup/security drill reports', typeof staticGuards.operationsResilienceAcceptanceGuard === 'string' && typeof liveEvidence.siemWormAuditExportReport === 'object' && typeof liveEvidence.backupRestoreDrillReport === 'object' && typeof liveEvidence.securityAssuranceKeyCeremonyFailureDrillReport === 'object'),
  check('production dossier retains operations resilience site contract and drill evidence bundle', retainedDossierArtifacts.includes('operations-resilience-acceptance.site.json') && retainedDossierArtifacts.includes('operations-resilience-drill-evidence.tar.zst') && retainedDossierArtifacts.includes('siem-worm-audit-export.tar.zst') && retainedDossierArtifacts.includes('backup-restore-drill-evidence.tar.zst') && retainedDossierArtifacts.includes('rollback-and-break-glass-drill-evidence.tar.zst')),
  check('Kubernetes README documents operations resilience acceptance before production', /operations resilience\s+acceptance/iu.test(kubernetesReadme) && /run-operations-resilience-acceptance-guard\.mjs/u.test(kubernetesReadme) && /SIEM\/WORM/u.test(kubernetesReadme) && /backup\/restore/iu.test(kubernetesReadme)),
  check('end-to-end guide documents operations resilience acceptance and production evidence', /operations resilience acceptance/u.test(endToEndGuide) && /run-operations-resilience-acceptance-guard\.mjs/u.test(endToEndGuide) && /support-bundle redaction/u.test(endToEndGuide)),
  check('status page records operations resilience proof and production blocker boundary', /operations resilience acceptance/iu.test(status) && /operationsResilienceAcceptanceGuard/u.test(status) && /operations resilience proof/iu.test(status)),
  check('local proof pack runs and summarizes operations resilience acceptance before production dossier', /run-operations-resilience-acceptance-guard\.mjs/u.test(localProofPack) && /operations_resilience_acceptance_guard/u.test(localProofPack)),
  check('manifest writer and verifier retain operations resilience artifact hashes', /OperationsResilienceAcceptanceGuardEvidenceFile/u.test(manifestWriter) && /operations_resilience_acceptance_guard/u.test(manifestWriter) && /operations_resilience_acceptance_guard/u.test(manifestVerifier) && /secure-transmission\.operations-resilience-acceptance-guard-result\.v1/u.test(manifestVerifier)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.operations-resilience-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    observability_audit_requirements: countTrue(contract.observabilityAuditRequired),
    backup_restore_requirements: countTrue(contract.backupRestoreRequired),
    rollback_break_glass_requirements: countTrue(contract.rollbackBreakGlassRequired),
    support_incident_requirements: countTrue(contract.supportIncidentRequired),
    retained_evidence_artifacts: Object.keys(contract.retainedEvidence ?? {}).length,
    unique_retained_evidence_artifacts: new Set(Object.values(contract.retainedEvidence ?? {})).size,
    forbidden_secret_bundle_retained_artifacts: Object.values(contract.retainedEvidence ?? {}).filter(retainedArtifactLooksLikeForbiddenSecretBundle).length,
  },
  checks,
  result,
  proof_boundary:
    'Static local operations resilience acceptance evidence. It proves the release package now requires production monitoring dashboards and alerts, SIEM/WORM audit export and audit-chain anchoring, tested backup/restore and RPO/RTO, rollback and break-glass drills, high-water and retired-key rollback protection, encrypted redacted support bundles, incident evidence handling, customer operations handover, and signed operations acceptance. It does not replace live on-prem monitoring, restore, rollback, incident, support-bundle, or signed operations evidence.',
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
