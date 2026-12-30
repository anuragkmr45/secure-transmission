import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'security-assurance-acceptance.example.json'),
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
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  acceptance: resolve(root, 'Docs', 'OPERATIONS.md'),
  operations: resolve(root, 'Docs', 'OPERATIONS.md'),
  riskRegister: resolve(root, 'Docs', 'OPERATIONS.md'),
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
    `security-assurance-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function countTrue(record) {
  return Object.values(record ?? {}).filter(Boolean).length;
}

function requireTrue(record, names) {
  return names.every((name) => record?.[name] === true);
}

function sameSet(actual, expected) {
  return Array.isArray(actual)
    && actual.length === expected.length
    && expected.every((value) => actual.includes(value));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return record !== null
    && typeof record === 'object'
    && !Array.isArray(record)
    && sameSet(Object.keys(record), expectedKeys);
}

function hasUniqueValues(values) {
  return Array.isArray(values) && new Set(values).size === values.length;
}

function hasExactlyValues(values, expected) {
  return Array.isArray(values)
    && values.length === expected.length
    && hasUniqueValues(values)
    && expected.every((value) => values.includes(value));
}

function retainedArtifactLooksLikeForbiddenSecretMaterial(name) {
  return /(?:^|[-_.])(pfx|privatekey|private-key|password|bundle-password|raw-secret|secret-dump|database-dump|unencrypted-key)(?:[-_.]|$)/iu.test(String(name));
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  productionDossierSource,
  kubernetesReadme,
  endToEndGuide,
  acceptance,
  operations,
  riskRegister,
  status,
  localProofPack,
  manifestWriter,
  manifestVerifier,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.productionDossier, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.acceptance, 'utf8'),
  readFile(files.operations, 'utf8'),
  readFile(files.riskRegister, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.localProofPack, 'utf8'),
  readFile(files.manifestWriter, 'utf8'),
  readFile(files.manifestVerifier, 'utf8'),
]);

let contract;
let productionDossier;
try {
  contract = JSON.parse(contractSource);
  productionDossier = JSON.parse(productionDossierSource);
} catch (error) {
  throw new Error(`security assurance acceptance JSON parse failed: ${error.message}`);
}

const assuranceReviews = [
  'systemThreatModelApproved',
  'vpnGatewayFirewallThreatModelApproved',
  'windowsClientThreatModelApproved',
  'independentCodeReviewComplete',
  'dependencyAndSupplyChainReviewComplete',
  'cryptographicDesignReviewComplete',
  'privacyAndAuditLogReviewComplete',
  'allCriticalHighFindingsResolvedOrExceptionAccepted',
];
const fileKeys = [
  'contract',
  'productionDossier',
  'kubernetesReadme',
  'endToEndGuide',
  'acceptance',
  'operations',
  'riskRegister',
  'status',
  'localProofPack',
  'manifestWriter',
  'manifestVerifier',
];
const topLevelKeys = [
  'kind',
  'site',
  'assuranceReviewsRequired',
  'penetrationTestingRequired',
  'keyCeremonyAndSecretsRequired',
  'failureRollbackDrillsRequired',
  'riskAndCustomerAcceptanceRequired',
  'retainedEvidenceArtifacts',
];
const siteKeys = [
  'siteId',
  'releaseVersion',
  'sourceRevision',
  'acceptanceEvidenceId',
];
const penetrationTests = [
  'externalAttackSurfaceTested',
  'adminPortalAndMfaFlowsTested',
  'clientBypassAndLocalAdminAbuseTested',
  'vpnGatewayFirewallDataPlaneTested',
  'protectedApplicationNoBypassTested',
  'negativeAuthorizationMatrixTested',
  'retestEvidenceAttachedForEveryFinding',
];
const keyCeremonies = [
  'hsmOrApprovedKeyStoreCeremonyRecorded',
  'caSigningKeyCeremonyRecorded',
  'gatewayAndFirewallSigningKeyCeremonyRecorded',
  'breakGlassCredentialCeremonyRecorded',
  'dualControlAndWitnessSignaturesRecorded',
  'backupEscrowRestoreAndDestructionTested',
  'emergencyRevocationAndRotationDrillPassed',
];
const failureRollbackDrills = [
  'gatewayFailureDrillPassed',
  'firewallFailureDrillPassed',
  'controlPlaneFailureDrillPassed',
  'databaseRestoreDrillPassed',
  'crlOcspFailureDrillPassed',
  'offlineBundleRollbackDrillPassed',
  'policyRollbackHighWaterDrillPassed',
  'breakGlassAccessDrillPassed',
];
const riskCustomerAcceptance = [
  'riskRegisterUpdated',
  'allExceptionsHaveOwnerScopeExpiryAndCompensatingControls',
  'residualRiskAcceptedBySecurityAndCustomerOwners',
  'operationsHandoverComplete',
  'monitoringAndAuditRetentionAccepted',
  'customerAcceptanceSigned',
];
const retainedArtifacts = contract.retainedEvidenceArtifacts ?? [];
const retainedEvidenceArtifacts = [
  'system-threat-model.pdf',
  'vpn-gateway-firewall-threat-model.pdf',
  'windows-client-threat-model.pdf',
  'independent-code-review-report.pdf',
  'dependency-supply-chain-review-report.pdf',
  'cryptographic-design-review-report.pdf',
  'privacy-audit-log-review-report.pdf',
  'penetration-test-report.pdf',
  'penetration-test-retest-evidence.pdf',
  'key-ceremony-record.pdf',
  'ca-signing-key-ceremony-record.pdf',
  'gateway-firewall-signing-key-ceremony-record.pdf',
  'break-glass-credential-ceremony-record.pdf',
  'backup-escrow-restore-destruction-report.pdf',
  'emergency-revocation-rotation-drill-report.pdf',
  'failure-rollback-drill-report.pdf',
  'risk-register-exceptions-export.pdf',
  'operations-handover-checklist.pdf',
  'signed-security-assurance-acceptance.pdf',
  'signed-customer-acceptance.pdf',
];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.security-assurance-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('checked file keys exactly match the security-assurance source contract', recordKeysMatchExactly(files, fileKeys)),
  check('contract top-level keys exactly match the security-assurance contract', recordKeysMatchExactly(contract, topLevelKeys)),
  check('site keys exactly match the security-assurance contract', recordKeysMatchExactly(contract.site, siteKeys)),
  check('assurance review keys exactly match the security-assurance contract', recordKeysMatchExactly(contract.assuranceReviewsRequired, assuranceReviews)),
  check('penetration-test keys exactly match the security-assurance contract', recordKeysMatchExactly(contract.penetrationTestingRequired, penetrationTests)),
  check('key-ceremony and secrets keys exactly match the security-assurance contract', recordKeysMatchExactly(contract.keyCeremonyAndSecretsRequired, keyCeremonies)),
  check('failure and rollback drill keys exactly match the security-assurance contract', recordKeysMatchExactly(contract.failureRollbackDrillsRequired, failureRollbackDrills)),
  check('risk and customer acceptance keys exactly match the security-assurance contract', recordKeysMatchExactly(contract.riskAndCustomerAcceptanceRequired, riskCustomerAcceptance)),
  check('all assurance review requirements are retained', requireTrue(contract.assuranceReviewsRequired, assuranceReviews)),
  check('all penetration-test requirements are retained', requireTrue(contract.penetrationTestingRequired, penetrationTests)),
  check('all key-ceremony and secrets requirements are retained', requireTrue(contract.keyCeremonyAndSecretsRequired, keyCeremonies)),
  check('all failure and rollback drill requirements are retained', requireTrue(contract.failureRollbackDrillsRequired, failureRollbackDrills)),
  check('all risk and customer acceptance requirements are retained', requireTrue(contract.riskAndCustomerAcceptanceRequired, riskCustomerAcceptance)),
  check('retained artifacts name every threat model, review, pentest/retest, key ceremony, backup escrow, emergency rotation, failure drill, risk, handover, and signed acceptance artifact exactly once', hasExactlyValues(retainedArtifacts, retainedEvidenceArtifacts)),
  check('retained security-assurance evidence does not name PFX, password, private-key, raw-secret, database-dump, or unencrypted-key artifacts', !retainedArtifacts.some(retainedArtifactLooksLikeForbiddenSecretMaterial)),
  check('production dossier requires entropy/key-rotation and security-assurance static guard evidence', /entropyKeyRotationAcceptanceGuard/u.test(productionDossierSource) && /securityAssuranceAcceptanceGuard/u.test(productionDossierSource)),
  check('production dossier requires signed security assurance live evidence', /securityAssuranceKeyCeremonyFailureDrillReport/u.test(productionDossierSource) && /threatModelPenetrationTestReport/u.test(productionDossierSource)),
  check('production dossier retains entropy and security-assurance artifacts', (productionDossier.retainedProductionDossierArtifacts ?? []).includes('entropy-key-rotation-acceptance.site.json') && (productionDossier.retainedProductionDossierArtifacts ?? []).includes('security-assurance-acceptance.site.json') && (productionDossier.retainedProductionDossierArtifacts ?? []).includes('security-assurance-and-key-ceremony-evidence.tar.zst')),
  check('Kubernetes README documents security assurance gate and signed live evidence', /security assurance\s+acceptance contract/iu.test(kubernetesReadme) && /run-security-assurance-acceptance-guard\.mjs/u.test(kubernetesReadme) && /threat model/iu.test(kubernetesReadme) && /key ceremon/iu.test(kubernetesReadme) && /failure\/rollback/iu.test(kubernetesReadme)),
  check('end-to-end guide documents security assurance gate and signed live evidence', /security assurance\s+acceptance contract/iu.test(endToEndGuide) && /run-security-assurance-acceptance-guard\.mjs/u.test(endToEndGuide) && /penetration/iu.test(endToEndGuide) && /customer acceptance/iu.test(endToEndGuide)),
  check('acceptance guide requires evidence records and exception governance', /Every executed test must record/u.test(acceptance) && /failed or unexecuted production gate may be accepted only through the exception process/u.test(acceptance) && /threat model/iu.test(acceptance) && /penetration/iu.test(acceptance)),
  check('operations guide retains recurring drills and emergency security procedures', /Run HA failover drill/u.test(operations) && /CA private key suspected compromise/u.test(operations) && /break-glass/iu.test(operations) && /rollback/iu.test(operations)),
  check('risk register requires owner, scope, compensating controls, residual risk, expiry, and approvers', /owner/iu.test(riskRegister) && /scope/iu.test(riskRegister) && /compensating control/iu.test(riskRegister) && /residual risk/iu.test(riskRegister) && /expiry/iu.test(riskRegister) && /approver/iu.test(riskRegister)),
  check('proof pack and manifest retain the security assurance guard', /run-security-assurance-acceptance-guard\.mjs/u.test(localProofPack) && /securityAssuranceAcceptanceGuardResult/u.test(manifestWriter) && /security_assurance_acceptance_guard/u.test(manifestVerifier)),
  check('status page keeps final assurance stop condition explicit', /threat modeling, code review, penetration testing,\s+key ceremonies, failure\/rollback drills/u.test(status) && /signed commissioning and\s+customer-acceptance record/u.test(status)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.security-assurance-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    assurance_review_requirements: countTrue(contract.assuranceReviewsRequired),
    penetration_testing_requirements: countTrue(contract.penetrationTestingRequired),
    key_ceremony_secret_requirements: countTrue(contract.keyCeremonyAndSecretsRequired),
    failure_rollback_drill_requirements: countTrue(contract.failureRollbackDrillsRequired),
    risk_customer_acceptance_requirements: countTrue(contract.riskAndCustomerAcceptanceRequired),
    retained_evidence_artifacts: retainedArtifacts.length,
    unique_retained_evidence_artifacts: new Set(retainedArtifacts).size,
    forbidden_secret_material_retained_artifacts: retainedArtifacts.filter(retainedArtifactLooksLikeForbiddenSecretMaterial).length,
  },
  checks,
  result,
  proof_boundary:
    'Static local security-assurance acceptance evidence. It proves the release package requires signed threat models, independent reviews, penetration testing and retest evidence, key ceremonies, break-glass/rollback/failure drills, risk exception governance, operations handover, and customer acceptance before production. It does not replace the independent assessments or signed live records themselves.',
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
