import { spawnSync } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    outputPath: undefined,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--output') {
      index += 1;
      if (!argv[index]) throw new Error('--output requires a path');
      options.outputPath = resolve(argv[index]);
    } else if (!arg.startsWith('--') && options.outputPath === undefined) {
      options.outputPath = resolve(arg);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  options.outputPath ??= resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `production-dossier-verification-suite-proof-${new Date()
      .toISOString()
      .replaceAll(/[-:]/gu, '')
      .replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

  return options;
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function lineCount(value) {
  return value ? value.split(/\r?\n/u).filter((line) => line.length > 0).length : 0;
}

const options = parseArgs(process.argv.slice(2));
const suiteScript = resolve(root, 'scripts', 'assurance', 'run-production-dossier-verification-suite.ps1');
const suiteTest = resolve(root, 'scripts', 'run-production-dossier-verification-suite.test.mjs');
const localProofPack = resolve(root, 'scripts', 'assurance', 'run-local-proof-pack.ps1');
const localProofPackSummaryVerifier = resolve(root, 'scripts', 'assurance', 'verify-local-proof-pack-summary.ps1');
const manifestWriter = resolve(root, 'scripts', 'assurance', 'write-demo-evidence-manifest.ps1');
const manifestVerifier = resolve(root, 'scripts', 'assurance', 'verify-demo-evidence-manifest.ps1');
const artifactSetAssembler = resolve(root, 'scripts', 'assurance', 'assemble-production-dossier-artifact-set.mjs');
const staticGuardEvidenceVerifier = resolve(root, 'scripts', 'assurance', 'verify-production-dossier-static-guard-evidence.ps1');
const signatureReportSetWriter = resolve(root, 'scripts', 'assurance', 'write-production-dossier-signature-report-set.ps1');
const liveEvidenceReadinessWriter = resolve(root, 'scripts', 'assurance', 'write-production-dossier-live-evidence-readiness.mjs');
const artifactCustodyVerifier = resolve(root, 'scripts', 'assurance', 'verify-production-dossier-artifact-custody.ps1');
const signerPolicyVerifier = resolve(root, 'scripts', 'assurance', 'verify-production-dossier-signer-policy.ps1');
const signatureReportsVerifier = resolve(root, 'scripts', 'assurance', 'verify-production-dossier-signature-reports.ps1');

const [
  suiteSource,
  suiteTestSource,
  localProofPackSummaryVerifierSource,
  artifactSetAssemblerSource,
  staticGuardEvidenceVerifierSource,
  signatureReportSetWriterSource,
  liveEvidenceReadinessWriterSource,
  artifactCustodyVerifierSource,
  signerPolicyVerifierSource,
  signatureReportsVerifierSource,
] = await Promise.all([
  readFile(suiteScript, 'utf8'),
  readFile(suiteTest, 'utf8'),
  readFile(localProofPackSummaryVerifier, 'utf8'),
  readFile(artifactSetAssembler, 'utf8'),
  readFile(staticGuardEvidenceVerifier, 'utf8'),
  readFile(signatureReportSetWriter, 'utf8'),
  readFile(liveEvidenceReadinessWriter, 'utf8'),
  readFile(artifactCustodyVerifier, 'utf8'),
  readFile(signerPolicyVerifier, 'utf8'),
  readFile(signatureReportsVerifier, 'utf8'),
]);

const command = [process.execPath, '--test', suiteTest];
const run = spawnSync(command[0], command.slice(1), {
  cwd: root,
  encoding: 'utf8',
  windowsHide: true,
  maxBuffer: 20 * 1024 * 1024,
});

const semanticSuiteFixtureRequiredStrings = [
  'semanticEvidenceArtifactContent',
  'threeControlPlaneApiFailoverReport',
  'externalPostgresHaRestoreReport',
  'externalHaServicesAcceptanceReport',
  'backupRestoreDrillReport',
  'securityAssuranceKeyCeremonyFailureDrillReport',
  'offlineSupplyChainSignatureSbomReport',
  'siemWormAuditExportReport',
  'threatModelPenetrationTestReport',
  'brokerEdgeMtlsCrlRolloverReport',
  'adminJumpHostDevicePostureReport',
  'loadBalancerSourceIpAndSniReport',
  'gatewayFleetLifecycleFailoverReport',
  'linuxDataplaneCommissioningGuardResult',
  'targetPacketPathBundleVerification',
  'vpnHaTrafficAcceptanceGuardResult',
  'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1',
  'secure-transmission.onprem-dependencies-commissioning-guard-result.v1',
  'secure-transmission.external-ha-services-acceptance-guard-result.v1',
  'secure-transmission.production-identity-pki-acceptance-guard-result.v1',
  'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1',
  'secure-transmission.admin-control-plane-acceptance-guard-result.v1',
  'secure-transmission.external-access-contract-guard-result.v1',
  'secure-transmission.linux-dataplane-commissioning-guard-result.v1',
  'secure-transmission.target-packet-path-evidence-bundle-verification.v1',
  'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1',
  'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1',
  'secure-transmission.windows-client-release-acceptance-guard-result.v1',
  'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1',
  'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1',
  'secure-transmission.windows-client-bypass-acceptance-guard-result.v1',
  'secure-transmission.windows-client-production-promotion-guard-result.v1',
  'secure-transmission.operations-resilience-acceptance-guard-result.v1',
  'secure-transmission.security-assurance-acceptance-guard-result.v1',
  'secure-transmission.offline-supply-chain-acceptance-guard-result.v1',
  'production_stop_conditions_ready',
  'product_requirements_ready',
];

const sourceChecks = [
  check(
    'suite emits production acceptance dossier guard check count and enforces the 60-check production boundary',
    /production_acceptance_dossier_guard_check_count/u.test(suiteSource) &&
      /Production acceptance dossier guard retained fewer than 60 checks/u.test(suiteSource),
  ),
  check(
    'suite emits production acceptance dossier stop-condition coverage counters',
    /production_acceptance_dossier_guard_production_stop_conditions/u.test(suiteSource) &&
      /production_acceptance_dossier_guard_unmapped_stop_conditions/u.test(suiteSource) &&
      /production_acceptance_dossier_guard_duplicate_stop_condition_numbers/u.test(suiteSource) &&
      /production_acceptance_dossier_guard_stop_condition_live_evidence_links/u.test(suiteSource) &&
      /production_acceptance_dossier_guard_stop_condition_static_guard_links/u.test(suiteSource) &&
      /production_acceptance_dossier_guard_stop_condition_invariant_links/u.test(suiteSource) &&
      /production_acceptance_dossier_guard_stop_condition_retained_artifact_links/u.test(suiteSource),
  ),
  check(
    'suite requires production acceptance dossier stop-condition coverage before accepting the dossier guard',
    /Production acceptance dossier guard retained fewer than ten production stop conditions/u.test(suiteSource) &&
      /Production acceptance dossier guard retained unmapped production stop conditions/u.test(suiteSource) &&
      /Production acceptance dossier guard retained duplicate production stop-condition numbers/u.test(suiteSource) &&
      /Production acceptance dossier guard retained too few stop-condition live-evidence links/u.test(suiteSource) &&
      /Production acceptance dossier guard did not retain the stop-condition coverage source check/u.test(suiteSource),
  ),
  check(
    'suite requires proof-pack summary verification to retain production stop-condition evidence before manifest reuse',
    /Proof-pack directory summary verification lacked production acceptance dossier guard stop-condition evidence/u.test(suiteSource) &&
      /Proof-pack directory summary verification did not retain all ten production stop conditions/u.test(suiteSource) &&
      /Proof-pack directory summary verification retained unmapped production stop conditions/u.test(suiteSource),
  ),
  check(
    'suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check',
    /verify-local-proof-pack-summary\.ps1/u.test(suiteSource) &&
      /Assert-NamedCheckPassed/u.test(localProofPackSummaryVerifierSource) &&
      /firewall reserved state rejects unbound retained policy material before acknowledgement/u.test(
        localProofPackSummaryVerifierSource,
      ),
  ),
  check(
    'suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check',
    /verify-local-proof-pack-summary\.ps1/u.test(suiteSource) &&
      /max_concurrent_authorizations_per_gateway/u.test(localProofPackSummaryVerifierSource) &&
      /Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit/u.test(
        localProofPackSummaryVerifierSource,
      ),
  ),
  check(
    'suite runs live-evidence readiness and emits ten stop-condition readiness counters',
    /write-production-dossier-live-evidence-readiness\.mjs/u.test(suiteSource) &&
      /live_evidence_readiness/u.test(suiteSource) &&
      /Production dossier live-evidence readiness did not pass/u.test(suiteSource) &&
      /live_evidence_readiness_live_acceptance_evidence_count/u.test(suiteSource) &&
      /live_evidence_readiness_production_stop_conditions/u.test(suiteSource) &&
      /live_evidence_readiness_production_stop_conditions_ready/u.test(suiteSource) &&
      /live_evidence_readiness_production_stop_conditions_failed/u.test(suiteSource) &&
      /live_evidence_readiness_product_requirements/u.test(suiteSource) &&
      /live_evidence_readiness_product_requirements_ready/u.test(suiteSource) &&
      /live_evidence_readiness_product_requirements_failed/u.test(suiteSource) &&
      /live-evidence readiness with ten production stop-condition counters and eight product-requirement readiness counters/u.test(suiteSource) &&
      /result\.live_evidence_readiness_production_stop_conditions_ready/u.test(suiteTestSource),
  ),
  check(
    'suite emits production promotion preflight check count',
    /production_promotion_preflight_check_count/u.test(suiteSource),
  ),
  check(
    'suite emits production promotion preflight synthetic negative cases',
    /production_promotion_preflight_synthetic_negative_cases/u.test(suiteSource),
  ),
  check(
    'suite requires completed external-access contract, offline lock, evidence manifest, and site workbook with site values',
      /ExternalAccessContractPath/u.test(suiteSource) &&
      /--external-access-contract/u.test(suiteSource) &&
      /OfflineLockPath/u.test(suiteSource) &&
      /--offline-lock/u.test(suiteSource) &&
      /SiteWorkbookPath/u.test(suiteSource) &&
      /--site-workbook/u.test(suiteSource) &&
      /Proof-pack directory requires summary\.json with result: success/u.test(suiteSource) &&
      /secure-transmission\.local-proof-pack\.v1/u.test(suiteSource) &&
      /summary\.json did not report success/u.test(suiteSource) &&
      /SiteValuesPath, ExternalAccessContractPath, OfflineLockPath, EvidenceManifestPath, and SiteWorkbookPath must be supplied together/u.test(suiteSource),
  ),
  check(
    'suite emits retained external-access contract file record',
    /external_access_contract/u.test(suiteSource) && /Get-FileRecord -Path \$externalAccessContractFile/u.test(suiteSource),
  ),
  check(
    'suite emits retained offline artifact lock file record',
    /offline_lock/u.test(suiteSource) && /Get-FileRecord -Path \$offlineLockFile/u.test(suiteSource),
  ),
  check(
    'suite emits retained site workbook file record',
    /site_workbook/u.test(suiteSource) && /Get-FileRecord -Path \$siteWorkbookFile/u.test(suiteSource),
  ),
  check(
    'suite supports artifact-set assembly from operator source directories before custody verification',
    /ArtifactSourceDirectory/u.test(suiteSource) &&
      /assemble-production-dossier-artifact-set\.mjs/u.test(suiteSource) &&
      /artifact_set_assembly_requested/u.test(suiteSource) &&
      /artifact-set-assembly-custody/u.test(suiteSource) &&
      /Production dossier artifact-set assembly copied artifact count mismatch/u.test(suiteSource) &&
      /production dossier verification suite can assemble a pre-signed artifact root before verification/u.test(suiteTestSource),
  ),
  check(
    'suite invokes hardened exact-contract dossier verifiers and retains their source locks',
    /assemble-production-dossier-artifact-set\.mjs/u.test(suiteSource) &&
      /verify-production-dossier-static-guard-evidence\.ps1/u.test(suiteSource) &&
      /write-production-dossier-signature-report-set\.ps1/u.test(suiteSource) &&
      /write-production-dossier-live-evidence-readiness\.mjs/u.test(suiteSource) &&
      /verify-production-dossier-artifact-custody\.ps1/u.test(suiteSource) &&
      /verify-production-dossier-signer-policy\.ps1/u.test(suiteSource) &&
      /verify-production-dossier-signature-reports\.ps1/u.test(suiteSource) &&
      /assertExactProductionDossierArtifactContract/u.test(artifactSetAssemblerSource) &&
      /requiredStaticGuardEvidence/u.test(artifactSetAssemblerSource) &&
      /requiredLiveEvidence/u.test(artifactSetAssemblerSource) &&
      /requiredRetainedProductionDossierArtifacts/u.test(artifactSetAssemblerSource) &&
      /--allow-non-production-source-directories/u.test(artifactSetAssemblerSource) &&
      /commissioned production artifact staging directories/u.test(artifactSetAssemblerSource) &&
      /local-proof-pack-\[\^\/\]\+/u.test(artifactSetAssemblerSource) &&
      /expectedStaticGuardEvidence/u.test(staticGuardEvidenceVerifierSource) &&
      /Assert-ExactPropertyNames/u.test(staticGuardEvidenceVerifierSource) &&
      /keys must exactly match the shared production dossier contract/u.test(staticGuardEvidenceVerifierSource) &&
      /\(\?<!\[a-z0-9\]\)/u.test(staticGuardEvidenceVerifierSource) &&
      /\(\?!\[a-z0-9\]\)/u.test(staticGuardEvidenceVerifierSource) &&
      /expectedLiveAcceptanceEvidence/u.test(signatureReportSetWriterSource) &&
      /Assert-ExactPropertyNames/u.test(signatureReportSetWriterSource) &&
      /keys must exactly match the shared production dossier contract/u.test(signatureReportSetWriterSource) &&
      /signature report writer returned evidenceName mismatch/u.test(signatureReportSetWriterSource) &&
      /signature report writer returned keyId mismatch/u.test(signatureReportSetWriterSource) &&
      /signature report writer returned signatureArtifact mismatch/u.test(signatureReportSetWriterSource) &&
      /\(\?<!\[a-z0-9\]\)/u.test(signatureReportSetWriterSource) &&
      /\(\?!\[a-z0-9\]\)/u.test(signatureReportSetWriterSource) &&
      /exactSharedLiveEvidenceContractCheck/u.test(liveEvidenceReadinessWriterSource) &&
      /keys exactly match the shared production dossier contract/u.test(liveEvidenceReadinessWriterSource) &&
      /addGenerationManifestSignatureReportBindingChecks/u.test(liveEvidenceReadinessWriterSource) &&
      /generation entry detached signature artifact matches signature verification report/u.test(liveEvidenceReadinessWriterSource) &&
      /generation entry keyId matches signature verification report/u.test(liveEvidenceReadinessWriterSource) &&
      /\(\?<!\[a-z0-9\]\)/u.test(liveEvidenceReadinessWriterSource) &&
      /\(\?!\[a-z0-9\]\)/u.test(liveEvidenceReadinessWriterSource) &&
      /expectedStaticGuardEvidence/u.test(artifactCustodyVerifierSource) &&
      /expectedLiveAcceptanceEvidence/u.test(artifactCustodyVerifierSource) &&
      /expectedRetainedProductionDossierArtifacts/u.test(artifactCustodyVerifierSource) &&
      /Assert-ExactStringArray/u.test(artifactCustodyVerifierSource) &&
      /list must exactly match the shared production dossier contract/u.test(artifactCustodyVerifierSource) &&
      /\(\?<!\[a-z0-9\]\)/u.test(artifactCustodyVerifierSource) &&
      /\(\?!\[a-z0-9\]\)/u.test(artifactCustodyVerifierSource) &&
      /expectedLiveAcceptanceEvidence/u.test(signerPolicyVerifierSource) &&
      /signer policy live evidence mapping/u.test(signerPolicyVerifierSource) &&
      /Assert-ExactPropertyNames/u.test(signerPolicyVerifierSource) &&
      /Assert-LiveEvidenceArtifactNameIsJsonReport/u.test(signerPolicyVerifierSource) &&
      /must be a JSON report retaining evidenceArtifacts/u.test(signerPolicyVerifierSource) &&
      /\(\?<!\[a-z0-9\]\)/u.test(signerPolicyVerifierSource) &&
      /\(\?!\[a-z0-9\]\)/u.test(signerPolicyVerifierSource) &&
      /expectedLiveAcceptanceEvidence/u.test(signatureReportsVerifierSource) &&
      /Assert-ExactPropertyNames/u.test(signatureReportsVerifierSource) &&
      /keys must exactly match the shared production dossier contract/u.test(signatureReportsVerifierSource) &&
      /\(\?<!\[a-z0-9\]\)/u.test(signatureReportsVerifierSource) &&
      /\(\?!\[a-z0-9\]\)/u.test(signatureReportsVerifierSource),
  ),
  check(
    'suite fixture source-locks production-shaped semantic live evidence for all production dossier reports',
    semanticSuiteFixtureRequiredStrings.every((expected) => suiteTestSource.includes(expected)),
  ),
  check(
    'suite test exercises optional preflight path',
    /production dossier verification suite summarizes optional production preflight evidence/u.test(suiteTestSource),
  ),
  check(
    'suite test proves optional preflight binds external-access contract',
    /-ExternalAccessContractPath/u.test(suiteTestSource) &&
      /external-access-commissioning\.site\.json/u.test(suiteTestSource) &&
      /result\.external_access_contract\.path/u.test(suiteTestSource),
  ),
  check(
    'suite test proves optional preflight binds offline artifact lock',
    /-OfflineLockPath/u.test(suiteTestSource) &&
      /artifacts\.lock\.tsv/u.test(suiteTestSource) &&
      /result\.offline_lock\.path/u.test(suiteTestSource),
  ),
  check(
    'suite test proves optional preflight binds site workbook',
    /-SiteWorkbookPath/u.test(suiteTestSource) &&
      /site-workbook\.site\.json/u.test(suiteTestSource) &&
      /result\.site_workbook\.path/u.test(suiteTestSource),
  ),
  check(
    'suite test binds manifest kind',
    /secure-transmission\.demo-evidence-manifest\.v1/u.test(suiteTestSource),
  ),
  check(
    'suite test rejects failed proof-pack directory manifests before preflight',
    /rejects failed proof-pack directory evidence manifest inputs/u.test(suiteTestSource) &&
      /did not report success/u.test(suiteTestSource),
  ),
  check('suite test binds manifest artifact count', /artifact_count/u.test(suiteTestSource)),
];

const result = run.status === 0 && sourceChecks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.production-dossier-verification-suite-proof.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: {
    productionDossierVerificationSuite: suiteScript,
    productionDossierVerificationSuiteTest: suiteTest,
    localProofPack,
    localProofPackSummaryVerifier,
    manifestWriter,
    manifestVerifier,
    artifactSetAssembler,
    staticGuardEvidenceVerifier,
    signatureReportSetWriter,
    liveEvidenceReadinessWriter,
    artifactCustodyVerifier,
    signerPolicyVerifier,
    signatureReportsVerifier,
  },
  command,
  test_exit_code: run.status ?? 1,
  stdout_line_count: lineCount(run.stdout),
  stderr_line_count: lineCount(run.stderr),
  source_checks: sourceChecks,
  check_count: sourceChecks.length,
  result,
  proof_boundary:
    'Local fixture-backed proof that the consolidated production dossier verification suite is executable, retains the hardened exact-contract verifier source locks, and retains production acceptance dossier guard stop-condition counters, live-evidence readiness stop-condition counters, live-evidence product-requirement readiness counters, completed external-access contract binding, offline artifact lock binding, site workbook binding, and production promotion preflight counters. It does not replace live on-prem production acceptance evidence or owner signatures.',
  evidence_file: options.outputPath,
};

await mkdir(dirname(options.outputPath), { recursive: true });
await writeFile(options.outputPath, `${JSON.stringify(evidence, null, 2)}\n`);

if (result !== 'pass') {
  if (run.stdout) process.stderr.write(run.stdout);
  if (run.stderr) process.stderr.write(run.stderr);
  console.error(JSON.stringify(evidence, null, 2));
  process.exitCode = 1;
} else {
  console.log(JSON.stringify(evidence));
}
