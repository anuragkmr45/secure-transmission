#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-installer-enrollment-acceptance.example.json'),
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
  releaseContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-release-acceptance.example.json'),
  targetContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-target-commissioning.example.json'),
  bypassContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-bypass-acceptance.example.json'),
  productionDossier: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
  clientReadme: resolve(root, 'client', 'windows', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  coreEnrollment: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Core', 'Enrollment', 'DeviceEnrollment.cs'),
  installerManifest: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'WindowsInstallerEvidenceManifest.cs'),
  lifecycleClient: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Enrollment', 'HttpDeviceCertificateLifecycleClient.cs'),
  tpmKeyStore: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Enrollment', 'CngTpmDeviceKeyStore.cs'),
  brokerClient: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Broker', 'TunnelBrokerClient.cs'),
  clientUi: resolve(root, 'client', 'windows-java', 'desktop-ui', 'src', 'main', 'resources', 'com', 'securetransmission', 'client', 'ui', 'MainView.fxml'),
  localProofPack: resolve(root, 'scripts', 'assurance', 'run-local-proof-pack.ps1'),
  manifestWriter: resolve(root, 'scripts', 'assurance', 'write-demo-evidence-manifest.ps1'),
  manifestVerifier: resolve(root, 'scripts', 'assurance', 'verify-demo-evidence-manifest.ps1'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'client',
    'windows',
    'test-evidence',
    `windows-client-installer-enrollment-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function allTrue(record, keys) {
  return keys.every((key) => record?.[key] === true);
}

function exactStringSet(values, expected) {
  return Array.isArray(values) &&
    values.length === expected.length &&
    expected.every((value) => values.includes(value)) &&
    values.every((value) => expected.includes(value));
}

function recordKeysMatchExactly(record, names) {
  return record !== null &&
    typeof record === 'object' &&
    !Array.isArray(record) &&
    exactStringSet(Object.keys(record), names);
}

const forbiddenSecretBundleEvidenceNamePattern =
  /(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|password[-_]?bundle|secret[-_]?material|raw[-_]?key|seed)(?![a-z0-9])/iu;

function retainedEvidenceValues(object) {
  return Object.values(object ?? {}).filter((value) => typeof value === 'string');
}

function countTrue(record) {
  return Object.values(record ?? {}).filter((value) => value === true).length;
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  releaseContractSource,
  targetContractSource,
  bypassContractSource,
  productionDossierSource,
  clientReadme,
  endToEndGuide,
  status,
  coreEnrollment,
  installerManifest,
  lifecycleClient,
  tpmKeyStore,
  brokerClient,
  clientUi,
  localProofPack,
  manifestWriter,
  manifestVerifier,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.releaseContract, 'utf8'),
  readFile(files.targetContract, 'utf8'),
  readFile(files.bypassContract, 'utf8'),
  readFile(files.productionDossier, 'utf8'),
  readFile(files.clientReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.coreEnrollment, 'utf8'),
  readFile(files.installerManifest, 'utf8'),
  readFile(files.lifecycleClient, 'utf8'),
  readFile(files.tpmKeyStore, 'utf8'),
  readFile(files.brokerClient, 'utf8'),
  readFile(files.clientUi, 'utf8'),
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
  throw new Error(`Windows client installer/enrollment acceptance input is not valid JSON: ${error.message}`);
}

const trustAnchorKeys = [
  'signedPerMachineInstallerExecutedElevated',
  'issuerAndBrokerTrustAnchorsInstalledWithoutUserPrompt',
  'trustAnchorsArePublicCertificatesOnly',
  'noPfxPkcs12PrivateKeyOrBundlePasswordDistributed',
  'configurationAclOwnerAndDaclRecorded',
  'configurationRejectsReparsePointsAndAlternateStreams',
  'installerEvidenceManifestValidatedOnTarget',
  'installerLeavesAuditEvidence',
];
const tpmEnrollmentKeys = [
  'microsoftPlatformCryptoProviderUsed',
  'localMachineNonExportableKeyCreated',
  'csrContainsOnlyPublicMaterial',
  'tpmAikOrRaAttestationAcceptedByCaRa',
  'failedEnrollmentDeletesTemporaryKey',
  'issuedLeafInstalledInLocalMachineMy',
  'certificateSelectorBindsExactThumbprintAndCngKey',
  'noCertificatePasswordPromptObserved',
];
const certificateLifecycleKeys = [
  'enrollmentRenewalAndRevocationEndpointsPinned',
  'returnedChainValidatesToInstallerTrustAnchor',
  'clientAuthEkuKeyUsageSanAndCaFalseVerified',
  'renewalUsesCurrentDeviceCertificateMtls',
  'revocationAcceptsOnlyHttp204',
  'revokedCertificateDeniedAtBrokerEdge',
  'crlOrOcspFreshnessRecorded',
  'siemWormLifecycleEventsCorrelated',
];
const packageLifecycleKeys = [
  'msiExecutableDriverAndUpdateManifestSignaturesVerified',
  'publisherCertificateThumbprintsApproved',
  'sbomHashesAndVulnerabilityPolicyAccepted',
  'installUpgradeRepairRollbackAndUninstallExecutedOnTargets',
  'rollbackKeepsWfpFailClosedUntilPreviousPolicyVerified',
  'uninstallRequiresSignedElevatedAdminApproval',
  'uninstallRevokesOrRemovesDeviceCredential',
  'postUninstallNoTunnelOrProtectedAccessRemains',
];
const targetMatrixKeys = [
  'supportedWindowsBuildsCovered',
  'tpmModelsCovered',
  'standardUserAndLocalAdminProfilesCovered',
  'domainJoinedAndWorkgroupModesCovered',
  'rebootSleepResumeAndAdapterChurnCovered',
  'minimumThreeRepresentativeTargetPcsCovered',
];
const retainedEvidenceKeys = [
  'signedInstallerExecutionReport',
  'trustAnchorInstallAndAclReport',
  'noPfxNoPasswordPromptReport',
  'targetInstallerManifestValidationReport',
  'tpmAikRaAttestationAcceptanceReport',
  'nonExportableKeyAndCsrReport',
  'localMachineCertificateInstallReport',
  'certificateEnrollmentRenewalRevocationReport',
  'brokerRevokedCertificateDenialReport',
  'signedUpdateRollbackRepairUninstallReport',
  'sbomHashVulnerabilityAcceptanceReport',
  'targetWindowsMatrixReport',
  'siemWormLifecycleCorrelationReport',
  'signedWindowsClientReleaseApproval',
];
const retainedEvidenceArtifactValues = retainedEvidenceValues(contract.retainedEvidence);
const forbiddenSecretBundleEvidenceArtifacts = retainedEvidenceArtifactValues.filter((artifact) =>
  forbiddenSecretBundleEvidenceNamePattern.test(artifact),
);

const staticGuards = productionDossier.staticGuardEvidenceRequired ?? {};
const liveEvidence = productionDossier.liveAcceptanceEvidenceRequired ?? {};
const retainedDossierArtifacts = productionDossier.retainedProductionDossierArtifacts ?? [];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.windows-client-installer-enrollment-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('installer trust-anchor requirements forbid PFX/password bundles and require prompt-free public trust anchors, ACL evidence, manifest validation, and audit', allTrue(contract.installerTrustAnchorRequired, trustAnchorKeys)),
  check('installer trust-anchor keys exactly match the Windows installer/enrollment contract', recordKeysMatchExactly(contract.installerTrustAnchorRequired, trustAnchorKeys)),
  check('TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key, public CSR, RA attestation, cleanup, exact selector, and no prompt evidence', allTrue(contract.tpmEnrollmentRequired, tpmEnrollmentKeys)),
  check('TPM enrollment keys exactly match the Windows installer/enrollment contract', recordKeysMatchExactly(contract.tpmEnrollmentRequired, tpmEnrollmentKeys)),
  check('certificate lifecycle requirements retain pinned endpoints, returned-chain validation, client-auth profile, mTLS renewal, 204 revocation, broker denial, CRL/OCSP, and SIEM evidence', allTrue(contract.certificateLifecycleRequired, certificateLifecycleKeys)),
  check('certificate lifecycle keys exactly match the Windows installer/enrollment contract', recordKeysMatchExactly(contract.certificateLifecycleRequired, certificateLifecycleKeys)),
  check('package lifecycle requirements retain signatures, publisher allow-list, SBOM/vulnerability, install/update/repair/rollback/uninstall, credential removal, and post-uninstall denial', allTrue(contract.packageLifecycleRequired, packageLifecycleKeys)),
  check('package lifecycle keys exactly match the Windows installer/enrollment contract', recordKeysMatchExactly(contract.packageLifecycleRequired, packageLifecycleKeys)),
  check('target matrix requires Windows builds, TPM models, standard/local-admin users, domain/workgroup, reboot/sleep/adapter churn, and three representative PCs', allTrue(contract.targetMatrixRequired, targetMatrixKeys)),
  check('target matrix keys exactly match the Windows installer/enrollment contract', recordKeysMatchExactly(contract.targetMatrixRequired, targetMatrixKeys)),
  check('retained evidence names every installer, trust-anchor, TPM, certificate lifecycle, package, matrix, SIEM, and signed release artifact', retainedEvidenceKeys.every((key) => typeof contract.retainedEvidence?.[key] === 'string' && contract.retainedEvidence[key].length > 0)),
  check('retained evidence keys exactly match the Windows installer/enrollment contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained Windows installer/enrollment evidence artifact names are unique', new Set(retainedEvidenceArtifactValues).size === retainedEvidenceArtifactValues.length),
  check('retained Windows installer/enrollment evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds', forbiddenSecretBundleEvidenceArtifacts.length === 0),
  check('Windows release contract already forbids PFX/password prompts and requires TPM/RA, lifecycle, signed package, rollback, and uninstall evidence', /noPfxImport/u.test(releaseContractSource) && /noCertificatePasswordPrompt/u.test(releaseContractSource) && /tpmAikAttestationAcceptedByRa/u.test(releaseContractSource) && /deviceCertificateEnrollmentRenewalRevocationTested/u.test(releaseContractSource) && /signedMsi/u.test(releaseContractSource) && /signedElevatedUninstallOnly/u.test(releaseContractSource)),
  check('Windows target commissioning contract already requires non-mutating installer manifest, TPM key, WFP, service, WTS, and executable inventory self-checks', /installer-manifest/u.test(targetContractSource) && /tpm-key-lifecycle/u.test(targetContractSource) && /wfp/u.test(targetContractSource) && /service-context/u.test(targetContractSource) && /wts-session/u.test(targetContractSource) && /executable-inventory/u.test(targetContractSource)),
  check('Windows bypass contract already requires no-PFX enrollment, TPM key proof, certificate revocation, signed installer operations, and customer acceptance', /noPfxNoPasswordEnrollment/u.test(bypassContractSource) && /tpmNonExportableKeyProof/u.test(bypassContractSource) && /clientCertificateRenewRevokeProof/u.test(bypassContractSource) && /signedUpdateRollbackUninstallProof/u.test(bypassContractSource) && /signedCustomerSecurityAcceptance/u.test(bypassContractSource)),
  check('production dossier requires installer/enrollment static guard, live signed installer and TPM/WFP reports, and retained installer/enrollment evidence bundle', typeof staticGuards.windowsClientInstallerEnrollmentAcceptanceGuard === 'string' && typeof liveEvidence.windowsClientSignedInstallerReport === 'object' && typeof liveEvidence.windowsClientTpmWfpBypassReport === 'object' && retainedDossierArtifacts.includes('windows-client-installer-enrollment-acceptance.site.json') && retainedDossierArtifacts.includes('windows-client-installer-enrollment-evidence.tar.zst')),
  check('core enrollment API permits only non-exportable TPM-backed public CSR/attestation enrollment and cleans temporary keys on failed enrollment', /DeviceKeyRequirements/u.test(coreEnrollment) && /Microsoft Platform Crypto Provider/u.test(coreEnrollment) && /!descriptor\.IsMachineKey/u.test(coreEnrollment) && /descriptor\.IsExportable/u.test(coreEnrollment) && /CertificateSigningRequest/u.test(coreEnrollment) && /TpmAttestationEvidence/u.test(coreEnrollment) && /No API in this flow accepts or[\s\S]{0,80}returns a PFX, PKCS#12 object, private-key bytes, or export password/u.test(coreEnrollment) && /await _keyStore\.DeleteAsync\(key, CancellationToken\.None\)/u.test(coreEnrollment)),
  check('installer manifest source enforces signature, protected ACL, rollback fail-closed, signed elevated uninstall, and no partial-failure success', /PackageSignatureRequired/u.test(installerManifest) && /ManifestSignatureRequired/u.test(installerManifest) && /OwnerRestrictedToSystemOrAdministrators/u.test(installerManifest) && /RollbackKeepsFailClosedUntilPreviousPolicyVerified/u.test(installerManifest) && /RequiresElevatedSignedUninstaller/u.test(installerManifest) && /FailsClosedOnPartialFailure/u.test(installerManifest)),
  check('certificate lifecycle client sends only public CSR/attestation material and accepts revocation only as HTTP 204', /csr_der/u.test(lifecycleClient) && /attestation/u.test(lifecycleClient) && /leaf_certificate_der/u.test(lifecycleClient) && /issuer_certificates_der/u.test(lifecycleClient) && /HttpStatusCode\.NoContent/u.test(lifecycleClient) && !/pfx|pkcs12|private_key|password/iu.test(lifecycleClient)),
  check('TPM key store uses non-exportable Microsoft Platform Crypto Provider LocalMachine key material', /Microsoft Platform Crypto Provider/u.test(tpmKeyStore) && /CngExportPolicies\.None/u.test(tpmKeyStore) && /MachineKey/u.test(tpmKeyStore)),
  check('TPM key store validates issued LocalMachine leaf certificate profile before install', /ValidateIssuedLeafForInstallation/u.test(tpmKeyStore) && /X509BasicConstraintsExtension/u.test(tpmKeyStore) && /CertificateAuthority/u.test(tpmKeyStore) && /X509KeyUsageFlags\.DigitalSignature/u.test(tpmKeyStore) && /SubjectAlternativeNames\.Read/u.test(tpmKeyStore) && /urn:secure-transmission:device/u.test(tpmKeyStore) && /CopyWithPrivateKey/u.test(tpmKeyStore)),
  check('broker certificate selector binds LocalMachine certificate, exact thumbprint, CNG key, and non-exportable key policy', /StoreLocation\.LocalMachine/u.test(brokerClient) && /CertificateThumbprintSha256/u.test(brokerClient) && /CngExportPolicies\.None/u.test(brokerClient)),
  check('Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested', /Passwords and authenticator codes are entered only in the system browser/u.test(clientUi) && /never requests a certificate bundle password/u.test(clientUi)),
  check('client README documents no PFX/password, installer trust anchors, TPM enrollment lifecycle, signed package lifecycle, and target evidence blockers', /There is no PFX importer\s+or bundle password/u.test(clientReadme) && /installer-delivered issuer\/CA/u.test(clientReadme) && /target evidence for installer trust-anchor loading/u.test(clientReadme) && /TPM key-attestation evidence/u.test(clientReadme) && /install, upgrade, rollback, repair, and uninstall/u.test(clientReadme)),
  check('end-to-end guide documents no bundle password, no production PFX, TPM/RA attestation, trust-anchor delivery, and signed installer evidence', /There is no bundle password because there is no bundle/u.test(endToEndGuide) && /No PFX files or private keys are distributed to the client/u.test(endToEndGuide) && /RA-signed TPM attestation/u.test(endToEndGuide) && /trust-anchor delivery/u.test(endToEndGuide) && /signed installer\/uninstaller/u.test(endToEndGuide)),
  check('status page records installer/enrollment proof and release blocker boundary', /Windows installer\/enrollment acceptance/u.test(status) && /windowsClientInstallerEnrollmentAcceptanceGuard/u.test(status) && /installer\/enrollment proof/u.test(status) && /signed MSI\/update\/uninstall execution evidence/u.test(status)),
  check('local proof pack runs and summarizes Windows installer/enrollment acceptance before production dossier', /run-windows-client-installer-enrollment-acceptance-guard\.mjs/u.test(localProofPack) && /windows_client_installer_enrollment_acceptance_guard/u.test(localProofPack)),
  check('manifest writer and verifier retain Windows installer/enrollment acceptance artifact hashes', /WindowsClientInstallerEnrollmentAcceptanceGuardEvidenceFile/u.test(manifestWriter) && /windows_client_installer_enrollment_acceptance_guard/u.test(manifestWriter) && /windows_client_installer_enrollment_acceptance_guard/u.test(manifestVerifier) && /secure-transmission\.windows-client-installer-enrollment-acceptance-guard-result\.v1/u.test(manifestVerifier)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    installer_trust_anchor_requirements: countTrue(contract.installerTrustAnchorRequired),
    tpm_enrollment_requirements: countTrue(contract.tpmEnrollmentRequired),
    certificate_lifecycle_requirements: countTrue(contract.certificateLifecycleRequired),
    package_lifecycle_requirements: countTrue(contract.packageLifecycleRequired),
    target_matrix_requirements: countTrue(contract.targetMatrixRequired),
    retained_evidence_artifacts: retainedEvidenceArtifactValues.length,
    unique_retained_evidence_artifacts: new Set(retainedEvidenceArtifactValues).size,
    forbidden_secret_bundle_retained_artifacts: forbiddenSecretBundleEvidenceArtifacts.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local Windows installer/enrollment acceptance evidence. It proves the release package now requires prompt-free public trust-anchor delivery, no PFX/PKCS#12/private-key/bundle-password distribution, target installer manifest validation, TPM/RA-backed non-exportable LocalMachine enrollment, strict certificate lifecycle and revocation behavior, signed install/update/repair/rollback/uninstall execution, target Windows matrix coverage, SIEM/WORM correlation, and signed Windows release approval. It does not replace live target-PC installer execution, real TPM/RA acceptance, signed package validation, or production CA/IdP evidence.',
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
