#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-production-promotion.example.json'),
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
  installerContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-installer-enrollment-acceptance.example.json'),
  appGuardDnsContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-app-guard-dns-acceptance.example.json'),
  bypassContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-bypass-acceptance.example.json'),
  clientReadme: resolve(root, 'client', 'windows', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  strongSwanArchitecture: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  pqcArchitecture: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  coreEnrollment: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Core', 'Enrollment', 'DeviceEnrollment.cs'),
  clientServiceConfiguration: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'ClientServiceConfiguration.cs'),
  installerManifest: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'WindowsInstallerEvidenceManifest.cs'),
  lifecycleClient: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Enrollment', 'HttpDeviceCertificateLifecycleClient.cs'),
  tpmKeyStore: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Enrollment', 'CngTpmDeviceKeyStore.cs'),
  brokerClient: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Broker', 'TunnelBrokerClient.cs'),
  tunnelCoordinator: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Core', 'Tunnel', 'TunnelCoordinator.cs'),
  tunnelCoordinatorTests: resolve(root, 'client', 'windows', 'tests', 'SecureTransmission.Client.Tests', 'TunnelCoordinatorTests.cs'),
  wfpKillSwitch: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Firewall', 'WindowsFilteringPlatformKillSwitch.cs'),
  wfpKillSwitchTests: resolve(root, 'client', 'windows', 'tests', 'SecureTransmission.Client.Tests', 'WindowsFilteringPlatformKillSwitchTests.cs'),
  productionDossier: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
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
    `windows-client-production-promotion-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function allTrue(object, keys) {
  return keys.every((key) => object?.[key] === true);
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

function retainedEvidenceValues(array) {
  return Array.isArray(array) ? array.filter((value) => typeof value === 'string') : [];
}

function countTrue(object) {
  return Object.values(object ?? {}).filter((value) => value === true).length;
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  releaseContractSource,
  installerContractSource,
  appGuardDnsContractSource,
  bypassContractSource,
  clientReadme,
  endToEndGuide,
  strongSwanArchitecture,
  pqcArchitecture,
  status,
  coreEnrollment,
  clientServiceConfiguration,
  installerManifest,
  lifecycleClient,
  tpmKeyStore,
  brokerClient,
  tunnelCoordinator,
  tunnelCoordinatorTests,
  wfpKillSwitch,
  wfpKillSwitchTests,
  productionDossierSource,
  localProofPack,
  manifestWriter,
  manifestVerifier,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.releaseContract, 'utf8'),
  readFile(files.installerContract, 'utf8'),
  readFile(files.appGuardDnsContract, 'utf8'),
  readFile(files.bypassContract, 'utf8'),
  readFile(files.clientReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.strongSwanArchitecture, 'utf8'),
  readFile(files.pqcArchitecture, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.coreEnrollment, 'utf8'),
  readFile(files.clientServiceConfiguration, 'utf8'),
  readFile(files.installerManifest, 'utf8'),
  readFile(files.lifecycleClient, 'utf8'),
  readFile(files.tpmKeyStore, 'utf8'),
  readFile(files.brokerClient, 'utf8'),
  readFile(files.tunnelCoordinator, 'utf8'),
  readFile(files.tunnelCoordinatorTests, 'utf8'),
  readFile(files.wfpKillSwitch, 'utf8'),
  readFile(files.wfpKillSwitchTests, 'utf8'),
  readFile(files.productionDossier, 'utf8'),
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
  throw new Error(`Windows client production promotion input is not valid JSON: ${error.message}`);
}

const identityKeys = [
  'authoritativeIdpMfaAccepted',
  'oidcClaimsContractSigned',
  'mfaFreshnessAndReauthTested',
  'tpmRaAttestationAcceptedByCa',
  'csrOnlyNoPfxNoPasswordDistributionProven',
  'nonExportableLocalMachineCertificateIssued',
  'renewalRevocationMtlsProofTested',
  'crlOcspBrokerRevocationDenialTested',
];
const tunnelKeys = [
  'ikev2IpsecDriverApproved',
  'classicalOrHybridIkeProfileNegotiated',
  'ipsecXfrmPacketPathCapturedOnTargetHardware',
  'nonIpsecTunnelFallbackRejectedInProduction',
  'gatewayEndpointAndCertificateBindingProven',
  'timerRekeyAndReconnectStormTested',
  'nodeLossFailoverWithoutBypassTested',
  'throughputLatencyLossMeasuredForTargetUsers',
];
const wfpDnsKeys = [
  'earlyBootAndBfeDownFailClosedTested',
  'persistentWfpBeforeTunnelReadinessProven',
  'exactAppIdPermitsAndAllProcessBlocksCaptured',
  'protectedDaclRepairAndReadbackCaptured',
  'retainedNativeWfpOperationFaultInjectionCaptured',
  'bootstrapDnsToProtectedDnsAtomicTransitionCaptured',
  'ipv4Ipv6DnsDohDotDoqQuicLeaksDenied',
  'routeAdapterSleepResumeProcessKillTamperDenied',
  'localAdminAndHostileDriverBypassAssessmentAccepted',
];
const packageKeys = [
  'signedMsiAndExecutableInventoryApproved',
  'authenticodePublisherThumbprintsApproved',
  'installerTrustAnchorDeliveryPromptFree',
  'signedUpdateRepairRollbackFailClosedTested',
  'elevatedUninstallRemovesAccessAndLeavesNoSecrets',
  'postUninstallAccessDeniedProven',
  'supportBundleRedactionApproved',
  'siemWormLifecycleCorrelationAccepted',
];
const operatorKeys = [
  'windowsClientOwnerSigned',
  'securityOwnerSigned',
  'networkOwnerSigned',
  'identityPkiOwnerSigned',
  'operationsOwnerSigned',
  'customerOwnerSigned',
];
const retainedEvidenceArtifacts = [
  'windows-client-production-promotion.site.json',
  'signed-msi-and-driver-evidence.tar.zst',
  'windows-target-ikev2-ipsec-packet-path.tar.zst',
  'windows-tpm-ra-enrollment-evidence.tar.zst',
  'windows-wfp-dns-no-bypass-evidence.tar.zst',
  'windows-wfp-retained-native-operation-evidence.tar.zst',
  'windows-client-app-guard-dns-evidence.tar.zst',
  'windows-hardware-bypass-evidence.tar.zst',
  'windows-idp-mfa-claim-evidence.tar.zst',
  'windows-crl-ocsp-revocation-evidence.tar.zst',
  'windows-package-lifecycle-evidence.tar.zst',
  'windows-siem-worm-lifecycle-evidence.tar.zst',
  'windows-operator-signed-acceptance.pdf',
];
const retainedEvidenceArtifactValues = retainedEvidenceValues(contract.retainedEvidenceArtifacts);
const forbiddenSecretBundleEvidenceArtifacts = retainedEvidenceArtifactValues.filter((artifact) =>
  forbiddenSecretBundleEvidenceNamePattern.test(artifact),
);
const secretAcceptingSchemaFieldPattern =
  /\b(?:string|Uri|bool|int|IReadOnlyList<string>|PinnedTlsConfiguration|X509RevocationMode)\s+\w*(?:Pfx|Pkcs12|PrivateKey|Password|Passphrase|ClientBundle|CertificateBundle|SecretBundle|RawKey|DummySeed|QrngSeed)\w*\s*[,)]/u;
const forbiddenCertificateImportApiPattern =
  /\b(?:X509CertificateLoader\.LoadPkcs12|X509CertificateLoader\.LoadPkcs12FromFile|X509Certificate2Collection\.Import|X509KeyStorageFlags\.(?:Exportable|EphemeralKeySet|MachineKeySet|PersistKeySet|UserKeySet)|SecureString)\b|new\s+X509Certificate2\s*\([^)]*(?:pfx|pkcs12|password)/iu;

function forbiddenCertificateImportApiHits(sourceMap) {
  const hits = [];
  for (const [name, source] of Object.entries(sourceMap)) {
    const lines = source.split(/\r?\n/u);
    for (let index = 0; index < lines.length; index += 1) {
      if (forbiddenCertificateImportApiPattern.test(lines[index])) {
        hits.push({ file: name, line: index + 1, text: lines[index].trim() });
      }
    }
  }
  return hits;
}

const forbiddenCertificateImportHits = forbiddenCertificateImportApiHits({
  coreEnrollment,
  clientServiceConfiguration,
  installerManifest,
  lifecycleClient,
  tpmKeyStore,
  brokerClient,
});

const staticGuards = productionDossier.staticGuardEvidenceRequired ?? {};
const liveEvidence = productionDossier.liveAcceptanceEvidenceRequired ?? {};
const retainedDossierArtifacts = productionDossier.retainedProductionDossierArtifacts ?? [];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.windows-client-production-promotion.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('identity and enrollment promotion requires IdP/MFA, signed claims, TPM RA, no PFX/password distribution, non-exportable key, renewal/revocation, and CRL/OCSP denial evidence', allTrue(contract.identityAndEnrollmentRequired, identityKeys)),
  check('identity and enrollment promotion keys exactly match the Windows client production contract', recordKeysMatchExactly(contract.identityAndEnrollmentRequired, identityKeys)),
  check('tunnel and IPsec promotion requires approved IKEv2/IPsec, negotiated IKE profile, target packet path, no non-IPsec fallback, gateway binding, rekey, failover, and capacity evidence', allTrue(contract.tunnelAndIpsecRequired, tunnelKeys)),
  check('tunnel and IPsec promotion keys exactly match the Windows client production contract', recordKeysMatchExactly(contract.tunnelAndIpsecRequired, tunnelKeys)),
  check('WFP, DNS, and no-bypass promotion requires early boot fail-closed, persistent WFP, exact app permits, DACL readback, retained native-operation fault injection, protected DNS transition, leak denial, tamper denial, and local-admin/driver assessment evidence', allTrue(contract.wfpDnsNoBypassRequired, wfpDnsKeys)),
  check('WFP, DNS, and no-bypass promotion keys exactly match the Windows client production contract', recordKeysMatchExactly(contract.wfpDnsNoBypassRequired, wfpDnsKeys)),
  check('package lifecycle promotion requires signed package inventory, publisher thumbprints, prompt-free trust anchors, signed update/repair/rollback/uninstall, post-uninstall denial, support redaction, and SIEM/WORM evidence', allTrue(contract.packageLifecycleRequired, packageKeys)),
  check('package lifecycle promotion keys exactly match the Windows client production contract', recordKeysMatchExactly(contract.packageLifecycleRequired, packageKeys)),
  check('operator acceptance requires Windows client, security, network, identity/PKI, operations, and customer owner signoff', allTrue(contract.operatorAcceptanceRequired, operatorKeys)),
  check('operator acceptance keys exactly match the Windows client production contract', recordKeysMatchExactly(contract.operatorAcceptanceRequired, operatorKeys)),
  check('retained evidence names production handoff, signed MSI, IPsec, TPM RA, WFP/DNS, retained WFP native-operation fault injection, app guard, hardware bypass, IdP/MFA, CRL/OCSP, package lifecycle, SIEM/WORM, and operator acceptance artifacts', retainedEvidenceArtifacts.every((artifact) => contract.retainedEvidenceArtifacts?.includes(artifact))),
  check('retained evidence artifacts exactly match the Windows client production contract', exactStringSet(retainedEvidenceArtifactValues, retainedEvidenceArtifacts)),
  check('retained Windows production-promotion evidence artifact names are unique', new Set(retainedEvidenceArtifactValues).size === retainedEvidenceArtifactValues.length),
  check('retained Windows production-promotion evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds', forbiddenSecretBundleEvidenceArtifacts.length === 0),
  check('release contract is a required source for no-PFX, WFP, IKEv2/IPsec, OIDC/MFA, and revocation acceptance', /noPfxImport/u.test(releaseContractSource) && /noCertificatePasswordPrompt/u.test(releaseContractSource) && /reviewedIkev2IpsecAdapter/u.test(releaseContractSource) && /productionOidcMfaClaimContractAccepted/u.test(releaseContractSource) && /revocationTerminatesSession/u.test(releaseContractSource)),
  check('installer enrollment contract is a required source for prompt-free certificate enrollment and signed lifecycle evidence', /noPfxPkcs12PrivateKeyOrBundlePasswordDistributed/u.test(installerContractSource) && /localMachineNonExportableKeyCreated/u.test(installerContractSource) && /msiExecutableDriverAndUpdateManifestSignaturesVerified/u.test(installerContractSource) && /rollbackKeepsWfpFailClosedUntilPreviousPolicyVerified/u.test(installerContractSource)),
  check('app guard DNS contract is a required source for protected DNS and exact app/process access control evidence', /protectedDnsEnabledOnlyAfterTunnelAndGatewayProof/u.test(appGuardDnsContractSource) && /nativeApplicationIdResolvedFromExactExecutablePath/u.test(appGuardDnsContractSource) && /dohDotDoqAndQuicDeniedUnlessExplicitlyAllowed/u.test(appGuardDnsContractSource) && /unauthorizedUserOnAuthorizedDeviceDenied/u.test(appGuardDnsContractSource)),
  check('bypass contract is a required source for target hardware, local-admin, hostile-driver, route, adapter, sleep, process kill, and failover bypass evidence', /targetMatrixRequired/u.test(bypassContractSource) && /localAdminBypassAttemptsAuditedAndDenied/u.test(bypassContractSource) && /hostileDriverOrUnsupportedKernelTamperHandledByPolicy/u.test(bypassContractSource) && /routeTableTamperDenied/u.test(bypassContractSource) && /sleepResumeMaintainsDenyBeforeTunnel/u.test(bypassContractSource)),
  check('client README documents production promotion as the final Windows client handoff gate', /Windows client production promotion guard/u.test(clientReadme) && /final client handoff gate/u.test(clientReadme)),
  check('end-to-end guide runs Windows client production promotion before production dossier and forbids treating it as live target evidence', /windows-client-production-promotion-guard/u.test(endToEndGuide) && /does not replace live signed\s+target-PC evidence/u.test(endToEndGuide)),
  check('status page tracks Windows client production promotion as a static guard with remaining live blockers', /Windows client production promotion guard/u.test(status) && /static handoff gate/u.test(status) && /live signed target-PC evidence/u.test(status)),
  check('client service commissioned configuration loader rejects unapproved JSON members, duplicate properties, unsafe paths, reparse-point ancestors, and mutable non-admin ACLs before readiness', /UnmappedMemberHandling\s*=\s*JsonUnmappedMemberHandling\.Disallow/u.test(clientServiceConfiguration) && /EnsureNoDuplicateProperties/u.test(clientServiceConfiguration) && /ValidateLocalConfigurationPath/u.test(clientServiceConfiguration) && /EnsureNoReparsePointAncestors/u.test(clientServiceConfiguration) && /EnsureProtectedAcl/u.test(clientServiceConfiguration) && /MutatingRights/u.test(clientServiceConfiguration)),
  check('client service runtime configuration exposes only public trust anchors, CSR enrollment endpoints, exact machine-certificate selector, protected DNS, exact IKEv2 transport binding, forbidden secret field/value rejection, and no PFX/password schema fields', /TrustAnchorsBase64Der/u.test(clientServiceConfiguration) && /CertificateLifecycleServiceConfiguration/u.test(clientServiceConfiguration) && /MachineCertificateServiceConfiguration/u.test(clientServiceConfiguration) && /ProtectedDnsServiceConfiguration/u.test(clientServiceConfiguration) && /ValidateCommissionedTunnelTransportExecutable/u.test(clientServiceConfiguration) && /ForbiddenSecretPropertyFragments/u.test(clientServiceConfiguration) && /ForbiddenSecretValueMarkers/u.test(clientServiceConfiguration) && /ForbiddenSecretValueFragments/u.test(clientServiceConfiguration) && !secretAcceptingSchemaFieldPattern.test(clientServiceConfiguration)),
  check('strongSwan architecture is the required source for IKEv2/IPsec, XFRM, admission correlation, rekey, and revocation behavior', /IKEv2\/IPsec tunnel/u.test(strongSwanArchitecture) && /kernel XFRM\/IPsec/u.test(strongSwanArchitecture) && /broker admission/u.test(strongSwanArchitecture) && /rekey/u.test(strongSwanArchitecture) && /revocation/u.test(strongSwanArchitecture)),
  check('PQC architecture is the required source for ML-KEM/RFC 9370 strict profile and no silent fallback', /ML-KEM/u.test(pqcArchitecture) && /RFC 9370/u.test(pqcArchitecture) && /Refusing ML-KEM ends the connection/u.test(pqcArchitecture)),
  check('Windows production client source contains no PFX/PKCS#12 import APIs, password-bearing certificate constructors, SecureString certificate-password plumbing, or X509KeyStorageFlags import policy', forbiddenCertificateImportHits.length === 0, forbiddenCertificateImportHits),
  check('installer evidence manifest validates signed package lifecycle, protected configuration ACLs, WFP fail-closed repair/update behavior, signed elevated uninstall, and partial-failure fail closed', /PackageSignatureRequired/u.test(installerManifest) && /ManifestSignatureRequired/u.test(installerManifest) && /OwnerRestrictedToSystemOrAdministrators/u.test(installerManifest) && /RollbackKeepsFailClosedUntilPreviousPolicyVerified/u.test(installerManifest) && /RequiresElevatedSignedUninstaller/u.test(installerManifest) && /FailsClosedOnPartialFailure/u.test(installerManifest)),
  check('certificate lifecycle client sends only public CSR and TPM-attestation material, accepts only public DER certificate-chain responses, and treats revocation success as bodyless HTTP 204', /csr_der/u.test(lifecycleClient) && /attestation/u.test(lifecycleClient) && /leaf_certificate_der/u.test(lifecycleClient) && /issuer_certificates_der/u.test(lifecycleClient) && /HttpStatusCode\.NoContent/u.test(lifecycleClient) && !/\b(?:pfx|pkcs12|private[_-]?key|password)\b/iu.test(lifecycleClient)),
  check('TPM key store creates non-exportable LocalMachine Microsoft Platform Crypto Provider keys and installs issued certificates without importing PFX or accepting passwords', /CngProvider\.MicrosoftPlatformCryptoProvider/u.test(tpmKeyStore) && /ExportPolicy\s*=\s*CngExportPolicies\.None/u.test(tpmKeyStore) && /CngKeyCreationOptions\.MachineKey/u.test(tpmKeyStore) && /CopyWithPrivateKey/u.test(tpmKeyStore) && !/\b(?:pfx|pkcs12|password)\b/iu.test(tpmKeyStore)),
  check('tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup and refuses inactive or wrong-generation protection health', /InspectFailClosedAsync/u.test(tunnelCoordinator) && /VerifyFailClosedProtection/u.test(tunnelCoordinator) && /The complete fail-closed WFP policy could not be verified/u.test(tunnelCoordinator) && /ExpectedPolicyGeneration/u.test(tunnelCoordinator) && /ObservedPolicyGenerations\.Contains/u.test(tunnelCoordinator)),
  check('tunnel coordinator tests assert inactive WFP health stops before tunnel startup and successful startup orders apply, inspect, tunnel, then DNS', /Connect_InactiveWfpInspectionStopsBeforeTunnelStartup/u.test(tunnelCoordinatorTests) && /wfp:inspect:0:inactive/u.test(tunnelCoordinatorTests) && /DoesNotContain\("tunnel:connect"/u.test(tunnelCoordinatorTests) && /"wfp:apply:0",\s*"wfp:inspect:0:active",\s*"tunnel:connect",\s*"wfp:apply:42",\s*"wfp:inspect:42:active",\s*"dns:enable"/su.test(tunnelCoordinatorTests)),
  check('WFP kill switch bounds controller lock acquisition and reports inactive retained-lock health instead of waiting indefinitely', /DefaultUpdateLockWaitBudget/u.test(wfpKillSwitch) && /TryEnterUpdateLockAsync/u.test(wfpKillSwitch) && /WaitAsync\(_updateLockWaitBudget,\s*cancellationToken\)/u.test(wfpKillSwitch) && /wfp_controller_lock_unavailable/u.test(wfpKillSwitch) && /TimeoutException/u.test(wfpKillSwitch)),
  check('WFP kill switch tests simulate a retained native operation and assert bounded inactive inspection health', /Inspect_WhenControllerLockIsRetainedReportsInactiveWithoutWaitingForNativeRpc/u.test(wfpKillSwitchTests) && /ManualResetEventSlim/u.test(wfpKillSwitchTests) && /wfp_controller_lock_unavailable/u.test(wfpKillSwitchTests) && /elapsed\.Elapsed < TimeSpan\.FromSeconds\(1\)/u.test(wfpKillSwitchTests)),
  check('production dossier requires Windows client production promotion static guard, live report, and retained evidence bundle', typeof staticGuards.windowsClientProductionPromotionGuard === 'string' && typeof liveEvidence.windowsClientProductionPromotionReport === 'object' && retainedDossierArtifacts.includes('windows-client-production-promotion.site.json') && retainedDossierArtifacts.includes('windows-client-production-promotion-evidence.tar.zst')),
  check('local proof pack runs and summarizes Windows client production promotion before production dossier', /run-windows-client-production-promotion-guard\.mjs/u.test(localProofPack) && /windows_client_production_promotion_guard/u.test(localProofPack)),
  check('manifest writer and verifier retain Windows client production promotion artifact hashes', /WindowsClientProductionPromotionGuardEvidenceFile/u.test(manifestWriter) && /windows_client_production_promotion_guard/u.test(manifestWriter) && /windows_client_production_promotion_guard/u.test(manifestVerifier) && /secure-transmission\.windows-client-production-promotion-guard-result\.v1/u.test(manifestVerifier)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.windows-client-production-promotion-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    identity_enrollment_requirements: countTrue(contract.identityAndEnrollmentRequired),
    tunnel_ipsec_requirements: countTrue(contract.tunnelAndIpsecRequired),
    wfp_dns_no_bypass_requirements: countTrue(contract.wfpDnsNoBypassRequired),
    package_lifecycle_requirements: countTrue(contract.packageLifecycleRequired),
    operator_acceptance_requirements: countTrue(contract.operatorAcceptanceRequired),
    retained_evidence_artifacts: retainedEvidenceArtifactValues.length,
    unique_retained_evidence_artifacts: new Set(retainedEvidenceArtifactValues).size,
    forbidden_secret_bundle_retained_artifacts: forbiddenSecretBundleEvidenceArtifacts.length,
    forbidden_certificate_import_api_hits: forbiddenCertificateImportHits.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local Windows client production promotion evidence. It proves the final client handoff contract and runbooks tie together IdP/MFA, no-PFX TPM-backed enrollment, IKEv2/IPsec tunnel binding, protected DNS, WFP no-bypass, signed package lifecycle, SIEM/WORM, and operator signoff before any client is promoted for production. It does not replace live signed target-PC evidence, target hardware IPsec packet captures, production IdP/PKI execution, or independent no-bypass testing.',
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
