#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-bypass-acceptance.example.json'),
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
  clientReadme: resolve(root, 'client', 'windows', 'README.md'),
  productCharter: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  strongSwanArchitecture: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  pqcArchitecture: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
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
    `windows-client-bypass-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function allTrue(object, keys) {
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

const forbiddenSecretBundleEvidenceNamePattern =
  /(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|password[-_]?bundle|secret[-_]?material|raw[-_]?key|seed)(?![a-z0-9])/iu;

function retainedEvidenceValues(object) {
  return Object.values(object ?? {}).filter((value) => typeof value === 'string');
}

function countTrue(object) {
  return Object.values(object ?? {}).filter((value) => value === true).length;
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  releaseContractSource,
  clientReadme,
  productCharter,
  endToEndGuide,
  strongSwanArchitecture,
  pqcArchitecture,
  status,
  productionDossierSource,
  localProofPack,
  manifestWriter,
  manifestVerifier,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.releaseContract, 'utf8'),
  readFile(files.clientReadme, 'utf8'),
  readFile(files.productCharter, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.strongSwanArchitecture, 'utf8'),
  readFile(files.pqcArchitecture, 'utf8'),
  readFile(files.status, 'utf8'),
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
  throw new Error(`Windows client bypass acceptance input is not valid JSON: ${error.message}`);
}

const targetMatrixKeys = [
  'supportedWindowsBuildsEnumerated',
  'supportedHardwareModelsEnumerated',
  'tpmAndSecureBootPostureRecorded',
  'localAdminAndStandardUserProfilesCovered',
  'multiSessionWtsProfilesCovered',
  'wirelessWiredAndDockingAdapterProfilesCovered',
];
const bypassKeys = [
  'earlyBootBfeDownFailsClosed',
  'ipv4LeakDenied',
  'ipv6LeakDenied',
  'routeTableTamperDenied',
  'adapterEnableDisableBypassDenied',
  'dnsBootstrapToProtectedDnsTransitionVerified',
  'dohDotDoqQuicDeniedUnlessExplicitlyAllowed',
  'sleepResumeMaintainsDenyBeforeTunnel',
  'processKillAndServiceRestartFailsClosed',
  'localAdminBypassAttemptsAuditedAndDenied',
  'hostileDriverOrUnsupportedKernelTamperHandledByPolicy',
  'disconnectAndGatewayFailoverRemainFailClosed',
];
const identityTunnelKeys = [
  'noPfxNoPasswordEnrollment',
  'tpmNonExportableKeyProof',
  'oidcMfaFreshnessProof',
  'ikev2IpsecExactGatewayBindingProof',
  'clientCertificateRenewRevokeProof',
  'protectedDnsOnlyAfterTunnelProof',
];
const installerOpsKeys = [
  'signedMsiPublisherAndDigestApproved',
  'executableInventoryMatchesWfpRules',
  'signedUpdateRollbackUninstallProof',
  'siemWormCorrelationProof',
  'emergencyContainmentOnHealthFailureProof',
  'customerSecurityOwnerAcceptanceSigned',
];
const retainedEvidenceKeys = [
  'supportedWindowsHardwareMatrix',
  'signedExecutableInventoryAndAuthenticodeReport',
  'tpmSecureBootAndNonExportableKeyReport',
  'noPfxNoPasswordEnrollmentReport',
  'oidcMfaBrokerFreshnessReport',
  'wfpEarlyBootBfeDownReport',
  'ipv4Ipv6LeakDenialReport',
  'dnsBootstrapProtectedTransitionReport',
  'dohDotDoqQuicDenialReport',
  'routeAdapterTamperReport',
  'sleepResumeAndProcessKillReport',
  'localAdminAndHostileDriverBypassReport',
  'multiSessionWtsIsolationReport',
  'ikev2IpsecGatewayBindingReport',
  'certificateLifecycleRevocationReport',
  'signedUpdateRollbackUninstallReport',
  'siemWormCorrelationReport',
  'signedCustomerSecurityAcceptance',
];
const retainedEvidenceArtifactValues = retainedEvidenceValues(contract.retainedEvidence);
const forbiddenSecretBundleEvidenceArtifacts = retainedEvidenceArtifactValues.filter((artifact) =>
  forbiddenSecretBundleEvidenceNamePattern.test(artifact),
);

const staticGuards = productionDossier.staticGuardEvidenceRequired ?? {};
const liveEvidence = productionDossier.liveAcceptanceEvidenceRequired ?? {};
const retainedDossierArtifacts = productionDossier.retainedProductionDossierArtifacts ?? [];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.windows-client-bypass-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('target matrix requires Windows builds, hardware models, TPM/Secure Boot, user profiles, WTS, and adapter profiles', allTrue(contract.targetMatrixRequired, targetMatrixKeys)),
  check('target matrix keys exactly match the Windows client bypass contract', recordKeysMatchExactly(contract.targetMatrixRequired, targetMatrixKeys)),
  check('WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition, encrypted DNS/QUIC, sleep, process kill, local admin, hostile driver, and failover', allTrue(contract.wfpAndNetworkBypassRequired, bypassKeys)),
  check('WFP and network bypass keys exactly match the Windows client bypass contract', recordKeysMatchExactly(contract.wfpAndNetworkBypassRequired, bypassKeys)),
  check('identity, certificate, and tunnel matrix forbids PFX/password enrollment and requires TPM, MFA, IKEv2/IPsec binding, revocation, and protected DNS evidence', allTrue(contract.identityCertificateTunnelRequired, identityTunnelKeys)),
  check('identity, certificate, and tunnel keys exactly match the Windows client bypass contract', recordKeysMatchExactly(contract.identityCertificateTunnelRequired, identityTunnelKeys)),
  check('installer and operations matrix requires signed package, executable inventory/WFP parity, rollback/uninstall, SIEM/WORM, health containment, and signed customer acceptance', allTrue(contract.installerAndOperationsRequired, installerOpsKeys)),
  check('installer and operations keys exactly match the Windows client bypass contract', recordKeysMatchExactly(contract.installerAndOperationsRequired, installerOpsKeys)),
  check('retained evidence names every target hardware, bypass, identity, tunnel, installer, audit, and signed acceptance artifact', retainedEvidenceKeys.every((key) => typeof contract.retainedEvidence?.[key] === 'string' && contract.retainedEvidence[key].length > 0)),
  check('retained evidence keys exactly match the Windows client bypass contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained Windows bypass evidence artifact names are unique', new Set(retainedEvidenceArtifactValues).size === retainedEvidenceArtifactValues.length),
  check('retained Windows bypass evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds', forbiddenSecretBundleEvidenceArtifacts.length === 0),
  check('release contract already keeps broad WFP, protected DNS, local-admin, IKEv2/IPsec, and no-PFX acceptance requirements', /ipv4Ipv6DnsDohDotDoqQuicLeakTests/u.test(releaseContractSource) && /protectedDnsOnlyAfterTunnelProof/u.test(releaseContractSource) && /localAdminBypassAttemptDeniedOrAudited/u.test(releaseContractSource) && /reviewedIkev2IpsecAdapter/u.test(releaseContractSource) && /noCertificatePasswordPrompt/u.test(releaseContractSource)),
  check('strongSwan architecture keeps no-bypass, WFP, IPsec gateway binding, TPM, and target packet path explicit', /No protected application packet reaches/u.test(strongSwanArchitecture) && /Windows WFP/u.test(strongSwanArchitecture) && /strongSwan gateway/u.test(strongSwanArchitecture) && /TPM/u.test(strongSwanArchitecture) && /kernel XFRM\/IPsec/u.test(strongSwanArchitecture)),
  check('PQC architecture keeps no-PFX, protected DNS, Windows Filtering Platform, strongSwan gateway binding, and revocation explicit', /Personal Information Exchange/u.test(pqcArchitecture) && /protected DNS/u.test(pqcArchitecture) && /Windows Filtering Platform/u.test(pqcArchitecture) && /strongSwan gateway/u.test(pqcArchitecture) && /revoked/u.test(pqcArchitecture)),
  check('end-to-end guide names target hardware stop conditions and Windows bypass evidence', /target hardware/u.test(endToEndGuide) && /real DNS\/WFP\/adapter hardware bypass tests/u.test(endToEndGuide) && /DoH\/DoT\/DoQ\/QUIC/u.test(endToEndGuide) && /Do not sign or install the Windows MSI/u.test(endToEndGuide)),
  check('status page keeps Windows target hardware bypass evidence as a production blocker', /real DNS\/WFP\/adapter hardware bypass tests/u.test(status) && /target fault-injection proof for retained native WFP operations remain release blockers/u.test(status) && /no Windows MSI is approved for deployment/u.test(status)),
  check('production dossier requires Windows bypass static guard, live hardware/bypass report, and retained evidence bundle', typeof staticGuards.windowsClientBypassAcceptanceGuard === 'string' && typeof liveEvidence.windowsClientHardwareBypassMatrixReport === 'object' && retainedDossierArtifacts.includes('windows-client-bypass-acceptance.site.json') && retainedDossierArtifacts.includes('windows-client-hardware-bypass-evidence.tar.zst')),
  check('local proof pack runs and summarizes Windows client bypass acceptance before production dossier', /run-windows-client-bypass-acceptance-guard\.mjs/u.test(localProofPack) && /windows_client_bypass_acceptance_guard/u.test(localProofPack)),
  check('manifest writer and verifier retain Windows client bypass acceptance artifact hashes', /WindowsClientBypassAcceptanceGuardEvidenceFile/u.test(manifestWriter) && /windows_client_bypass_acceptance_guard/u.test(manifestWriter) && /windows_client_bypass_acceptance_guard/u.test(manifestVerifier) && /secure-transmission\.windows-client-bypass-acceptance-guard-result\.v1/u.test(manifestVerifier)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.windows-client-bypass-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    target_matrix_requirements: countTrue(contract.targetMatrixRequired),
    wfp_network_bypass_requirements: countTrue(contract.wfpAndNetworkBypassRequired),
    identity_certificate_tunnel_requirements: countTrue(contract.identityCertificateTunnelRequired),
    installer_operations_requirements: countTrue(contract.installerAndOperationsRequired),
    retained_evidence_artifacts: retainedEvidenceArtifactValues.length,
    unique_retained_evidence_artifacts: new Set(retainedEvidenceArtifactValues).size,
    forbidden_secret_bundle_retained_artifacts: forbiddenSecretBundleEvidenceArtifacts.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local Windows client bypass acceptance evidence. It proves the release package now requires target Windows hardware and OS matrix evidence, exact signed executable/WFP parity, no-PFX TPM-backed enrollment, MFA, protected DNS transition, IPv4/IPv6/DoH/DoT/DoQ/QUIC leak denial, route/adapter/sleep/process/local-admin/hostile-driver bypass testing, IKEv2/IPsec gateway binding, revocation, SIEM/WORM correlation, and signed customer/security acceptance. It does not replace live target-PC execution or independent bypass testing.',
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
