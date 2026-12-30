#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-app-guard-dns-acceptance.example.json'),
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
  targetContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-target-commissioning.example.json'),
  releaseContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-release-acceptance.example.json'),
  installerContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-installer-enrollment-acceptance.example.json'),
  bypassContract: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-bypass-acceptance.example.json'),
  productionDossier: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
  clientReadme: resolve(root, 'client', 'windows', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  wfpCompiler: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Core', 'Tunnel', 'WfpKillSwitchRuleCompiler.cs'),
  wfpNative: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Firewall', 'WindowsFilteringPlatformKillSwitch.cs'),
  runtime: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'ClientServiceRuntime.cs'),
  installerManifest: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'WindowsInstallerEvidenceManifest.cs'),
  program: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'Program.cs'),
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
    `windows-client-app-guard-dns-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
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

function countTrue(record) {
  return Object.values(record ?? {}).filter((value) => value === true).length;
}

function retainedStrings(record, keys) {
  return keys.every((key) => typeof record?.[key] === 'string' && record[key].length > 0);
}

const forbiddenSecretBundleEvidenceNamePattern =
  /(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|password[-_]?bundle|secret[-_]?material|raw[-_]?key|seed)(?![a-z0-9])/iu;

function retainedEvidenceValues(object) {
  return Object.values(object ?? {}).filter((value) => typeof value === 'string');
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  targetContractSource,
  releaseContractSource,
  installerContractSource,
  bypassContractSource,
  productionDossierSource,
  clientReadme,
  endToEndGuide,
  status,
  wfpCompiler,
  wfpNative,
  runtime,
  installerManifest,
  program,
  localProofPack,
  manifestWriter,
  manifestVerifier,
] = await Promise.all(Object.values(files).map((file) => readFile(file, 'utf8')));

let contract;
let productionDossier;
try {
  contract = JSON.parse(contractSource);
  productionDossier = JSON.parse(productionDossierSource);
} catch (error) {
  throw new Error(`Windows client app guard/DNS acceptance input is not valid JSON: ${error.message}`);
}

const finalInventoryKeys = [
  'installerMaintainedFinalInventorySigned',
  'serviceTunnelBrowserAndDnsResolverRolesPresent',
  'sha256DigestRecordedForEveryExecutable',
  'authenticodePublisherThumbprintsApprovedForEveryExecutable',
  'runtimeOnDiskDigestRecheckPassed',
  'unsafeInventoryChangeFailsClosedBeforeTunnel',
  'installerManifestMatchesCommissionedInventory',
  'inventoryAndWfpParityReportRetained',
];
const wfpAleKeys = [
  'aleAuthConnectV4AndV6LayersUsed',
  'nativeApplicationIdResolvedFromExactExecutablePath',
  'nativeApplicationIdBlobFingerprintRecorded',
  'allowRulesRequireApplicationIdAndRemoteEndpoint',
  'allProcessBlockFollowsExactApplicationPermits',
  'managedFilterShapeWeightActionAndConditionCountVerified',
  'protectedDaclReadbackAndRepairEvidenceRetained',
  'policyGenerationRollbackRejected',
];
const userScopeKeys = [
  'deviceAnyAuthenticatedModeTested',
  'selectedIdentityModeTested',
  'unauthorizedUserOnAuthorizedDeviceDenied',
  'wtsSessionChangeAndMultiSessionIsolationTested',
  'sidSessionLogonLuidBoundToOidcState',
  'ipcPipeCreatedOnlyForAuthorizedSidSession',
  'adminGrantRevokeAndUserScopeEpochAdvanced',
  'auditAndSiemCorrelationRetained',
];
const protectedDnsKeys = [
  'bootstrapDnsPermitsLimitedToExactSignedResolverIps',
  'bootstrapDnsPermitsUseOnlyTcpUdpPort53',
  'protectedDnsEnabledOnlyAfterTunnelAndGatewayProof',
  'bootstrapDnsPermitsRemovedAfterProtectedResolverEstablished',
  'protectedResolverIpsComeOnlyFromSignedPolicy',
  'dnsInterfaceAliasMatchesCommissionedConfiguration',
  'partialDnsEnableRollsBackWithoutOpeningBypass',
  'dnsDisableFailureLeavesWfpFailClosed',
];
const dnsNegativeKeys = [
  'dnsSpoofingAttemptDeniedOrDetected',
  'dnsExfiltrationToUnapprovedResolversDenied',
  'dohDotDoqAndQuicDeniedUnlessExplicitlyAllowed',
  'resolverFailureFailsClosedOrUsesApprovedFailover',
  'ipv4AndIpv6DnsLeakDenied',
  'routeAndAdapterTamperCannotReachProtectedVipOrBackend',
  'browserAndDnsResolverExecutableSwapDenied',
  'localAdminBypassAttemptsAuditedAndDenied',
];
const retainedEvidenceKeys = [
  'signedFinalExecutableInventory',
  'authenticodePublisherApprovalReport',
  'runtimeExecutableDigestRecheckReport',
  'installerManifestInventoryParityReport',
  'wfpAleApplicationIdFingerprintReport',
  'wfpFilterShapeAndDaclReadbackReport',
  'wfpRollbackAndGenerationHighWaterReport',
  'selectedUserScopeAndWtsIsolationReport',
  'adminGrantRevokeUserScopeEpochReport',
  'bootstrapDnsTransitionPacketCapture',
  'protectedDnsRollbackFailureReport',
  'dnsSpoofingAndExfiltrationNegativeMatrix',
  'dohDotDoqQuicDenialReport',
  'routeAdapterLocalAdminTamperReport',
  'siemWormCorrelationReport',
  'signedWindowsAppGuardDnsAcceptance',
];
const retainedEvidenceArtifactValues = retainedEvidenceValues(contract.retainedEvidence);
const forbiddenSecretBundleEvidenceArtifacts = retainedEvidenceArtifactValues.filter((artifact) =>
  forbiddenSecretBundleEvidenceNamePattern.test(artifact),
);

const staticGuards = productionDossier.staticGuardEvidenceRequired ?? {};
const liveEvidence = productionDossier.liveAcceptanceEvidenceRequired ?? {};
const retainedDossierArtifacts = productionDossier.retainedProductionDossierArtifacts ?? [];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.windows-client-app-guard-dns-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('final executable inventory requires signed installer-maintained inventory, roles, SHA-256, Authenticode publisher approval, runtime recheck, fail-closed inventory change, manifest parity, and WFP parity evidence', allTrue(contract.finalExecutableInventoryRequired, finalInventoryKeys)),
  check('final executable inventory keys exactly match the Windows app-guard/DNS contract', recordKeysMatchExactly(contract.finalExecutableInventoryRequired, finalInventoryKeys)),
  check('WFP ALE application guard requires ALE_AUTH_CONNECT v4/v6, exact native application IDs, fingerprints, endpoint-bound permits, all-process block, shape readback, DACL repair/readback, and rollback rejection', allTrue(contract.wfpAleApplicationGuardRequired, wfpAleKeys)),
  check('WFP ALE application guard keys exactly match the Windows app-guard/DNS contract', recordKeysMatchExactly(contract.wfpAleApplicationGuardRequired, wfpAleKeys)),
  check('user scope requires any-authenticated and selected-identity modes, unauthorized-user denial, WTS multi-session isolation, SID/session/logon-LUID OIDC binding, protected IPC, epoch advancement, and audit correlation', allTrue(contract.userScopeAndSessionRequired, userScopeKeys)),
  check('user scope and session keys exactly match the Windows app-guard/DNS contract', recordKeysMatchExactly(contract.userScopeAndSessionRequired, userScopeKeys)),
  check('protected DNS transition requires exact signed bootstrap resolvers, only port 53, tunnel/gateway proof before protected DNS, bootstrap permit removal, signed protected resolver IPs, commissioned interface alias, rollback, and fail-closed disable behavior', allTrue(contract.protectedDnsTransitionRequired, protectedDnsKeys)),
  check('protected DNS transition keys exactly match the Windows app-guard/DNS contract', recordKeysMatchExactly(contract.protectedDnsTransitionRequired, protectedDnsKeys)),
  check('DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH/DoT/DoQ/QUIC, resolver failover, IPv4/IPv6 DNS leaks, route/adapter tamper, executable swap, and local-admin bypass attempts', allTrue(contract.dnsAbuseNegativeMatrixRequired, dnsNegativeKeys)),
  check('DNS abuse negative matrix keys exactly match the Windows app-guard/DNS contract', recordKeysMatchExactly(contract.dnsAbuseNegativeMatrixRequired, dnsNegativeKeys)),
  check('retained evidence names every inventory, WFP, user-scope, DNS transition, DNS abuse, tamper, SIEM, and signed acceptance artifact', retainedStrings(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained evidence keys exactly match the Windows app-guard/DNS contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained Windows app-guard/DNS evidence artifact names are unique', new Set(retainedEvidenceArtifactValues).size === retainedEvidenceArtifactValues.length),
  check('retained Windows app-guard/DNS evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds', forbiddenSecretBundleEvidenceArtifacts.length === 0),
  check('target/release/installer/bypass contracts already require executable inventory, WFP parity, protected DNS, user scope, signed installer, and DNS bypass evidence', /executable[-\s]inventory/iu.test(targetContractSource) && /protectedDnsEnabledOnlyAfterTunnelProof/u.test(targetContractSource) && /protectedDnsOnlyAfterTunnelProof/u.test(releaseContractSource) && /executableInventoryMatchesWfpRules/u.test(bypassContractSource) && /installerEvidenceManifestValidatedOnTarget/u.test(installerContractSource)),
  check('WFP compiler source enforces literal endpoint IPs, exact bootstrap DNS, one network role per executable path, active DNS phase switch, encrypted DNS/QUIC blocks, and no unconditional permits', /literal IP address so the kill switch never depends on unprotected DNS/u.test(wfpCompiler) && /Duplicate bootstrap DNS addresses are not allowed/u.test(wfpCompiler) && /Each WFP application executable path must be assigned to exactly one network role/u.test(wfpCompiler) && /if \(policy\.ProtectedResolverEstablished\)[\s\S]*foreach \(var address in dnsServers[\s\S]*WfpConditionKind\.InterfaceIndex[\s\S]*else[\s\S]*foreach \(var address in bootstrapDnsServers/u.test(wfpCompiler) && /EncryptedDnsAndQuicTransports/u.test(wfpCompiler) && /A WFP permit rule must never be unconditional/u.test(wfpCompiler)),
  check('native WFP source resolves and fingerprints exact application IDs on ALE_AUTH_CONNECT v4/v6 and rejects rollback', /FWPM_LAYER_ALE_AUTH_CONNECT_V4/u.test(wfpNative) && /FWPM_LAYER_ALE_AUTH_CONNECT_V6/u.test(wfpNative) && /NativeWfpApplicationId\.Resolve/u.test(wfpNative) && /NativeWfpApplicationId\.Fingerprint/u.test(wfpNative) && /WFP policy generation rollback was rejected/u.test(wfpNative)),
  check('native WFP source creates protected DACLs, repairs managed ACLs, and reads back provider/sublayer/filter security descriptors', /WfpObjectSecurityDescriptor/u.test(wfpNative) && /RepairManagedObjectSecurityDescriptors/u.test(wfpNative) && /GetSecurityDescriptorDacl/u.test(wfpNative) && /ConvertSecurityDescriptorToStringSecurityDescriptor/u.test(wfpNative)),
  check('runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy, uses commissioned protected DNS, validates DNS interface/server inputs, and leaves WFP active on cleanup failure', /Host readiness is never reported until the persistent WFP policy has/u.test(runtime) && /No currently healthy endpoint exactly matches the applied WFP policy/u.test(runtime) && /WindowsProtectedDnsController/u.test(runtime) && /commissioned protected DNS interface is invalid/u.test(runtime) && /WFP remains active/u.test(runtime)),
  check('installer manifest and program source bind final inventory to commissioned executable inventory and runtime digest/publisher checks', /ValidateExecutableInventory/u.test(installerManifest) && /ReplacesExecutableInventoryAtomically/u.test(installerManifest) && /PackagePublisherSha256Thumbprint/u.test(installerManifest) && /ValidateRuntimeExecutableInventory/u.test(program) && /ExecutableInventorySelfCheck/u.test(program)),
  check('client README and end-to-end guide keep app guard, protected DNS, spoofing/exfiltration, final inventory, and user-scope evidence as production blockers', /Exact bootstrap DNS permits are necessary/u.test(clientReadme) && /DNS exfiltration, spoofing\/DoS/u.test(clientReadme) && /signed\s+installer-maintained final inventory/u.test(endToEndGuide) && /spoofing\/exfiltration tests/u.test(endToEndGuide)),
  check('status page records ALE exact-executable and protected-DNS spoofing/exfiltration stop condition', /ALE exact-executable endpoint guards/u.test(status) && /spoofing, denial, or exfiltration/u.test(status)),
  check('production dossier requires app-guard/DNS static guard, live signed report, and retained evidence bundle', typeof staticGuards.windowsClientAppGuardDnsAcceptanceGuard === 'string' && typeof liveEvidence.windowsClientAppGuardDnsReport === 'object' && retainedDossierArtifacts.includes('windows-client-app-guard-dns-acceptance.site.json') && retainedDossierArtifacts.includes('windows-client-app-guard-dns-evidence.tar.zst')),
  check('local proof pack runs and summarizes Windows app-guard/DNS acceptance before production dossier', /run-windows-client-app-guard-dns-acceptance-guard\.mjs/u.test(localProofPack) && /windows_client_app_guard_dns_acceptance_guard/u.test(localProofPack)),
  check('manifest writer and verifier retain Windows app-guard/DNS acceptance artifact hashes', /WindowsClientAppGuardDnsAcceptanceGuardEvidenceFile/u.test(manifestWriter) && /windows_client_app_guard_dns_acceptance_guard/u.test(manifestWriter) && /windows_client_app_guard_dns_acceptance_guard/u.test(manifestVerifier) && /secure-transmission\.windows-client-app-guard-dns-acceptance-guard-result\.v1/u.test(manifestVerifier)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    final_executable_inventory_requirements: countTrue(contract.finalExecutableInventoryRequired),
    wfp_ale_application_guard_requirements: countTrue(contract.wfpAleApplicationGuardRequired),
    user_scope_session_requirements: countTrue(contract.userScopeAndSessionRequired),
    protected_dns_transition_requirements: countTrue(contract.protectedDnsTransitionRequired),
    dns_abuse_negative_matrix_requirements: countTrue(contract.dnsAbuseNegativeMatrixRequired),
    retained_evidence_artifacts: retainedEvidenceArtifactValues.length,
    unique_retained_evidence_artifacts: new Set(retainedEvidenceArtifactValues).size,
    forbidden_secret_bundle_retained_artifacts: forbiddenSecretBundleEvidenceArtifacts.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local Windows application-guard/protected-DNS acceptance evidence. It proves the production package now requires signed final executable inventory, one network role per WFP executable path, exact ALE_AUTH_CONNECT application-ID WFP permits with all-process block, protected DACL readback/repair, user-scope and WTS isolation, protected-DNS transition proof, DNS spoofing/exfiltration/DoH/DoT/DoQ/QUIC negative tests, route/adapter/local-admin tamper evidence, SIEM/WORM correlation, and signed Windows app-guard/DNS acceptance. It does not replace live commissioned Windows hardware packet, DNS, WFP, local-admin, hostile-driver, or signed owner evidence.',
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
