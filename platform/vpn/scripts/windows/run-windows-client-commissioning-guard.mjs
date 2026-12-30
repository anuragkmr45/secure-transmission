import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-target-commissioning.example.json'),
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
  readme: resolve(root, 'client', 'windows', 'README.md'),
  program: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'Program.cs'),
  installerManifest: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'WindowsInstallerEvidenceManifest.cs'),
  serviceConfiguration: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'ClientServiceConfiguration.cs'),
  runtime: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'ClientServiceRuntime.cs'),
  wfpCompiler: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Core', 'Tunnel', 'WfpKillSwitchRuleCompiler.cs'),
  tpmKeyStore: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Enrollment', 'CngTpmDeviceKeyStore.cs'),
  brokerClient: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Broker', 'TunnelBrokerClient.cs'),
  clientTests: resolve(root, 'client', 'windows', 'tests', 'SecureTransmission.Client.Tests', 'ClientServiceCompositionTests.cs'),
  windowsTargetCollector: resolve(root, 'scripts', 'windows', 'collect-windows-client-target-evidence.mjs'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'client',
    'windows',
    'test-evidence',
    `windows-client-commissioning-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function requireTrueObject(object, keys) {
  return keys.every((key) => object?.[key] === true);
}

function sameSet(actual, expected) {
  return actual.length === expected.length && expected.every((item) => actual.includes(item));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return record && sameSet(Object.keys(record).sort(), [...expectedKeys].sort());
}

function includesEveryName(items, names) {
  const found = new Set(items.map((item) => item.name));
  return names.every((name) => found.has(name));
}

function includesExactNames(items, names) {
  const found = items.map((item) => item.name).sort();
  return sameSet(found, [...names].sort());
}

function rowsHaveExactKeys(rows, expectedKeys) {
  return rows.every((row) => recordKeysMatchExactly(row, expectedKeys));
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  readme,
  program,
  installerManifest,
  serviceConfiguration,
  runtime,
  wfpCompiler,
  tpmKeyStore,
  brokerClient,
  clientTests,
  windowsTargetCollector,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.readme, 'utf8'),
  readFile(files.program, 'utf8'),
  readFile(files.installerManifest, 'utf8'),
  readFile(files.serviceConfiguration, 'utf8'),
  readFile(files.runtime, 'utf8'),
  readFile(files.wfpCompiler, 'utf8'),
  readFile(files.tpmKeyStore, 'utf8'),
  readFile(files.brokerClient, 'utf8'),
  readFile(files.clientTests, 'utf8'),
  readFile(files.windowsTargetCollector, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`Windows client commissioning contract is not valid JSON: ${error.message}`);
}

const requiredSelfChecks = [
  'configuration',
  'wfp',
  'executable-inventory',
  'service-context',
  'wts-session',
  'tpm-key-lifecycle',
  'installer-manifest',
];
const selfChecks = contract.selfChecksRequired ?? [];
const expectedContractKeys = [
  'kind',
  'site',
  'clientVersion',
  'targetHost',
  'commissionedPaths',
  'selfChecksRequired',
  'wfpEvidenceRequired',
  'certificateAndIdentityEvidenceRequired',
  'tunnelEvidenceRequired',
  'installerEvidenceRequired',
];
const expectedTargetHostKeys = [
  'hostname',
  'windowsBuild',
  'tpmModel',
  'requiresLocalSystemSessionZero',
  'requires64BitProcess',
  'requiresBfeHealthyBeforeServiceReadiness',
];
const expectedCommissionedPathKeys = [
  'serviceExecutable',
  'uiExecutable',
  'tunnelTransportExecutable',
  'configurationFile',
  'installerEvidenceManifest',
];
const expectedSelfCheckKeys = ['name', 'command', 'expectedExitCode', 'mutatesHostState'];
const expectedWfpEvidenceKeys = [
  'persistentProviderAndSublayer',
  'policyAppliedBeforeIpcReady',
  'objectAclReadback',
  'earlyBootOrBfeDownTest',
  'explicitPhysicalDnsTransitionProof',
  'encryptedDnsAndQuicLeakTests',
  'applicationIdDigestReadback',
  'localAdminBypassTest',
  'sleepResumeAndAdapterChurnTest',
];
const expectedCertificateIdentityEvidenceKeys = [
  'noPfxImport',
  'noCertificatePasswordPrompt',
  'localMachineCertificateSelector',
  'nonExportableMicrosoftPlatformCryptoProviderKey',
  'tpmAikAttestationAcceptedByRa',
  'oidcMfaAgainstCommissionedIdp',
  'renewalRevocationMtls',
];
const expectedTunnelEvidenceKeys = [
  'reviewedIkev2IpsecAdapter',
  'assertionDeliveredOverMtlsBeforeIke',
  'udp500And4500Only',
  'exactGatewayEndpointAndIdentityProof',
  'gatewayBoundAssertionPerFailoverAttempt',
  'protectedDnsEnabledOnlyAfterTunnelProof',
  'disconnectLeavesWfpFailClosed',
  'processKillAndReconnectStormTests',
];
const expectedInstallerEvidenceKeys = [
  'signedMsi',
  'signedExecutablesAndDrivers',
  'signedUpdateManifest',
  'rollbackKeepsFailClosed',
  'signedElevatedUninstall',
  'uninstallLeavesAuditEvidence',
  'sbomAndHashes',
];

const checks = [
  check('checked file keys exactly match the Windows client commissioning source contract', recordKeysMatchExactly(files, ['contract', 'readme', 'program', 'installerManifest', 'serviceConfiguration', 'runtime', 'wfpCompiler', 'tpmKeyStore', 'brokerClient', 'clientTests', 'windowsTargetCollector'])),
  check('contract top-level keys exactly match the Windows client commissioning contract', recordKeysMatchExactly(contract, expectedContractKeys)),
  check('target host keys exactly match the Windows client commissioning contract', recordKeysMatchExactly(contract.targetHost, expectedTargetHostKeys)),
  check('commissioned path keys exactly match the Windows client commissioning contract', recordKeysMatchExactly(contract.commissionedPaths, expectedCommissionedPathKeys)),
  check('self-check rows contain only name, command, expectedExitCode, and mutatesHostState', rowsHaveExactKeys(selfChecks, expectedSelfCheckKeys)),
  check('self-check names exactly match the required Windows client self-check set', includesExactNames(selfChecks, requiredSelfChecks)),
  check('WFP evidence keys exactly match the Windows no-bypass evidence contract', recordKeysMatchExactly(contract.wfpEvidenceRequired, expectedWfpEvidenceKeys)),
  check('certificate and identity evidence keys exactly match the no-PFX TPM identity contract', recordKeysMatchExactly(contract.certificateAndIdentityEvidenceRequired, expectedCertificateIdentityEvidenceKeys)),
  check('tunnel evidence keys exactly match the IKEv2/IPsec and protected-DNS contract', recordKeysMatchExactly(contract.tunnelEvidenceRequired, expectedTunnelEvidenceKeys)),
  check('installer evidence keys exactly match the signed fail-closed package contract', recordKeysMatchExactly(contract.installerEvidenceRequired, expectedInstallerEvidenceKeys)),
  check('contract has expected kind', contract.kind === 'secure-transmission.windows-client-target-commissioning.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('target host requires LocalSystem session zero and 64-bit process', contract.targetHost?.requiresLocalSystemSessionZero === true && contract.targetHost?.requires64BitProcess === true),
  check('target host requires BFE/WFP before service readiness', contract.targetHost?.requiresBfeHealthyBeforeServiceReadiness === true),
  check('commissioned paths include service, UI, IKEv2/IPsec transport, configuration, and installer manifest', Boolean(contract.commissionedPaths?.serviceExecutable && contract.commissionedPaths?.uiExecutable && contract.commissionedPaths?.tunnelTransportExecutable && contract.commissionedPaths?.configurationFile && contract.commissionedPaths?.installerEvidenceManifest)),
  check('all required self-check names are present', includesEveryName(selfChecks, requiredSelfChecks)),
  check('all self-checks are non-mutating and require exit code zero', selfChecks.every((item) => item.mutatesHostState === false && item.expectedExitCode === 0)),
  check('contract requires WFP persistence, pre-IPC readiness, ACL readback, early boot, DNS transition, encrypted DNS/QUIC leak, app-ID, local-admin, and adapter churn evidence', requireTrueObject(contract.wfpEvidenceRequired, ['persistentProviderAndSublayer', 'policyAppliedBeforeIpcReady', 'objectAclReadback', 'earlyBootOrBfeDownTest', 'explicitPhysicalDnsTransitionProof', 'encryptedDnsAndQuicLeakTests', 'applicationIdDigestReadback', 'localAdminBypassTest', 'sleepResumeAndAdapterChurnTest'])),
  check('contract forbids PFX/password prompt and requires local-machine non-exportable TPM-backed identity evidence', requireTrueObject(contract.certificateAndIdentityEvidenceRequired, ['noPfxImport', 'noCertificatePasswordPrompt', 'localMachineCertificateSelector', 'nonExportableMicrosoftPlatformCryptoProviderKey', 'tpmAikAttestationAcceptedByRa', 'oidcMfaAgainstCommissionedIdp', 'renewalRevocationMtls'])),
  check('contract requires reviewed IKEv2/IPsec, mTLS pre-IKE assertion delivery, UDP 500/4500 only, exact gateway identity, per-failover assertion, protected DNS after proof, fail-closed disconnect, and reconnect storm evidence', requireTrueObject(contract.tunnelEvidenceRequired, ['reviewedIkev2IpsecAdapter', 'assertionDeliveredOverMtlsBeforeIke', 'udp500And4500Only', 'exactGatewayEndpointAndIdentityProof', 'gatewayBoundAssertionPerFailoverAttempt', 'protectedDnsEnabledOnlyAfterTunnelProof', 'disconnectLeavesWfpFailClosed', 'processKillAndReconnectStormTests'])),
  check('contract requires signed MSI/executables/update/uninstall, rollback, audit, SBOM, and hashes', requireTrueObject(contract.installerEvidenceRequired, ['signedMsi', 'signedExecutablesAndDrivers', 'signedUpdateManifest', 'rollbackKeepsFailClosed', 'signedElevatedUninstall', 'uninstallLeavesAuditEvidence', 'sbomAndHashes'])),
  check('Program exposes non-mutating WFP self-check command', /"--wfp-self-check"/u.test(program) && /WfpSelfCheck/u.test(program)),
  check('Program exposes executable inventory self-check command', /"--executable-inventory-self-check"/u.test(program) && /ExecutableInventorySelfCheck/u.test(program)),
  check('Program exposes service context self-check command', /"--service-context-self-check"/u.test(program) && /ServiceContextSelfCheck/u.test(program)),
  check('Program exposes TPM key lifecycle self-check command', /"--tpm-key-self-check"/u.test(program) && /TpmKeySelfCheck/u.test(program)),
  check('Program exposes WTS session self-check command', /"--wts-session-self-check"/u.test(program) && /WtsSessionSelfCheck/u.test(program)),
  check('Program exposes installer manifest validator and config validator', /"--validate-installer-manifest"/u.test(program) && /"--validate-config"/u.test(program)),
  check('installer manifest requires LocalSystem automatic session-zero service', /"LocalSystem"/u.test(installerManifest) && /"Automatic"/u.test(installerManifest) && /RunsInSessionZero/u.test(installerManifest)),
  check('installer manifest requires protected configuration ACL and no reparse/ADS', /OwnerRestrictedToSystemOrAdministrators/u.test(installerManifest) && /MutatingAccessRestrictedToSystemAndAdministrators/u.test(installerManifest) && /RejectsReparsePointsAndAlternateStreams/u.test(installerManifest)),
  check('installer manifest requires WFP reconcile before IPC and fail-closed repair/update', /ReconcilesBeforeIpcReady/u.test(installerManifest) && /LeavesDefaultBlockDuringRepairAndFailedUpdate/u.test(installerManifest)),
  check('installer manifest requires rollback fail-closed and signed elevated uninstall safety', /RollbackKeepsFailClosedUntilPreviousPolicyVerified/u.test(installerManifest) && /RequiresElevatedSignedUninstaller/u.test(installerManifest) && /FailsClosedOnPartialFailure/u.test(installerManifest)),
  check('service configuration rejects broad group and service SIDs for authorized interactive sessions', /IsUnsafeInteractiveUserSid/u.test(serviceConfiguration) && /BuiltinAdministratorsSid/u.test(serviceConfiguration) && /BuiltinUsersSid/u.test(serviceConfiguration) && /AuthenticatedUserSid/u.test(serviceConfiguration) && /LocalSystemSid/u.test(serviceConfiguration)),
  check('Windows client tests cover broad interactive-session SID rejection', /Parse_RejectsBroadOrServiceInteractiveSessionSid/u.test(clientTests) && /S-1-5-32-545/u.test(clientTests) && /S-1-5-18/u.test(clientTests)),
  check('service configuration rejects unsafe executable inventory paths before runtime digest or WFP application-ID use', /ValidateLocalExecutableInventoryPath/u.test(serviceConfiguration) && /MaximumExecutablePathLength/u.test(serviceConfiguration) && /fully qualified local-drive \.exe paths/u.test(serviceConfiguration) && /path\.AsSpan\(2\)\.Contains\(':'\)/u.test(serviceConfiguration) && /Path\.IsPathFullyQualified/u.test(serviceConfiguration) && /Executable inventory paths must already be canonical/u.test(serviceConfiguration) && /Parse_RejectsUnsafeExecutableInventoryPaths/u.test(clientTests) && /\\\\server\\share/u.test(clientTests) && /\\\\\?\\C:\\Program Files/u.test(clientTests) && /SecureTransmission\.VpnClient\.Service\.exe:evil/u.test(clientTests)),
  check('IKEv2/IPsec transport executable is bound to the exact commissioned WFP tunnel-transport role path', /Ikev2IpsecServiceConfiguration/u.test(serviceConfiguration) && /Ikev2IpsecDriverConfiguration/u.test(serviceConfiguration) && /ValidateCommissionedTunnelTransportExecutable/u.test(serviceConfiguration) && /KillSwitchApplicationRole\.TunnelTransport/u.test(serviceConfiguration) && /ikev2_ipsec_driver_invalid/u.test(serviceConfiguration)),
  check('production composition commissions the reviewed IKEv2/IPsec adapter and verifies exact device, selector, and tunnel identity evidence', /new WindowsIkev2IpsecTunnelDriver/u.test(program) && /A commissioned IKE identity is required/u.test(program) && /DeviceIkeIdentity\.IsCanonicalForDevice/u.test(runtime) && /signed tunnel traffic selectors do not match the commissioned IKEv2\/IPsec protected networks/u.test(runtime) && /IKEv2\/IPsec did not prove the exact commissioned tunnel identity/u.test(runtime)),
  check('runtime starts only the commissioned IKEv2/IPsec client with assertion on stdin and evidence on stdout', /Ikev2IpsecProcessRunner/u.test(runtime) && /SecureTransmission\.IpsecClient\.exe/u.test(runtime) && /--assertion-stdin/u.test(runtime) && /--evidence-json-stdout/u.test(runtime) && /--ike-port/u.test(runtime) && /--nat-t-port/u.test(runtime) && /Ikev2IpsecStartInfo_UsesCommissionedExecutableAndStdinAssertion/u.test(clientTests)),
  check('runtime requires IKEv2 UDP 500 plus NAT-T UDP 4500 and scrubs ambient TLS/proxy overrides', /NatTraversalPort/u.test(runtime) && /4500/u.test(runtime) && /RemoveForbiddenLaunchEnvironment/u.test(runtime) && /ForbiddenLaunchEnvironmentVariables/u.test(runtime) && /Ikev2IpsecProcessRunner\.BuildStartInfoForTest/u.test(clientTests)),
  check('production composition commissions the protected DNS adapter and binds validated resolver input to the signed tunnel assertion', /new WindowsProtectedDnsController/u.test(program) && /commissioned protected DNS server list is invalid/u.test(runtime) && /assertion\.ProtectedDnsServers\.SequenceEqual/u.test(runtime) && /tunnel broker protected network or resolver does not match the locally commissioned fail-closed policy/u.test(runtime)),
  check('WFP compiler blocks undeclared encrypted DNS and QUIC ports', /doh-https/u.test(wfpCompiler) && /doh-quic/u.test(wfpCompiler) && /dot/u.test(wfpCompiler) && /doq/u.test(wfpCompiler) && /8853/u.test(wfpCompiler)),
  check('WFP compiler requires literal endpoint IPs and exact bootstrap DNS', /literal IP address so the kill switch never depends on unprotected DNS/u.test(wfpCompiler) && /Duplicate bootstrap DNS addresses are not allowed/u.test(wfpCompiler)),
  check('TPM key store uses non-exportable Microsoft Platform Crypto Provider machine key and LocalMachine store', /Microsoft Platform Crypto Provider/u.test(tpmKeyStore) && /CngExportPolicies\.None/u.test(tpmKeyStore) && /StoreLocation\.LocalMachine/u.test(tpmKeyStore)),
  check('broker certificate selector requires LocalMachine exact certificate and rejects exportable keys', /StoreLocation\.LocalMachine/u.test(brokerClient) && /CngExportPolicies\.None/u.test(brokerClient)),
  check('README states no PFX importer or bundle password exists', /There is no PFX importer\s+or bundle password/u.test(readme)),
  check('README documents WFP self-check as non-mutating', /Inspect BFE and the exact commissioned WFP inventory without changing machine\s+state/u.test(readme)),
  check('README documents executable inventory self-check', /--executable-inventory-self-check/u.test(readme)),
  check('README documents service-context self-check', /--service-context-self-check/u.test(readme)),
  check('README documents WTS session self-check', /--wts-session-self-check/u.test(readme)),
  check('README documents TPM key self-check limitation versus AIK attestation', /--tpm-key-self-check[\s\S]+not a\s+substitute for AIK\/claim attestation/u.test(readme)),
  check('README documents installer evidence manifest validation requirement', /validate the installer\s+evidence manifest/u.test(readme)),
  check(
    'Windows target collector writes exact host, self-check, network/WFP/DNS, and certificate/executable reports without raw command payloads',
    /secure-transmission\.windows-client-target-evidence-collection\.v1/u.test(windowsTargetCollector) &&
      /windows-target-host-inventory\.json/u.test(windowsTargetCollector) &&
      /windows-client-self-check-report\.json/u.test(windowsTargetCollector) &&
      /windows-network-wfp-dns-report\.json/u.test(windowsTargetCollector) &&
      /windows-certificate-executable-report\.json/u.test(windowsTargetCollector) &&
      /Get-Tpm/u.test(windowsTargetCollector) &&
      /Confirm-SecureBootUEFI/u.test(windowsTargetCollector) &&
      /Get-DnsClientServerAddress/u.test(windowsTargetCollector) &&
      /Get-AuthenticodeSignature/u.test(windowsTargetCollector) &&
      /--tunnel-transport-executable/u.test(windowsTargetCollector) &&
      /tunnelTransportExecutable/u.test(windowsTargetCollector) &&
      /--require-self-checks/u.test(windowsTargetCollector) &&
      /--wfp-self-check/u.test(windowsTargetCollector) &&
      /--validate-installer-manifest/u.test(windowsTargetCollector) &&
      /stdoutSha256/u.test(windowsTargetCollector) &&
      /stderrSha256/u.test(windowsTargetCollector),
  ),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.windows-client-commissioning-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    self_checks: selfChecks.length,
    required_self_checks: requiredSelfChecks.length,
    wfp_evidence_requirements: Object.values(contract.wfpEvidenceRequired ?? {}).filter(Boolean).length,
    certificate_identity_requirements: Object.values(contract.certificateAndIdentityEvidenceRequired ?? {}).filter(Boolean).length,
    tunnel_evidence_requirements: Object.values(contract.tunnelEvidenceRequired ?? {}).filter(Boolean).length,
    installer_evidence_requirements: Object.values(contract.installerEvidenceRequired ?? {}).filter(Boolean).length,
  },
  checks,
  result,
  proof_boundary:
    'Static local Windows client commissioning evidence. It proves the shipped contract, client source, tests, and runbook retain target-host self-check commands and acceptance requirements for WFP no-bypass, service context, executable inventory, TPM/CNG lifecycle, installer evidence, IKEv2/IPsec identity proof, protected DNS, and no PFX/password-prompt behavior. It does not replace commissioned Windows hardware, signed MSI, target WFP/BFE/packet/leak testing, real TPM AIK attestation, production IdP, or IKEv2/IPsec execution evidence.',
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
