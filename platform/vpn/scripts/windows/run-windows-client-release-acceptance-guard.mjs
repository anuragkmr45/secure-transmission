#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'client', 'windows', 'commissioning', 'windows-client-release-acceptance.example.json'),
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
  clientReadme: resolve(root, 'client', 'windows', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  strongSwanArchitecture: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  pqcArchitecture: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  productCharter: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  installerManifest: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'WindowsInstallerEvidenceManifest.cs'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'client',
    'windows',
    'test-evidence',
    `windows-client-release-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function countTrue(object) {
  return Object.values(object ?? {}).filter((value) => value === true).length;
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

function retainedEvidenceValues(object) {
  return Object.values(object ?? {}).filter((value) => typeof value === 'string');
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [contractSource, clientReadme, endToEndGuide, strongSwanArchitecture, pqcArchitecture, status, productCharter, installerManifest] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.clientReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.strongSwanArchitecture, 'utf8'),
  readFile(files.pqcArchitecture, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.productCharter, 'utf8'),
  readFile(files.installerManifest, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`Windows client release acceptance contract is not valid JSON: ${error.message}`);
}

const packageKeys = [
  'signedMsi',
  'signedExecutables',
  'signedDriversIfAny',
  'signedUpdateManifest',
  'sbomAndHashesRetained',
  'vulnerabilityScanAccepted',
  'rollbackKeepsFailClosed',
  'repairKeepsFailClosed',
  'signedElevatedUninstallOnly',
  'uninstallLeavesAuditEvidence',
];
const identityKeys = [
  'noPfxImport',
  'noCertificatePasswordPrompt',
  'tpmAikAttestationAcceptedByRa',
  'nonExportableLocalMachineKey',
  'deviceCertificateEnrollmentRenewalRevocationTested',
  'crlOrOcspFreshnessTested',
  'productionOidcMfaClaimContractAccepted',
  'oidcToBrokerSessionBridgeAccepted',
];
const bypassKeys = [
  'wfpPolicyAppliedBeforeIpcAndTunnel',
  'earlyBootAndBfeDownFailClosed',
  'wfpObjectAclRepairAndReadback',
  'ipv4Ipv6DnsDohDotDoqQuicLeakTests',
  'adapterChurnSleepResumeProcessKillTests',
  'localAdminBypassAttemptDeniedOrAudited',
  'protectedDnsOnlyAfterTunnelProof',
  'disconnectLeavesWfpFailClosed',
];
const tunnelKeys = [
  'reviewedIkev2IpsecAdapter',
  'exactGatewayEndpointBinding',
  'freshGatewayBoundAssertionPerFailover',
  'targetPacketPathProof',
  'ipsecXfrmEvidenceRequired',
  'rekeyUnderLoad',
  'reconnectStormUnderLoad',
  'revocationTerminatesSession',
];
const retainedEvidenceArtifactValues = retainedEvidenceValues(contract.retainedEvidence);
const forbiddenSecretBundleEvidenceArtifacts = retainedEvidenceArtifactValues.filter((artifact) =>
  forbiddenSecretBundleEvidenceNamePattern.test(artifact),
);

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.windows-client-release-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('target baseline requires TPM, Microsoft Platform Crypto Provider, BFE boot coverage, LocalSystem service, and signed drivers', contract.targetWindowsBaseline?.requiresTpm20 === true && contract.targetWindowsBaseline?.requiresMicrosoftPlatformCryptoProvider === true && contract.targetWindowsBaseline?.requiresBfeBootStartCoverage === true && contract.targetWindowsBaseline?.requiresLocalSystemService === true && contract.targetWindowsBaseline?.requiresSignedKernelDriversIfAny === true),
  check('package acceptance requires signed install/update/rollback/repair/uninstall and SBOM evidence', allTrue(contract.packageAcceptanceRequired, packageKeys)),
  check('package acceptance keys exactly match the Windows client release contract', recordKeysMatchExactly(contract.packageAcceptanceRequired, packageKeys)),
  check('identity acceptance forbids PFX/password prompts and requires TPM/RA, lifecycle, CRL/OCSP, OIDC/MFA, and broker bridge evidence', allTrue(contract.identityCertificateAcceptanceRequired, identityKeys)),
  check('identity/certificate acceptance keys exactly match the Windows client release contract', recordKeysMatchExactly(contract.identityCertificateAcceptanceRequired, identityKeys)),
  check('network bypass acceptance requires WFP pre-readiness, early boot, ACL, leak, churn, local-admin, protected DNS, and disconnect evidence', allTrue(contract.networkBypassAcceptanceRequired, bypassKeys)),
  check('network bypass acceptance keys exactly match the Windows client release contract', recordKeysMatchExactly(contract.networkBypassAcceptanceRequired, bypassKeys)),
  check('tunnel acceptance requires reviewed IKEv2/IPsec, exact gateway binding, failover assertion, packet path, XFRM/rekey/reconnect/revocation evidence', allTrue(contract.tunnelAcceptanceRequired, tunnelKeys)),
  check('tunnel acceptance keys exactly match the Windows client release contract', recordKeysMatchExactly(contract.tunnelAcceptanceRequired, tunnelKeys)),
  check('retained evidence names signed package, WFP, TPM, certificate, IdP, tunnel, reconnect, and release approval reports', Boolean(contract.retainedEvidence?.signedMsiVerificationReport && contract.retainedEvidence?.authenticodePublisherReport && contract.retainedEvidence?.installRepairUpdateRollbackUninstallReport && contract.retainedEvidence?.earlyBootBfeWfpReport && contract.retainedEvidence?.wfpBypassAndLeakReport && contract.retainedEvidence?.tpmAikAttestationReport && contract.retainedEvidence?.deviceCertificateLifecycleReport && contract.retainedEvidence?.productionOidcMfaReport && contract.retainedEvidence?.ikev2IpsecPacketPathReport && contract.retainedEvidence?.reconnectStormAndRekeyReport && contract.retainedEvidence?.signedReleaseApproval)),
  check('retained Windows release evidence artifact names are unique', new Set(retainedEvidenceArtifactValues).size === retainedEvidenceArtifactValues.length),
  check('retained Windows release evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds', forbiddenSecretBundleEvidenceArtifacts.length === 0),
  check('client README permits only labeled local validation while production signing and deployment remain blocked', /explicitly labeled local classical validation MSI/u.test(clientReadme) && /before an MSI may be production-signed or installed outside that\s+time-bounded same-LAN validation/u.test(clientReadme) && /sign every\s+executable\/MSI\/driver/u.test(clientReadme)),
  check('client README states no PFX importer or bundle password exists', /There is no PFX importer\s+or bundle password/u.test(clientReadme)),
  check('strongSwan architecture keeps IKEv2/IPsec and TPM-backed device key boundaries explicit', /IKEv2\/IPsec tunnel/u.test(strongSwanArchitecture) && /TPM-backed device certificate/u.test(strongSwanArchitecture)),
  check('client README keeps early-boot BFE and independent WFP bypass testing as release blockers', /early-boot\/boot-time coverage/u.test(clientReadme) && /independent target WFP object ACL repair\/readback evidence/u.test(clientReadme)),
  check('end-to-end guide forbids signing or installing MSI before production stop conditions pass', /Do not sign or install the Windows MSI/u.test(endToEndGuide)),
  check('PQC architecture requires TPM/device proof, protected DNS, WFP no-bypass, strongSwan gateway binding, and revocation', /TPM/u.test(pqcArchitecture) && /protected DNS/u.test(pqcArchitecture) && /Windows Filtering Platform/u.test(pqcArchitecture) && /strongSwan gateway/u.test(pqcArchitecture) && /revoked/u.test(pqcArchitecture)),
  check('status page records no Windows MSI is approved for deployment', /no Windows MSI is approved for deployment/u.test(status)),
  check('status page keeps Windows client production boundaries explicit', /signed MSI\/update\/uninstall execution evidence/u.test(status) && /real DNS\/WFP\/adapter hardware bypass tests/u.test(status) && /target fault-injection proof for retained native WFP operations remain release blockers/u.test(status)),
  check('strongSwan architecture keeps Windows client production architecture in scope', /Windows service/u.test(strongSwanArchitecture) && /IKEv2 client\/profile adapter/u.test(strongSwanArchitecture) && /kernel XFRM\/IPsec/u.test(strongSwanArchitecture) && /TPM/u.test(strongSwanArchitecture)),
  check('installer manifest source enforces signed update, rollback fail-closed, and signed elevated uninstall evidence', /PackageSignatureRequired/u.test(installerManifest) && /ManifestSignatureRequired/u.test(installerManifest) && /RollbackKeepsFailClosedUntilPreviousPolicyVerified/u.test(installerManifest) && /RequiresElevatedSignedUninstaller/u.test(installerManifest)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.windows-client-release-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    package_acceptance_requirements: countTrue(contract.packageAcceptanceRequired),
    identity_certificate_acceptance_requirements: countTrue(contract.identityCertificateAcceptanceRequired),
    network_bypass_acceptance_requirements: countTrue(contract.networkBypassAcceptanceRequired),
    tunnel_acceptance_requirements: countTrue(contract.tunnelAcceptanceRequired),
    retained_evidence_artifacts: retainedEvidenceArtifactValues.length,
    unique_retained_evidence_artifacts: new Set(retainedEvidenceArtifactValues).size,
    forbidden_secret_bundle_retained_artifacts: forbiddenSecretBundleEvidenceArtifacts.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local Windows client release acceptance guard. It proves the shipped contract and runbooks retain the signed MSI/update/uninstall, TPM/RA, OIDC/MFA, WFP no-bypass, IKEv2/IPsec, failover, and leak-test evidence required before distributing the VPN client. It does not replace signed package execution, target Windows/TPM hardware, production IdP, target packet path, or independent bypass testing.',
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
