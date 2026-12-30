import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import {
  requiredApprovals,
  requiredInvariants,
  requiredLiveEvidence,
  requiredRetainedProductionDossierArtifacts,
  requiredStaticGuardEvidence,
} from './production-dossier-contract.mjs';
import { productionProductRequirementTraceability } from './production-product-requirement-traceability.mjs';
import { productionStopConditionCoverage } from './production-stop-condition-coverage.mjs';
import { documentationChapter } from '../lib/documentation.mjs';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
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
  chartHelpers: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', '_helpers.tpl'),
  productionGuard: resolve(root, 'deploy', 'kubernetes', 'validation', 'validate-production-guard.ps1'),
  productionDossierContract: resolve(root, 'scripts', 'assurance', 'production-dossier-contract.mjs'),
  productionDossierArtifactSetAssembler: resolve(root, 'scripts', 'assurance', 'assemble-production-dossier-artifact-set.mjs'),
  productionDossierLiveEvidenceReadiness: resolve(root, 'scripts', 'assurance', 'write-production-dossier-live-evidence-readiness.mjs'),
  artifactCustodyVerifier: resolve(root, 'scripts', 'assurance', 'verify-production-dossier-artifact-custody.ps1'),
  staticGuardEvidenceVerifier: resolve(root, 'scripts', 'assurance', 'verify-production-dossier-static-guard-evidence.ps1'),
  signerPolicyExample: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-dossier-signer-policy.example.json'),
  signerPolicyVerifier: resolve(root, 'scripts', 'assurance', 'verify-production-dossier-signer-policy.ps1'),
  productionDossierVerificationSuite: resolve(root, 'scripts', 'assurance', 'run-production-dossier-verification-suite.ps1'),
  productionDossierVerificationSuiteProof: resolve(root, 'scripts', 'assurance', 'run-production-dossier-verification-suite-proof.mjs'),
  productionPromotionPreflightGuard: resolve(root, 'scripts', 'assurance', 'run-production-promotion-preflight-guard.mjs'),
  targetPacketPathEvidenceBundleVerifier: resolve(root, 'scripts', 'assurance', 'verify-target-packet-path-evidence-bundle.mjs'),
  signatureReportGenerationExample: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-dossier-signature-report-generation.example.json'),
  signatureReportSetWriter: resolve(root, 'scripts', 'assurance', 'write-production-dossier-signature-report-set.ps1'),
  signatureReportPolicyExample: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-dossier-signature-report-policy.example.json'),
  signatureReportWriter: resolve(root, 'scripts', 'assurance', 'write-production-dossier-signature-report.ps1'),
  signatureReportVerifier: resolve(root, 'scripts', 'assurance', 'verify-production-dossier-signature-reports.ps1'),
  localProofPack: resolve(root, 'scripts', 'assurance', 'run-local-proof-pack.ps1'),
  manifestWriter: resolve(root, 'scripts', 'assurance', 'write-demo-evidence-manifest.ps1'),
  manifestVerifier: resolve(root, 'scripts', 'assurance', 'verify-demo-evidence-manifest.ps1'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `production-acceptance-dossier-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function countStringMapValues(record) {
  return Object.values(record ?? {}).filter((value) => typeof value === 'string' && value.length > 0).length;
}

function countEvidenceRecords(record) {
  return Object.values(record ?? {}).filter((value) => typeof value === 'object' && value !== null).length;
}

function countTrue(record) {
  return Object.values(record ?? {}).filter(Boolean).length;
}

function requireStrings(record, names) {
  return names.every((name) => typeof record?.[name] === 'string' && record[name].length > 0);
}

function requireTrue(record, names) {
  return names.every((name) => record?.[name] === true);
}

function exactStringSet(values, expected) {
  const actualValues = [...values].map(String);
  const expectedValues = [...expected].map(String);
  const actualSet = new Set(actualValues);
  const expectedSet = new Set(expectedValues);
  return actualValues.length === actualSet.size && actualSet.size === expectedSet.size && expectedValues.every((value) => actualSet.has(value));
}

function recordKeysMatchExactly(record, names) {
  return exactStringSet(Object.keys(record ?? {}), names);
}

function isPlaceholder(value) {
  return typeof value === 'string' && value.startsWith('CHANGE_ME');
}

function isSha256OrPlaceholder(value) {
  return isPlaceholder(value) || (typeof value === 'string' && /^[a-f0-9]{64}$/iu.test(value));
}

function retainedDossierArtifactLooksLikeSecretBundle(value) {
  return /(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|password[-_]?bundle|secret[-_]?(?:material|bundle)|raw[-_]?(?:key|seed|secret)|exported[-_]?key)(?![a-z0-9])/iu.test(
    String(value),
  );
}

function requireEvidenceRecords(record, names) {
  return names.every((name) => {
    const evidence = record?.[name];
    return (
      typeof evidence === 'object' &&
      evidence !== null &&
      typeof evidence.id === 'string' &&
      evidence.id.length > 0 &&
      typeof evidence.artifact === 'string' &&
      evidence.artifact.length > 0 &&
      isSha256OrPlaceholder(evidence.sha256) &&
      typeof evidence.signature === 'string' &&
      evidence.signature.length > 0 &&
      typeof evidence.signedBy === 'string' &&
      evidence.signedBy.length > 0 &&
      typeof evidence.acceptedAtUtc === 'string' &&
      evidence.acceptedAtUtc.length > 0 &&
      evidence.result === 'pass'
    );
  });
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  chartHelpers,
  productionGuard,
  productionDossierContract,
  productionDossierArtifactSetAssembler,
  productionDossierLiveEvidenceReadiness,
  artifactCustodyVerifier,
  staticGuardEvidenceVerifier,
  signerPolicyExampleSource,
  signerPolicyVerifier,
  productionDossierVerificationSuite,
  productionDossierVerificationSuiteProof,
  productionPromotionPreflightGuard,
  targetPacketPathEvidenceBundleVerifier,
  signatureReportGenerationExampleSource,
  signatureReportSetWriter,
  signatureReportPolicyExampleSource,
  signatureReportWriter,
  signatureReportVerifier,
  localProofPack,
  manifestWriter,
  manifestVerifier,
  kubernetesReadme,
  endToEndGuide,
  status,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.chartHelpers, 'utf8'),
  readFile(files.productionGuard, 'utf8'),
  readFile(files.productionDossierContract, 'utf8'),
  readFile(files.productionDossierArtifactSetAssembler, 'utf8'),
  readFile(files.productionDossierLiveEvidenceReadiness, 'utf8'),
  readFile(files.artifactCustodyVerifier, 'utf8'),
  readFile(files.staticGuardEvidenceVerifier, 'utf8'),
  readFile(files.signerPolicyExample, 'utf8'),
  readFile(files.signerPolicyVerifier, 'utf8'),
  readFile(files.productionDossierVerificationSuite, 'utf8'),
  readFile(files.productionDossierVerificationSuiteProof, 'utf8'),
  readFile(files.productionPromotionPreflightGuard, 'utf8'),
  readFile(files.targetPacketPathEvidenceBundleVerifier, 'utf8'),
  readFile(files.signatureReportGenerationExample, 'utf8'),
  readFile(files.signatureReportSetWriter, 'utf8'),
  readFile(files.signatureReportPolicyExample, 'utf8'),
  readFile(files.signatureReportWriter, 'utf8'),
  readFile(files.signatureReportVerifier, 'utf8'),
  readFile(files.localProofPack, 'utf8'),
  readFile(files.manifestWriter, 'utf8'),
  readFile(files.manifestVerifier, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`production acceptance dossier is not valid JSON: ${error.message}`);
}

const retainedArtifacts = contract.retainedProductionDossierArtifacts ?? [];
const forbiddenSecretBundleRetainedDossierArtifacts = retainedArtifacts.filter(retainedDossierArtifactLooksLikeSecretBundle);
const expectedStopConditionNumbers = Array.from({ length: 10 }, (_, index) => index + 1);
const coveredStopConditionNumbers = productionStopConditionCoverage.map((item) => item.number);
const unmappedStopConditions = expectedStopConditionNumbers.filter((number) => !coveredStopConditionNumbers.includes(number));
const duplicateStopConditionNumbers = coveredStopConditionNumbers.filter(
  (number, index) => coveredStopConditionNumbers.indexOf(number) !== index,
);
const stopConditionChapter = documentationChapter(status, 'ref-demo-29-vpn-firewall-implementation-status');
const statusStopConditionNumbers = [...stopConditionChapter.matchAll(/^(\d+)\. /gmu)].map((match) => Number(match[1]));
const productRequirementTraceability = [
  {
    id: 'admin-controlled-devices-users-applications',
    summary: 'Administrator controls registered devices, users, application access, revocation, and privileged administration boundaries.',
    stopConditions: [1, 2, 5, 7, 10],
    staticGuardEvidence: [
      'adminControlPlaneAcceptanceGuard',
      'externalAccessContractGuard',
      'gatewayFleetLifecycleAcceptanceGuard',
      'productionIdentityPkiAcceptanceGuard',
      'windowsClientProductionPromotionGuard',
    ],
    liveEvidence: [
      'adminJumpHostDevicePostureReport',
      'gatewayFleetLifecycleFailoverReport',
      'idpMfaClaimAcceptanceReport',
      'windowsClientProductionPromotionReport',
    ],
    invariants: [
      'adminPortalRestrictedToAdminCidrs',
      'gatewayEndpointsAreUniqueAndGatewayIdBound',
      'signedWindowsClientPackageApproved',
    ],
    retainedArtifacts: [
      'gateway-fleet-lifecycle-evidence.tar.zst',
      'windows-client-production-promotion-evidence.tar.zst',
      'signed-customer-acceptance.pdf',
    ],
  },
  {
    id: 'no-direct-protected-application-access',
    summary: 'Protected applications are reachable only through the tunnel/firewall path; direct VIP, backend, LAN, admin, and infrastructure paths are denied.',
    stopConditions: [2, 3, 4, 6, 8],
    staticGuardEvidence: [
      'externalAccessContractGuard',
      'targetPacketPathAcceptanceGuard',
      'targetPacketPathEvidenceBundleVerification',
      'linuxDataplaneCommissioningGuard',
      'windowsClientBypassAcceptanceGuard',
      'windowsClientAppGuardDnsAcceptanceGuard',
    ],
    liveEvidence: [
      'physicalNoBypassMatrixReport',
      'linuxGatewayFirewallTargetHostReport',
      'strongSwanIpsecTargetPacketPathReport',
      'windowsClientTpmWfpBypassReport',
      'windowsClientHardwareBypassMatrixReport',
    ],
    invariants: ['protectedApplicationsHaveNoDirectBypass', 'nodeResidentSystemdFirewallOnly'],
    retainedArtifacts: [
      'physical-no-bypass-evidence.tar.zst',
      'packet-path-and-ipsec-evidence.tar.zst',
      'windows-client-hardware-bypass-evidence.tar.zst',
    ],
  },
  {
    id: 'no-pfx-passwordless-tpm-enrollment',
    summary: 'Windows client enrollment uses TPM-backed CSR/lifecycle flows only; no PFX, private-key export, bundle password, or certificate password prompt is allowed in production.',
    stopConditions: [1, 2, 3],
    staticGuardEvidence: [
      'windowsClientCommissioningGuard',
      'windowsClientInstallerEnrollmentAcceptanceGuard',
      'windowsClientReleaseAcceptanceGuard',
      'windowsClientProductionPromotionGuard',
      'productionIdentityPkiAcceptanceGuard',
    ],
    liveEvidence: [
      'windowsClientSignedInstallerReport',
      'windowsClientInstallerEnrollmentReport',
      'windowsClientProductionPromotionReport',
      'idpMfaClaimAcceptanceReport',
    ],
    invariants: ['csrOnlyNoPfxClientEnrollment', 'signedWindowsClientPackageApproved'],
    retainedArtifacts: [
      'signed-msi-and-driver-evidence.tar.zst',
      'windows-client-installer-enrollment-evidence.tar.zst',
      'windows-client-production-promotion-evidence.tar.zst',
    ],
  },
  {
    id: 'mfa-user-identity-session-binding',
    summary: 'Users authenticate through production IdP/MFA, with device/session binding and signed claim freshness before application access.',
    stopConditions: [1, 2, 7],
    staticGuardEvidence: [
      'productionIdentityPkiAcceptanceGuard',
      'adminControlPlaneAcceptanceGuard',
      'windowsClientProductionPromotionGuard',
      'brokerEdgeMtlsCrlAcceptanceGuard',
    ],
    liveEvidence: [
      'idpMfaClaimAcceptanceReport',
      'windowsClientProductionPromotionReport',
      'brokerEdgeMtlsCrlRolloverReport',
    ],
    invariants: ['csrOnlyNoPfxClientEnrollment', 'adminPortalRestrictedToAdminCidrs'],
    retainedArtifacts: [
      'broker-edge-mtls-crl-evidence.tar.zst',
      'windows-client-production-promotion-evidence.tar.zst',
      'external-ha-services-evidence.tar.zst',
    ],
  },
  {
    id: 'secure-encrypted-tunnel-key-rotation',
    summary: 'VPN tunnel uses approved IKEv2/IPsec crypto profile, QRNG-as-entropy-source policy, rekey/rotation evidence, ACK rotation, and revocation rollover.',
    stopConditions: [4, 6, 7, 10],
    staticGuardEvidence: [
      'entropyKeyRotationAcceptanceGuard',
      'targetPacketPathAcceptanceGuard',
      'gatewayFleetLifecycleAcceptanceGuard',
      'brokerEdgeMtlsCrlAcceptanceGuard',
      'targetPacketPathEvidenceBundleVerification',
    ],
    liveEvidence: [
      'strongSwanIpsecTargetPacketPathReport',
      'brokerEdgeMtlsCrlRolloverReport',
      'hsmCaCrlOcspRevocationReport',
      'vpnHa300UserFailoverSoakReport',
    ],
    invariants: ['protectedApplicationsHaveNoDirectBypass', 'monitoringAlertsAndAuditRetentionEnabled'],
    retainedArtifacts: [
      'packet-path-and-ipsec-evidence.tar.zst',
      'broker-edge-mtls-crl-evidence.tar.zst',
      'security-assurance-and-key-ceremony-evidence.tar.zst',
    ],
  },
  {
    id: 'high-availability-300-users',
    summary: 'VPN gateway/firewall fleet supports at least 300 concurrent users after one gateway/firewall loss with N+1 capacity and soak evidence.',
    stopConditions: [4, 5, 6, 7],
    staticGuardEvidence: [
      'kubeadmHaBootstrapGuard',
      'linuxDataplaneCommissioningGuard',
      'vpnHaTrafficAcceptanceGuard',
      'gatewayFleetLifecycleAcceptanceGuard',
      'targetPacketPathAcceptanceGuard',
    ],
    liveEvidence: [
      'vpnHa300UserFailoverSoakReport',
      'gatewayFleetLifecycleFailoverReport',
      'threeControlPlaneApiFailoverReport',
      'strongSwanIpsecTargetPacketPathReport',
    ],
    invariants: [
      'gatewayEndpointsAreUniqueAndGatewayIdBound',
      'protectedApplicationsHaveNoDirectBypass',
      'monitoringAlertsAndAuditRetentionEnabled',
    ],
    retainedArtifacts: [
      'gateway-fleet-lifecycle-evidence.tar.zst',
      'packet-path-and-ipsec-evidence.tar.zst',
      'external-ha-services-evidence.tar.zst',
    ],
  },
  {
    id: 'onprem-kubernetes-ha-and-external-services',
    summary: 'On-prem deployment requires HA Kubernetes control plane, external HA PostgreSQL, CA/CRL/OCSP, IdP/MFA, DNS/NTP, registry, monitoring, backup, and no-bypass networking.',
    stopConditions: [5, 7, 8, 9],
    staticGuardEvidence: [
      'kubeadmHaBootstrapGuard',
      'onpremDependenciesCommissioningGuard',
      'externalHaServicesAcceptanceGuard',
      'externalAccessContractGuard',
      'offlineSupplyChainAcceptanceGuard',
      'operationsResilienceAcceptanceGuard',
    ],
    liveEvidence: [
      'externalHaServicesAcceptanceReport',
      'externalPostgresHaRestoreReport',
      'threeControlPlaneApiFailoverReport',
      'physicalNoBypassMatrixReport',
      'backupRestoreDrillReport',
      'siemWormAuditExportReport',
    ],
    invariants: [
      'helmDeploymentStageProduction',
      'kubernetesManagedDataplaneRejectedInProduction',
      'adminPortalRestrictedToAdminCidrs',
      'monitoringAlertsAndAuditRetentionEnabled',
    ],
    retainedArtifacts: [
      'external-ha-services-evidence.tar.zst',
      'backup-restore-drill-evidence.tar.zst',
      'siem-worm-audit-export.tar.zst',
      'production-promotion-preflight-guard.json',
    ],
  },
  {
    id: 'offline-production-promotion-custody',
    summary: 'Production promotion requires digest-pinned offline artifacts, SBOM/provenance/signatures, artifact custody, static guard evidence, live signatures, and signed owner acceptance.',
    stopConditions: [9, 10],
    staticGuardEvidence: [
      'offlineSupplyChainAcceptanceGuard',
      'productionPromotionPreflightGuard',
      'productionIdentityPkiAcceptanceGuard',
      'securityAssuranceAcceptanceGuard',
    ],
    liveEvidence: [
      'offlineSupplyChainSignatureSbomReport',
      'threatModelPenetrationTestReport',
      'securityAssuranceKeyCeremonyFailureDrillReport',
    ],
    approvals: [
      'customerOwnerSigned',
      'securityOwnerSigned',
      'platformOwnerSigned',
      'rollbackOwnerSigned',
    ],
    invariants: [
      'helmAcceptanceEvidenceManifestSha256MatchesDossier',
      'rollbackAndBreakGlassRunbooksApproved',
      'monitoringAlertsAndAuditRetentionEnabled',
    ],
    retainedArtifacts: [
      'production-dossier-artifact-custody-report.json',
      'production-dossier-static-guard-evidence-report.json',
      'production-dossier-signature-reports.tar.zst',
      'offline-supply-chain-acceptance.site.json',
      'signed-customer-acceptance.pdf',
    ],
  },
];

function countCoverageLinks(property) {
  return productionStopConditionCoverage.reduce((total, item) => total + (item[property]?.length ?? 0), 0);
}

function coverageReferencesKnown(property, knownItems) {
  const known = new Set(knownItems);
  return productionStopConditionCoverage.every((item) => (item[property] ?? []).every((name) => known.has(name)));
}

function coverageArtifactsRetained() {
  const retained = new Set(retainedArtifacts);
  return productionStopConditionCoverage.every((item) =>
    (item.retainedArtifacts ?? []).every((artifact) => retained.has(artifact) && !retainedDossierArtifactLooksLikeSecretBundle(artifact)),
  );
}

function traceabilityReferencesKnown(property, knownItems) {
  const known = new Set(knownItems);
  return productRequirementTraceability.every((item) => (item[property] ?? []).every((name) => known.has(name)));
}

function traceabilityArtifactsRetained() {
  const retained = new Set(retainedArtifacts);
  return productRequirementTraceability.every((item) =>
    (item.retainedArtifacts ?? []).every((artifact) => retained.has(artifact) && !retainedDossierArtifactLooksLikeSecretBundle(artifact)),
  );
}

function traceabilityStopConditionsKnown() {
  const known = new Set(expectedStopConditionNumbers);
  return productRequirementTraceability.every((item) =>
    (item.stopConditions ?? []).length > 0 && item.stopConditions.every((number) => known.has(number)),
  );
}

function countRequirementTraceabilityLinks(property) {
  return productRequirementTraceability.reduce((total, item) => total + (item[property]?.length ?? 0), 0);
}

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.production-acceptance-dossier.v1'),
  check('completed site dossier contains no CHANGE_ME or PENDING sentinels when required', !options.requireNoSentinels || (!contractSource.includes('CHANGE_ME') && !contractSource.includes('PENDING_ACCEPTANCE'))),
  check('site section records production deployment stage and non-pending acceptance evidence', contract.site?.deploymentStage === 'production' && typeof contract.site?.acceptanceEvidenceId === 'string' && contract.site.acceptanceEvidenceId.length >= 12 && contract.site.acceptanceEvidenceId !== 'PENDING_ACCEPTANCE'),
  check('site section records the verified acceptance evidence manifest SHA-256 used by Helm', isSha256OrPlaceholder(contract.site?.acceptanceEvidenceManifestSha256)),
  check('release candidate records version, source, chart, offline bundle, and local proof manifest', requireStrings(contract.releaseCandidate, ['releaseVersion', 'sourceRevision', 'chartPackageSha256', 'offlineBundleId', 'offlineBundleSha256', 'demoEvidenceManifestSha256'])),
  check('all owner approvals are required', requireTrue(contract.signedApprovalsRequired, requiredApprovals)),
  check('owner approval keys exactly match the shared production dossier contract', recordKeysMatchExactly(contract.signedApprovalsRequired, requiredApprovals)),
  check('all static guard evidence IDs are required', requireStrings(contract.staticGuardEvidenceRequired, requiredStaticGuardEvidence)),
  check('static guard evidence keys exactly match the shared production dossier contract', recordKeysMatchExactly(contract.staticGuardEvidenceRequired, requiredStaticGuardEvidence)),
  check('all live acceptance evidence records include id, artifact, sha256, signature, signer, accepted time, and pass result', requireEvidenceRecords(contract.liveAcceptanceEvidenceRequired, requiredLiveEvidence)),
  check('live acceptance evidence keys exactly match the shared production dossier contract', recordKeysMatchExactly(contract.liveAcceptanceEvidenceRequired, requiredLiveEvidence)),
  check('all production promotion invariants are required', requireTrue(contract.productionPromotionInvariantsRequired, requiredInvariants)),
  check('production promotion invariant keys exactly match the shared production dossier contract', recordKeysMatchExactly(contract.productionPromotionInvariantsRequired, requiredInvariants)),
  check('status page retains exactly ten numbered production stop conditions and the operator promotion boundary', statusStopConditionNumbers.length === 10 && expectedStopConditionNumbers.every((number) => statusStopConditionNumbers.includes(number)) && /Promotion is blocked until all of the following are complete:/u.test(status) && /Only after these gates pass may an operator set/u.test(status)),
  check('production stop-condition coverage maps exactly the ten status blockers with no duplicate or unmapped blocker numbers', productionStopConditionCoverage.length === 10 && duplicateStopConditionNumbers.length === 0 && unmappedStopConditions.length === 0),
  check('every production stop condition is linked to at least one live evidence record and every linked live/static/invariant/approval reference is part of the dossier contract', productionStopConditionCoverage.every((item) => (item.liveEvidence?.length ?? 0) > 0) && coverageReferencesKnown('liveEvidence', requiredLiveEvidence) && coverageReferencesKnown('staticGuardEvidence', requiredStaticGuardEvidence) && coverageReferencesKnown('invariants', requiredInvariants) && coverageReferencesKnown('approvals', requiredApprovals)),
  check('production stop-condition retained artifacts are present in the dossier and do not imply secret bundle, private-key, raw-seed, password-bundle, or exported-key custody', coverageArtifactsRetained()),
  check('product requirement traceability maps admin/device/user/application control, no-direct-access, no-PFX enrollment, MFA, encrypted tunnel rotation, 300-user HA, on-prem HA, and offline custody promises', productRequirementTraceability.length === 8 && productRequirementTraceability.every((item) => typeof item.id === 'string' && typeof item.summary === 'string' && (item.staticGuardEvidence?.length ?? 0) > 0 && (item.liveEvidence?.length ?? 0) > 0 && (item.invariants?.length ?? 0) > 0 && (item.retainedArtifacts?.length ?? 0) > 0)),
  check('product requirement traceability matches the shared production product requirement contract', JSON.stringify(productRequirementTraceability) === JSON.stringify(productionProductRequirementTraceability)),
  check('product requirement traceability references only known stop conditions, static guards, live evidence, approvals, invariants, and retained artifacts', traceabilityStopConditionsKnown() && traceabilityReferencesKnown('staticGuardEvidence', requiredStaticGuardEvidence) && traceabilityReferencesKnown('liveEvidence', requiredLiveEvidence) && traceabilityReferencesKnown('approvals', requiredApprovals) && traceabilityReferencesKnown('invariants', requiredInvariants) && traceabilityArtifactsRetained()),
  check('retained dossier artifacts include signed acceptance, every static guard site contract, signature-report policy inputs, no-bypass, packet, audit, MSI, backup, and rollback evidence', requiredRetainedProductionDossierArtifacts.every((artifact) => retainedArtifacts.includes(artifact))),
  check('retained dossier artifacts exactly match the shared production dossier contract with no unknown custody entries', exactStringSet(retainedArtifacts, requiredRetainedProductionDossierArtifacts)),
  check('retained production dossier artifact names are unique', new Set(retainedArtifacts).size === retainedArtifacts.length),
  check('retained production dossier artifact names do not imply PFX, PKCS#12, private keys, client bundles, password bundles, secret bundles, raw keys, raw seeds, raw secrets, or exported keys', forbiddenSecretBundleRetainedDossierArtifacts.length === 0),
  check('Helm production validation rejects pending acceptance evidence', /deploymentStage "production"/u.test(chartHelpers) && /PENDING_ACCEPTANCE/u.test(chartHelpers) && /production requires a commissioned acceptance-evidence identifier/u.test(chartHelpers)),
  check('Helm production validation requires manifest hash and rejects placeholder evidence hash', /acceptanceEvidenceManifestSha256/u.test(chartHelpers) && /production requires a non-placeholder acceptance evidence manifest SHA-256/u.test(chartHelpers)),
  check('production guard proves pending evidence, placeholder manifest hash, and Kubernetes-managed data plane are rejected', /acceptanceEvidenceId=PENDING_ACCEPTANCE/u.test(productionGuard) && /acceptanceEvidenceManifestSha256=0000000000000000000000000000000000000000000000000000000000000000/u.test(productionGuard) && /production requires the node-resident systemd firewall ordering/u.test(productionGuard) && /\$hostNetworkCount -eq 0/u.test(productionGuard) && /\$daemonSetCount -eq 0/u.test(productionGuard)),
  check('shared production dossier contract source owns static guard, live evidence, approval, invariant, and retained-artifact key lists used by the guard', /requiredStaticGuardEvidence/u.test(productionDossierContract) && /requiredLiveEvidence/u.test(productionDossierContract) && /requiredApprovals/u.test(productionDossierContract) && /requiredInvariants/u.test(productionDossierContract) && /requiredRetainedProductionDossierArtifacts/u.test(productionDossierContract) && requiredStaticGuardEvidence.every((name) => productionDossierContract.includes(name)) && requiredLiveEvidence.every((name) => productionDossierContract.includes(name)) && requiredApprovals.every((name) => productionDossierContract.includes(name)) && requiredInvariants.every((name) => productionDossierContract.includes(name)) && requiredRetainedProductionDossierArtifacts.every((name) => productionDossierContract.includes(name))),
  check('production dossier artifact-set assembler requires the exact shared static/live/retained contract before copying every referenced artifact into one local root and running custody verification', /secure-transmission\.production-dossier-artifact-set-assembly\.v1/u.test(productionDossierArtifactSetAssembler) && /production-dossier-contract\.mjs/u.test(productionDossierArtifactSetAssembler) && /requiredStaticGuardEvidence/u.test(productionDossierArtifactSetAssembler) && /requiredLiveEvidence/u.test(productionDossierArtifactSetAssembler) && /requiredRetainedProductionDossierArtifacts/u.test(productionDossierArtifactSetAssembler) && /assertExactProductionDossierArtifactContract/u.test(productionDossierArtifactSetAssembler) && /keys must exactly match the shared production dossier contract/u.test(productionDossierArtifactSetAssembler) && /list must exactly match the shared production dossier contract/u.test(productionDossierArtifactSetAssembler) && /staticGuardEvidenceRequired/u.test(productionDossierArtifactSetAssembler) && /liveAcceptanceEvidenceRequired/u.test(productionDossierArtifactSetAssembler) && /retainedProductionDossierArtifacts/u.test(productionDossierArtifactSetAssembler) && /verify-production-dossier-artifact-custody\.ps1/u.test(productionDossierArtifactSetAssembler) && /duplicate source matches for required production dossier artifact/u.test(productionDossierArtifactSetAssembler) && /forbiddenSecretBundlePattern/u.test(productionDossierArtifactSetAssembler) && /--allow-non-production-source-directories/u.test(productionDossierArtifactSetAssembler) && /commissioned production artifact staging directories/u.test(productionDossierArtifactSetAssembler) && /local-proof-pack-\[\^\/\]\+/u.test(productionDossierArtifactSetAssembler) && /must not reference the live report artifact itself/u.test(productionDossierArtifactSetAssembler) && /\(\?<!\[a-z0-9\]\)/u.test(productionDossierArtifactSetAssembler) && /\(\?!\[a-z0-9\]\)/u.test(productionDossierArtifactSetAssembler)),
  check('production dossier artifact-set assembler source-locks mandatory JSON live reports with non-empty semantic evidenceArtifacts', /must be a JSON report retaining evidenceArtifacts/u.test(productionDossierArtifactSetAssembler) && /must parse as JSON before semantic evidenceArtifacts discovery/u.test(productionDossierArtifactSetAssembler) && /evidenceArtifacts must be an object/u.test(productionDossierArtifactSetAssembler) && /evidenceArtifacts must retain at least one semantic artifact/u.test(productionDossierArtifactSetAssembler)),
  check('production dossier live-evidence readiness writer reports exact shared live-evidence contract drift, semantic critical live-report checks with distinct non-self-referential retained evidence artifacts, parsed admin control-plane, identity/PKI, broker-edge mTLS/CRL, gateway fleet lifecycle, Linux dataplane, packet-path, HA, no-bypass, and Windows enrollment guard bindings, missing live artifacts, signature reports, reported live-artifact path binding, detached signatures, signer mappings, generation entries, bounded freshness, duplicate paths, boundary-aware secret material, static/demo signature material, and stop-condition live-evidence readiness without replacing final gates', /secure-transmission\.production-dossier-live-evidence-readiness\.v1/u.test(productionDossierLiveEvidenceReadiness) && /liveAcceptanceEvidenceRequired/u.test(productionDossierLiveEvidenceReadiness) && /requiredLiveEvidence/u.test(productionDossierLiveEvidenceReadiness) && /exactSharedLiveEvidenceContractCheck/u.test(productionDossierLiveEvidenceReadiness) && /keys exactly match the shared production dossier contract/u.test(productionDossierLiveEvidenceReadiness) && /semanticLiveEvidenceRequirements/u.test(productionDossierLiveEvidenceReadiness) && /addSemanticLiveEvidenceChecks/u.test(productionDossierLiveEvidenceReadiness) && /semantic live-evidence artifact records required production booleans/u.test(productionDossierLiveEvidenceReadiness) && /semantic live-evidence artifact records required production thresholds/u.test(productionDossierLiveEvidenceReadiness) && /requiredEvidenceArtifacts/u.test(productionDossierLiveEvidenceReadiness) && /inspectSemanticEvidenceArtifactRefs/u.test(productionDossierLiveEvidenceReadiness) && /semantic live-evidence artifact has evidenceArtifacts map/u.test(productionDossierLiveEvidenceReadiness) && /semantic live-evidence artifact retained evidence artifact paths are unique/u.test(productionDossierLiveEvidenceReadiness) && /is not the live report artifact itself/u.test(productionDossierLiveEvidenceReadiness) && /semantic live-evidence artifact retains required evidence artifacts/u.test(productionDossierLiveEvidenceReadiness) && /semantic evidence artifact \$\{evidenceArtifactName\}/u.test(productionDossierLiveEvidenceReadiness) && /adminJumpHostDevicePostureReport/u.test(productionDossierLiveEvidenceReadiness) && /adminControlPlaneAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /adminControlPlaneAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.admin-control-plane-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves administrator device\/control-plane guard summary/u.test(productionDossierLiveEvidenceReadiness) && /idpMfaClaimAcceptanceReport/u.test(productionDossierLiveEvidenceReadiness) && /productionIdentityPkiAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /productionIdentityPkiAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.production-identity-pki-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves MFA admin\/user\/device access guard summary/u.test(productionDossierLiveEvidenceReadiness) && /brokerEdgeMtlsCrlRolloverReport/u.test(productionDossierLiveEvidenceReadiness) && /brokerEdgeMtlsCrlAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /brokerEdgeMtlsCrlAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.broker-edge-mtls-crl-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves broker edge mTLS\/CRL rollover guard summary/u.test(productionDossierLiveEvidenceReadiness) && /gatewayFleetLifecycleFailoverReport/u.test(productionDossierLiveEvidenceReadiness) && /gatewayFleetLifecycleAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /gatewayFleetLifecycleAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.gateway-fleet-lifecycle-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves gateway fleet lifecycle HA guard summary/u.test(productionDossierLiveEvidenceReadiness) && /linuxGatewayFirewallTargetHostReport/u.test(productionDossierLiveEvidenceReadiness) && /linuxDataplaneCommissioningGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /linuxDataplaneCommissioningGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.linux-dataplane-commissioning-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves Linux gateway\/firewall dataplane guard summary/u.test(productionDossierLiveEvidenceReadiness) && /strongSwanIpsecTargetPacketPathReport/u.test(productionDossierLiveEvidenceReadiness) && /targetPacketPathBundleVerification/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.target-packet-path-evidence-bundle-verification\.v1/u.test(productionDossierLiveEvidenceReadiness) && /hash-binds the complete packet-path artifact set/u.test(productionDossierLiveEvidenceReadiness) && /vpnHa300UserFailoverSoakReport/u.test(productionDossierLiveEvidenceReadiness) && /vpnHaTrafficAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.vpn-ha-traffic-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves 300-session N\+1 HA traffic guard summary/u.test(productionDossierLiveEvidenceReadiness) && /externalAccessContractGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.external-access-contract-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves no-bypass external-access guard summary/u.test(productionDossierLiveEvidenceReadiness) && /windowsClientProductionPromotionReport/u.test(productionDossierLiveEvidenceReadiness) && /noPfxNoPasswordProduction/u.test(productionDossierLiveEvidenceReadiness) && /windowsInstallerEnrollmentAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /windowsInstallerEnrollmentAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.windows-client-installer-enrollment-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves no-PFX TPM installer\/enrollment guard summary/u.test(productionDossierLiveEvidenceReadiness) && /signer policy live evidence mapping/u.test(productionDossierLiveEvidenceReadiness) && /signature-verification-report\.v1/u.test(productionDossierLiveEvidenceReadiness) && /signature verification report artifact path matches dossier/u.test(productionDossierLiveEvidenceReadiness) && /signature verification report artifact path does not imply secret material/u.test(productionDossierLiveEvidenceReadiness) && /signature verification report artifact path does not look static\/demo\/proof-pack\/test/u.test(productionDossierLiveEvidenceReadiness) && /signatureArtifact/u.test(productionDossierLiveEvidenceReadiness) && /generation manifest entry/u.test(productionDossierLiveEvidenceReadiness) && /addGenerationManifestSignatureReportBindingChecks/u.test(productionDossierLiveEvidenceReadiness) && /generation entry detached signature artifact matches signature verification report/u.test(productionDossierLiveEvidenceReadiness) && /generation entry keyId matches signature verification report/u.test(productionDossierLiveEvidenceReadiness) && /forbiddenSecretBundlePattern/u.test(productionDossierLiveEvidenceReadiness) && /\(\?<!\[a-z0-9\]\)/u.test(productionDossierLiveEvidenceReadiness) && /\(\?!\[a-z0-9\]\)/u.test(productionDossierLiveEvidenceReadiness) && /maximumEvidenceAgeDays/u.test(productionDossierLiveEvidenceReadiness) && /maximumSignatureReportAgeDays/u.test(productionDossierLiveEvidenceReadiness) && /maximumFutureSkewMs/u.test(productionDossierLiveEvidenceReadiness) && /valid UTC timestamp/u.test(productionDossierLiveEvidenceReadiness) && /is not in the future/u.test(productionDossierLiveEvidenceReadiness) && /is within/u.test(productionDossierLiveEvidenceReadiness) && /maximumAgeLabel/u.test(productionDossierLiveEvidenceReadiness) && /signer-policy role mapping/u.test(productionDossierLiveEvidenceReadiness) && /live evidence IDs are unique/u.test(productionDossierLiveEvidenceReadiness) && /live evidence artifact paths are unique/u.test(productionDossierLiveEvidenceReadiness) && /signature verification report paths are unique/u.test(productionDossierLiveEvidenceReadiness) && /signature verification report path does not look static\/demo\/proof-pack\/test/u.test(productionDossierLiveEvidenceReadiness) && /detached signature artifact path does not look static\/demo\/proof-pack\/test/u.test(productionDossierLiveEvidenceReadiness) && /production-stop-condition-coverage\.mjs/u.test(productionDossierLiveEvidenceReadiness) && /productionStopConditionCoverage/u.test(productionDossierLiveEvidenceReadiness) && /production_stop_conditions_ready/u.test(productionDossierLiveEvidenceReadiness) && /per-stop-condition live-evidence readiness/u.test(productionDossierLiveEvidenceReadiness) && /Read-only production dossier live-evidence readiness checklist/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed Windows app-guard/DNS guard binding', /windowsClientAppGuardDnsReport/u.test(productionDossierLiveEvidenceReadiness) && /windowsClientAppGuardDnsAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /windowsClientAppGuardDnsAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.windows-client-app-guard-dns-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves Windows app-guard\/DNS guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed Windows hardware/WFP bypass guard binding', /windowsClientHardwareBypassMatrixReport/u.test(productionDossierLiveEvidenceReadiness) && /windowsClientBypassAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /windowsClientBypassAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.windows-client-bypass-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves Windows hardware\/WFP bypass guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed Windows client production-promotion guard binding', /windowsClientProductionPromotionReport/u.test(productionDossierLiveEvidenceReadiness) && /windowsClientProductionPromotionGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /windowsClientProductionPromotionGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.windows-client-production-promotion-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves Windows client production-promotion guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed Windows signed-client release guard binding', /windowsClientSignedInstallerReport/u.test(productionDossierLiveEvidenceReadiness) && /windowsClientReleaseAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /windowsClientReleaseAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.windows-client-release-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves Windows signed-client release guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed kubeadm HA bootstrap guard binding', /threeControlPlaneApiFailoverReport/u.test(productionDossierLiveEvidenceReadiness) && /kubeadmHaBootstrapGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /kubeadmHaBootstrapGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.kubeadm-ha-bootstrap-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves kubeadm HA bootstrap topology/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed on-prem dependencies commissioning guard binding', /externalPostgresHaRestoreReport/u.test(productionDossierLiveEvidenceReadiness) && /onpremDependenciesCommissioningGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /onpremDependenciesCommissioningGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.onprem-dependencies-commissioning-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves on-prem dependencies commissioning guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed load-balancer external-access guard binding', /loadBalancerSourceIpAndSniReport/u.test(productionDossierLiveEvidenceReadiness) && /externalAccessContractGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /externalAccessContractGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.external-access-contract-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves no-bypass external-access guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed SIEM operations resilience guard binding', /siemWormAuditExportReport/u.test(productionDossierLiveEvidenceReadiness) && /auditChainAnchored/u.test(productionDossierLiveEvidenceReadiness) && /operationsResilienceAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.operations-resilience-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves operations resilience guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed threat-model security assurance guard binding', /threatModelPenetrationTestReport/u.test(productionDossierLiveEvidenceReadiness) && /penetrationRetestAccepted/u.test(productionDossierLiveEvidenceReadiness) && /securityAssuranceAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.security-assurance-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves security assurance guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed external HA services guard binding', /externalHaServicesAcceptanceReport/u.test(productionDossierLiveEvidenceReadiness) && /externalHaServicesAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /externalHaServicesAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.external-ha-services-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves external HA services guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed operations resilience guard binding', /backupRestoreDrillReport/u.test(productionDossierLiveEvidenceReadiness) && /operationsResilienceAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /operationsResilienceAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.operations-resilience-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves operations resilience guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed security assurance guard binding', /securityAssuranceKeyCeremonyFailureDrillReport/u.test(productionDossierLiveEvidenceReadiness) && /securityAssuranceAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /securityAssuranceAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.security-assurance-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves security assurance guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('production dossier live-evidence readiness writer source-locks parsed offline supply-chain guard binding', /offlineSupplyChainSignatureSbomReport/u.test(productionDossierLiveEvidenceReadiness) && /offlineSupplyChainAcceptanceGuardPassed/u.test(productionDossierLiveEvidenceReadiness) && /offlineSupplyChainAcceptanceGuardResult/u.test(productionDossierLiveEvidenceReadiness) && /secure-transmission\.offline-supply-chain-acceptance-guard-result\.v1/u.test(productionDossierLiveEvidenceReadiness) && /proves offline supply-chain guard summary/u.test(productionDossierLiveEvidenceReadiness)),
  check('artifact custody verifier proves completed production dossier artifacts stay on the exact shared dossier contract, local, unique, hash-matched, placeholder-free, separated from static/demo/proof-pack/test evidence and signature references, retains semantic live-report evidenceArtifacts, and is free of boundary-aware secret-bundle live, semantic, signature, and retained artifact names', /secure-transmission\.production-dossier-artifact-custody\.verified\.v1/u.test(artifactCustodyVerifier) && /expectedStaticGuardEvidence/u.test(artifactCustodyVerifier) && /expectedLiveAcceptanceEvidence/u.test(artifactCustodyVerifier) && /expectedRetainedProductionDossierArtifacts/u.test(artifactCustodyVerifier) && /Assert-ExactPropertyNames/u.test(artifactCustodyVerifier) && /Assert-ExactStringArray/u.test(artifactCustodyVerifier) && /keys must exactly match the shared production dossier contract/u.test(artifactCustodyVerifier) && /list must exactly match the shared production dossier contract/u.test(artifactCustodyVerifier) && /ArtifactRoot/u.test(artifactCustodyVerifier) && /escapes ArtifactRoot/u.test(artifactCustodyVerifier) && /Get-FileHash -Algorithm SHA256/u.test(artifactCustodyVerifier) && /CHANGE_ME/u.test(artifactCustodyVerifier) && /PENDING_ACCEPTANCE/u.test(artifactCustodyVerifier) && /duplicate live evidence id/u.test(artifactCustodyVerifier) && /duplicate live evidence artifact path/u.test(artifactCustodyVerifier) && /duplicate live evidence signature reference/u.test(artifactCustodyVerifier) && /Test-RetainedDossierArtifactSecretBundleName/u.test(artifactCustodyVerifier) && /\(\?<!\[a-z0-9\]\)/u.test(artifactCustodyVerifier) && /\(\?!\[a-z0-9\]\)/u.test(artifactCustodyVerifier) && /Test-LiveEvidenceArtifactLooksStaticOrDemo/u.test(artifactCustodyVerifier) && /evidenceArtifacts/u.test(artifactCustodyVerifier) && /semantic evidence artifact/u.test(artifactCustodyVerifier) && /semantic_evidence_artifact_count/u.test(artifactCustodyVerifier) && /unique_semantic_evidence_artifact_path_count/u.test(artifactCustodyVerifier) && /must not reference the live report artifact itself/u.test(artifactCustodyVerifier) && /non-self-referential/u.test(artifactCustodyVerifier) && /forbidden_static_or_demo_semantic_evidence_artifact_count/u.test(artifactCustodyVerifier) && /forbidden_secret_bundle_semantic_evidence_artifact_name_count/u.test(artifactCustodyVerifier) && /forbidden_static_or_demo_live_evidence_artifact_count/u.test(artifactCustodyVerifier) && /forbidden_static_or_demo_live_evidence_signature_reference_count/u.test(artifactCustodyVerifier) && /forbidden_secret_bundle_live_evidence_artifact_name_count/u.test(artifactCustodyVerifier) && /forbidden_secret_bundle_live_evidence_signature_reference_count/u.test(artifactCustodyVerifier) && /forbidden_secret_bundle_retained_dossier_artifact_name_count/u.test(artifactCustodyVerifier)),
  check('artifact custody verifier source-locks every live evidence artifact as JSON with mandatory non-empty semantic evidenceArtifacts', /must be a JSON report retaining evidenceArtifacts/u.test(artifactCustodyVerifier) && /must retain evidenceArtifacts/u.test(artifactCustodyVerifier) && /evidenceArtifacts must be an object/u.test(artifactCustodyVerifier) && /evidenceArtifacts must retain at least one semantic artifact/u.test(artifactCustodyVerifier)),
  check('static guard evidence verifier proves completed production dossier static evidence stays on the exact shared static-guard contract, local, JSON, placeholder-free, uniquely retained, free of boundary-aware secret-bundle artifact names, and passing', /secure-transmission\.production-dossier-static-guard-evidence\.verified\.v1/u.test(staticGuardEvidenceVerifier) && /expectedStaticGuardEvidence/u.test(staticGuardEvidenceVerifier) && /Assert-ExactPropertyNames/u.test(staticGuardEvidenceVerifier) && /keys must exactly match the shared production dossier contract/u.test(staticGuardEvidenceVerifier) && /escapes ArtifactRoot/u.test(staticGuardEvidenceVerifier) && /ConvertFrom-Json/u.test(staticGuardEvidenceVerifier) && /does not report pass or success/u.test(staticGuardEvidenceVerifier) && /Get-FileHash -Algorithm SHA256/u.test(staticGuardEvidenceVerifier) && /Test-StaticGuardEvidenceSecretBundleName/u.test(staticGuardEvidenceVerifier) && /\(\?<!\[a-z0-9\]\)/u.test(staticGuardEvidenceVerifier) && /\(\?!\[a-z0-9\]\)/u.test(staticGuardEvidenceVerifier) && /duplicate_static_guard_evidence_artifact_path_count/u.test(staticGuardEvidenceVerifier) && /forbidden_secret_bundle_static_guard_evidence_artifact_name_count/u.test(staticGuardEvidenceVerifier)),
  check('target packet-path evidence bundle verifier proves the retained packet-path directory is exact, hash-bound, collector-report, Windows IKEv2/IPsec/WFP/DNS/capture/acceptance-shape, direct-denial-matrix, entitlement/revocation/resilience behavior, and 300-user performance validated, and free of secret-material artifact names', /secure-transmission\.target-packet-path-evidence-bundle-verification\.v1/u.test(targetPacketPathEvidenceBundleVerifier) && /bundle contains every retained packet-path evidence artifact/u.test(targetPacketPathEvidenceBundleVerifier) && /bundle contains no extra artifacts unless explicitly allowed/u.test(targetPacketPathEvidenceBundleVerifier) && /artifactHashes/u.test(targetPacketPathEvidenceBundleVerifier) && /secure-transmission\.gateway-strongswan-ipsec-version-report\.v1/u.test(targetPacketPathEvidenceBundleVerifier) && /secure-transmission\.windows-target-host-inventory\.v1/u.test(targetPacketPathEvidenceBundleVerifier) && /secure-transmission\.windows-client-self-check-report\.v1/u.test(targetPacketPathEvidenceBundleVerifier) && /secure-transmission\.windows-network-wfp-dns-report\.v1/u.test(targetPacketPathEvidenceBundleVerifier) && /secure-transmission\.windows-certificate-executable-report\.v1/u.test(targetPacketPathEvidenceBundleVerifier) && /requires Linux hostname, kernel, OS\/interface\/route hashes, hash-bound host command evidence, and no failed inventory commands/u.test(targetPacketPathEvidenceBundleVerifier) && /requiredLinuxHostInventoryCommands/u.test(targetPacketPathEvidenceBundleVerifier) && /requires strongSwan IKEv2, Linux XFRM readiness, and the stxfrm0 packet path/u.test(targetPacketPathEvidenceBundleVerifier) && /requires firewall, gateway-agent, and strongSwan units active and enabled for boot-persistent target evidence/u.test(targetPacketPathEvidenceBundleVerifier) && /requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission\.VpnClient services, hash-bound host command evidence, and no failed inventory commands/u.test(targetPacketPathEvidenceBundleVerifier) && /requires every named Windows client self-check to pass with hash-bound redacted command evidence and no failed self-check list/u.test(targetPacketPathEvidenceBundleVerifier) && /requiredWindowsSelfChecks/u.test(targetPacketPathEvidenceBundleVerifier) && /hasRedactedCommandHashEvidence/u.test(targetPacketPathEvidenceBundleVerifier) && /hasPassedRedactedCommandEvidenceMap/u.test(targetPacketPathEvidenceBundleVerifier) && /requiredWindowsHostInventoryCommands/u.test(targetPacketPathEvidenceBundleVerifier) && /requiredWindowsNetworkCommands/u.test(targetPacketPathEvidenceBundleVerifier) && /requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence/u.test(targetPacketPathEvidenceBundleVerifier) && /isSha256Hex/u.test(targetPacketPathEvidenceBundleVerifier) && /requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service\/UI\/IKEv2 transport\/protected-DNS hash-bound executable command evidence/u.test(targetPacketPathEvidenceBundleVerifier) && /requires commissioned Windows IKEv2\/IPsec driver with recorded version, UDP 500\/4500-only binding, and gateway-profile binding/u.test(targetPacketPathEvidenceBundleVerifier) && /wfpFilterAndDnsTransitionReport records required WFP\/protected-DNS no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /monitoringAuditCorrelationReport records required packet\/policy\/audit correlation behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /packetCaptureTunnelOnlyReport is a non-empty zstd archive/u.test(targetPacketPathEvidenceBundleVerifier) && /signedNetworkSecurityAcceptance is a PDF acceptance artifact/u.test(targetPacketPathEvidenceBundleVerifier) && /directVipBackendDenialMatrix has required CSV headers/u.test(targetPacketPathEvidenceBundleVerifier) && /directVipBackendDenialMatrix denies client LAN and admin network direct VIP\/backend paths without exceptions/u.test(targetPacketPathEvidenceBundleVerifier) && /directVipBackendDenialMatrix records no authorized direct bypass exceptions/u.test(targetPacketPathEvidenceBundleVerifier) && /entitlementUserDeviceDenialReport records required deny\/termination behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /rekeyUnderLoadReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /gatewayRestartReconnectReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /firewallRestartFailClosedReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /ipsecXfrmFailureWithdrawalReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /nodeLossFailoverReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /policyRemovalEstablishedFlowReport records required deny\/termination behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /certificateRevocationFlowTerminationReport records required deny\/termination behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /clientCrashSleepResumeNoBypassReport records required resilience\/no-bypass behavior/u.test(targetPacketPathEvidenceBundleVerifier) && /performanceLatencyLossThroughputReport covers at least 300 concurrent users, two protected apps, and sixty minutes/u.test(targetPacketPathEvidenceBundleVerifier) && /performanceLatencyLossThroughputReport measurements stay within stated thresholds/u.test(targetPacketPathEvidenceBundleVerifier) && /OpenVPN profiles, tunnel keys, exported keys, or seeds/u.test(targetPacketPathEvidenceBundleVerifier)),
  check('signer policy verifier proves completed production dossier live reports and signer mappings stay on the exact shared live-evidence contract with unique ids/artifacts/signatures, JSON report artifact names, approved unique role-bound signers, fresh evidence, no boundary-aware secret-bundle artifact/signature names, and no static/demo/proof-pack/test live artifacts or signature references', /secure-transmission\.production-dossier-signer-policy\.v1/u.test(signerPolicyExampleSource) && /windowsClientProductionPromotionReport/u.test(signerPolicyExampleSource) && /securityAssuranceKeyCeremonyFailureDrillReport/u.test(signerPolicyExampleSource) && /secure-transmission\.production-dossier-signer-policy\.verified\.v1/u.test(signerPolicyVerifier) && /expectedLiveAcceptanceEvidence/u.test(signerPolicyVerifier) && /Assert-ExactPropertyNames/u.test(signerPolicyVerifier) && /keys must exactly match the shared production dossier contract/u.test(signerPolicyVerifier) && /signer policy live evidence mapping/u.test(signerPolicyVerifier) && /maximumEvidenceAgeDays/u.test(signerPolicyVerifier) && /not permitted for roles/u.test(signerPolicyVerifier) && /older than maximumEvidenceAgeDays/u.test(signerPolicyVerifier) && /contains duplicate principal/u.test(signerPolicyVerifier) && /assigned to multiple owner roles/u.test(signerPolicyVerifier) && /duplicate live evidence id/u.test(signerPolicyVerifier) && /duplicate_live_evidence_artifact_name_count/u.test(signerPolicyVerifier) && /unique_live_evidence_signature_references/u.test(signerPolicyVerifier) && /Assert-LiveEvidenceArtifactNameIsJsonReport/u.test(signerPolicyVerifier) && /must be a JSON report retaining evidenceArtifacts/u.test(signerPolicyVerifier) && /Test-SignerPolicyEvidenceSecretBundleName/u.test(signerPolicyVerifier) && /\(\?<!\[a-z0-9\]\)/u.test(signerPolicyVerifier) && /\(\?!\[a-z0-9\]\)/u.test(signerPolicyVerifier) && /Test-SignerPolicyEvidenceLooksStaticOrDemo/u.test(signerPolicyVerifier) && /forbidden_static_or_demo_live_evidence_artifact_name_count/u.test(signerPolicyVerifier) && /forbidden_static_or_demo_live_evidence_signature_reference_count/u.test(signerPolicyVerifier) && /forbidden_secret_bundle_live_evidence_artifact_name_count/u.test(signerPolicyVerifier) && /forbidden_secret_bundle_live_evidence_signature_reference_count/u.test(signerPolicyVerifier)),
  check(
    'production dossier verification suite orchestrates static dossier, optional artifact-set assembly, static evidence, signature generation, custody, signer, signature, optional preflight, proof-pack summary verification, stop-condition counters, and product-requirement readiness counters',
    /secure-transmission\.production-dossier-verification-suite\.v1/u.test(productionDossierVerificationSuite) &&
      /run-production-acceptance-dossier-guard\.mjs/u.test(productionDossierVerificationSuite) &&
      /ArtifactSourceDirectory/u.test(productionDossierVerificationSuite) &&
      /assemble-production-dossier-artifact-set\.mjs/u.test(productionDossierVerificationSuite) &&
      /artifact_set_assembly_requested/u.test(productionDossierVerificationSuite) &&
      /artifact-set-assembly-custody/u.test(productionDossierVerificationSuite) &&
      /ArtifactSourceDirectory assembly requires pre-generated signature reports/u.test(productionDossierVerificationSuite) &&
      /verify-production-dossier-static-guard-evidence\.ps1/u.test(productionDossierVerificationSuite) &&
      /write-production-dossier-signature-report-set\.ps1/u.test(productionDossierVerificationSuite) &&
      /verify-production-dossier-artifact-custody\.ps1/u.test(productionDossierVerificationSuite) &&
      /verify-production-dossier-signer-policy\.ps1/u.test(productionDossierVerificationSuite) &&
      /verify-production-dossier-signature-reports\.ps1/u.test(productionDossierVerificationSuite) &&
      /run-production-promotion-preflight-guard\.mjs/u.test(productionDossierVerificationSuite) &&
      /Resolve-EvidenceManifestPath/u.test(productionDossierVerificationSuite) &&
      /demo-evidence-manifest\\manifest\.json/u.test(productionDossierVerificationSuite) &&
      /Proof-pack directory requires summary\.json with result: success/u.test(productionDossierVerificationSuite) &&
      /secure-transmission\.local-proof-pack\.v1/u.test(productionDossierVerificationSuite) &&
      /summary\.json did not report success/u.test(productionDossierVerificationSuite) &&
      /Proof-pack directory summary verification lacked production acceptance dossier guard stop-condition evidence/u.test(productionDossierVerificationSuite) &&
      /Proof-pack directory summary verification did not retain all ten production stop conditions/u.test(productionDossierVerificationSuite) &&
      /ExternalAccessContractPath/u.test(productionDossierVerificationSuite) &&
      /--external-access-contract/u.test(productionDossierVerificationSuite) &&
      /OfflineLockPath/u.test(productionDossierVerificationSuite) &&
      /--offline-lock/u.test(productionDossierVerificationSuite) &&
      /SiteWorkbookPath/u.test(productionDossierVerificationSuite) &&
      /--site-workbook/u.test(productionDossierVerificationSuite) &&
      /SiteValuesPath, ExternalAccessContractPath, OfflineLockPath, EvidenceManifestPath, and SiteWorkbookPath must be supplied together/u.test(productionDossierVerificationSuite) &&
      /external_access_contract/u.test(productionDossierVerificationSuite) &&
      /offline_lock/u.test(productionDossierVerificationSuite) &&
      /evidence_manifest/u.test(productionDossierVerificationSuite) &&
      /site_workbook/u.test(productionDossierVerificationSuite) &&
      /production_acceptance_dossier_guard_check_count/u.test(productionDossierVerificationSuite) &&
      /production_acceptance_dossier_guard_production_stop_conditions/u.test(productionDossierVerificationSuite) &&
      /production_acceptance_dossier_guard_unmapped_stop_conditions/u.test(productionDossierVerificationSuite) &&
      /production_acceptance_dossier_guard_stop_condition_live_evidence_links/u.test(productionDossierVerificationSuite) &&
      /live_evidence_readiness_product_requirements/u.test(productionDossierVerificationSuite) &&
      /live_evidence_readiness_product_requirements_ready/u.test(productionDossierVerificationSuite) &&
      /live_evidence_readiness_product_requirements_failed/u.test(productionDossierVerificationSuite) &&
      /Production dossier live-evidence readiness did not mark all eight product requirements ready/u.test(productionDossierVerificationSuite) &&
      /eight product-requirement readiness counters/u.test(productionDossierVerificationSuite) &&
      /Production acceptance dossier guard retained fewer than 60 checks/u.test(productionDossierVerificationSuite) &&
      /Production acceptance dossier guard retained fewer than ten production stop conditions/u.test(productionDossierVerificationSuite) &&
      /Production acceptance dossier guard retained unmapped production stop conditions/u.test(productionDossierVerificationSuite) &&
      /Production acceptance dossier guard did not retain the stop-condition coverage source check/u.test(productionDossierVerificationSuite) &&
      /production_promotion_preflight_check_count/u.test(productionDossierVerificationSuite) &&
      /Production promotion preflight retained fewer than 31 checks/u.test(productionDossierVerificationSuite) &&
      /production_promotion_preflight_synthetic_negative_cases/u.test(productionDossierVerificationSuite) &&
      /Production promotion preflight retained fewer than 10 synthetic negative cases/u.test(productionDossierVerificationSuite),
  ),
  check(
    'production dossier verification-suite proof source-locks the executable suite, 23 proof checks, production-shaped semantic fixtures, stop-condition counters, product-requirement readiness counters, firewall reserved-state summary-verifier custody, and HA CONNECT admission-cap summary-verifier custody',
    /secure-transmission\.production-dossier-verification-suite-proof\.v1/u.test(productionDossierVerificationSuiteProof) &&
      /run-production-dossier-verification-suite\.ps1/u.test(productionDossierVerificationSuiteProof) &&
      /run-production-dossier-verification-suite\.test\.mjs/u.test(productionDossierVerificationSuiteProof) &&
      /localProofPackSummaryVerifier/u.test(productionDossierVerificationSuiteProof) &&
      /semanticSuiteFixtureRequiredStrings/u.test(productionDossierVerificationSuiteProof) &&
      /suite fixture source-locks production-shaped semantic live evidence for all production dossier reports/u.test(productionDossierVerificationSuiteProof) &&
      /semanticEvidenceArtifactContent/u.test(productionDossierVerificationSuiteProof) &&
      /linuxDataplaneCommissioningGuardResult/u.test(productionDossierVerificationSuiteProof) &&
      /secure-transmission\.linux-dataplane-commissioning-guard-result\.v1/u.test(productionDossierVerificationSuiteProof) &&
      /check_count/u.test(productionDossierVerificationSuiteProof) &&
      /source_checks/u.test(productionDossierVerificationSuiteProof) &&
      /suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check/u.test(productionDossierVerificationSuiteProof) &&
      /firewall reserved state rejects unbound retained policy material before acknowledgement/u.test(productionDossierVerificationSuiteProof) &&
      /suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check/u.test(productionDossierVerificationSuiteProof) &&
      /Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit/u.test(productionDossierVerificationSuiteProof) &&
      /live_evidence_readiness_production_stop_conditions_ready/u.test(productionDossierVerificationSuiteProof) &&
      /live_evidence_readiness_product_requirements_ready/u.test(productionDossierVerificationSuiteProof) &&
      /live-evidence product-requirement readiness counters/u.test(productionDossierVerificationSuiteProof),
  ),
  check('production promotion preflight validates supplied manifest kind, artifact count, site-workbook binding, external-access binding, offline image lock binding, usable admin CIDRs, gateway admission caps, and retained negative cases before binding SHA-256', /resolveManifestPath/u.test(productionPromotionPreflightGuard) && /demo-evidence-manifest.*manifest\.json/u.test(productionPromotionPreflightGuard) && /parseManifest/u.test(productionPromotionPreflightGuard) && /--site-workbook/u.test(productionPromotionPreflightGuard) && /site workbook VPN gateway fleet matches Helm gateway IDs and endpoints/u.test(productionPromotionPreflightGuard) && /site workbook firewall fleet is paired one-to-one with Helm VPN gateways/u.test(productionPromotionPreflightGuard) && /site workbook, external-access contract, and Helm admin CIDRs match exactly/u.test(productionPromotionPreflightGuard) && /supplied manifest has the expected evidence kind/u.test(productionPromotionPreflightGuard) && /supplied manifest records at least forty retained artifact hashes/u.test(productionPromotionPreflightGuard) && /completed external-access source CIDRs are canonical, unique, and match Helm site values/u.test(productionPromotionPreflightGuard) && /completed external-access source CIDRs do not include all-sources wildcards/u.test(productionPromotionPreflightGuard) && /completed external-access, Helm, and workbook admin CIDRs are narrow usable unicast ranges/u.test(productionPromotionPreflightGuard) && /function isUsableUnicastAdminSourceCidr/u.test(productionPromotionPreflightGuard) && /production site image references match offline lock runtime references and canonical digests/u.test(productionPromotionPreflightGuard) && /maxConcurrentAuthorizationsPerGateway/u.test(productionPromotionPreflightGuard) && /capacity\\\.maxConcurrentAuthorizationsPerGateway must not exceed capacity\\\.sessionsPerGatewayNode/u.test(productionPromotionPreflightGuard) && /synthetic preflight rejects external-access\/site-values admin CIDR drift/u.test(productionPromotionPreflightGuard) && /synthetic preflight rejects special-use admin CIDRs even when site values, workbook, and external-access agree/u.test(productionPromotionPreflightGuard) && /synthetic preflight rejects site-values\/offline-lock image drift/u.test(productionPromotionPreflightGuard) && /synthetic preflight rejects site-workbook\/Helm gateway drift/u.test(productionPromotionPreflightGuard) && /synthetic preflight rejects manifest artifact_count drift/u.test(productionPromotionPreflightGuard) && /synthetic preflight rejects incomplete on-prem prerequisites/u.test(productionPromotionPreflightGuard) && /synthetic preflight rejects insufficient 300-session N\+1 gateway capacity/u.test(productionPromotionPreflightGuard) && /synthetic_negative_cases: 10/u.test(productionPromotionPreflightGuard) && /production_promotion_preflight_guard\.check_count -ge 31/u.test(manifestVerifier) && /source_requirements -ge 21/u.test(manifestVerifier) && /synthetic_binding_checks -ge 28/u.test(manifestVerifier) && /synthetic_negative_cases -ge 10/u.test(manifestVerifier)),
  check('signature report set writer batch-generates every live dossier report from the exact shared live-evidence contract and one generation manifest with JSON semantic live reports, unique artifact/signature/report paths, boundary-aware no secret-bundle artifact/report/verifier inputs, and no static/demo/proof-pack/test live, detached-signature, report-output, verifier-path, or verifier-argument material before writing reports', /secure-transmission\.production-dossier-signature-report-generation-manifest\.v1/u.test(signatureReportGenerationExampleSource) && requiredLiveEvidence.every((name) => signatureReportGenerationExampleSource.includes(name)) && /secure-transmission\.production-dossier-signature-report-set\.generated\.v1/u.test(signatureReportSetWriter) && /write-production-dossier-signature-report\.ps1/u.test(signatureReportSetWriter) && /expectedLiveAcceptanceEvidence/u.test(signatureReportSetWriter) && /Assert-ExactPropertyNames/u.test(signatureReportSetWriter) && /keys must exactly match the shared production dossier contract/u.test(signatureReportSetWriter) && /signature report generation manifest live evidence/u.test(signatureReportSetWriter) && /ExpectedArtifactSha256/u.test(signatureReportSetWriter) && /signature report writer returned evidenceName mismatch/u.test(signatureReportSetWriter) && /signature report writer returned keyId mismatch/u.test(signatureReportSetWriter) && /signature report writer returned signatureArtifact mismatch/u.test(signatureReportSetWriter) && /pendingReports/u.test(signatureReportSetWriter) && /Assert-LiveEvidenceReportHasSemanticArtifacts/u.test(signatureReportSetWriter) && /must be a JSON report retaining evidenceArtifacts/u.test(signatureReportSetWriter) && /evidenceArtifacts must retain at least one semantic artifact/u.test(signatureReportSetWriter) && /duplicate signature report output path/u.test(signatureReportSetWriter) && /unique_signature_report_output_paths/u.test(signatureReportSetWriter) && /Test-SignatureReportSetArtifactLooksStaticOrDemo/u.test(signatureReportSetWriter) && /Assert-NotStaticOrDemoVerifierInput/u.test(signatureReportSetWriter) && /retained production verifier input/u.test(signatureReportSetWriter) && /forbidden_static_or_demo_live_evidence_artifact_name_count/u.test(signatureReportSetWriter) && /forbidden_static_or_demo_detached_signature_artifact_name_count/u.test(signatureReportSetWriter) && /forbidden_static_or_demo_signature_report_output_name_count/u.test(signatureReportSetWriter) && /forbidden_static_or_demo_verifier_input_count/u.test(signatureReportSetWriter) && /forbidden_secret_bundle_signature_report_output_name_count/u.test(signatureReportSetWriter) && /forbidden_secret_bundle_verifier_input_count/u.test(signatureReportSetWriter) && /Test-SignatureReportSetSecretBundleName/u.test(signatureReportSetWriter) && /\(\?<!\[a-z0-9\]\)/u.test(signatureReportSetWriter) && /\(\?!\[a-z0-9\]\)/u.test(signatureReportSetWriter) && /Trust still depends on the site-approved verifier binaries/u.test(signatureReportSetWriter)),
  check('signature report writer executes the configured detached-signature verifier and emits retained report JSON without boundary-aware secret-bundle artifact/report/verifier paths or arguments and without static/demo/proof-pack/test live ArtifactPath, SignatureArtifactPath, OutputPath, VerifierPath, or VerifierArgumentsJson input', /secure-transmission\.signature-verification-report\.v1/u.test(signatureReportWriter) && /ProcessStartInfo/u.test(signatureReportWriter) && /VerifierArgumentsJson/u.test(signatureReportWriter) && /VerifierTimeoutSeconds/u.test(signatureReportWriter) && /escapes ArtifactRoot/u.test(signatureReportWriter) && /Get-FileHash -Algorithm SHA256/u.test(signatureReportWriter) && /Test-SignatureReportArtifactSecretBundleName/u.test(signatureReportWriter) && /Assert-NotSecretBundleArtifactName/u.test(signatureReportWriter) && /\(\?<!\[a-z0-9\]\)/u.test(signatureReportWriter) && /\(\?!\[a-z0-9\]\)/u.test(signatureReportWriter) && /Test-SignatureReportArtifactLooksStaticOrDemo/u.test(signatureReportWriter) && /Assert-NotStaticOrDemoArtifactName/u.test(signatureReportWriter) && /Assert-NotStaticOrDemoLiveArtifactName/u.test(signatureReportWriter) && /Assert-VerifierInvocationDoesNotReferenceSecretBundleMaterial/u.test(signatureReportWriter) && /Assert-VerifierArgumentsBindRequiredEvidence/u.test(signatureReportWriter) && /VerifierArgumentsJson must include \{\$requiredToken\}/u.test(signatureReportWriter) && /unsupported token/u.test(signatureReportWriter) && /VerifierArgumentsJson argument/u.test(signatureReportWriter) && /retained production verifier input/u.test(signatureReportWriter) && /Trust still depends on the site-approved verifier binary/u.test(signatureReportWriter)),
  check('signature report verifier proves completed production dossier live signatures have the exact shared live-evidence contract, retained verification reports, JSON semantic live reports, accepted tools, unique accepted signer keys, unique live IDs/artifact/report/signature paths, matching artifact hashes, no boundary-aware secret-bundle artifact/report/verifier inputs, and no static/demo/proof-pack/test live/report/signature/verifier material', /secure-transmission\.production-dossier-signature-report-policy\.v1/u.test(signatureReportPolicyExampleSource) && /acceptedVerificationTools/u.test(signatureReportPolicyExampleSource) && /acceptedSignerKeyIds/u.test(signatureReportPolicyExampleSource) && /secure-transmission\.production-dossier-signature-reports\.verified\.v1/u.test(signatureReportVerifier) && /secure-transmission\.signature-verification-report\.v1/u.test(signatureReportVerifier) && /expectedLiveAcceptanceEvidence/u.test(signatureReportVerifier) && /Assert-ExactPropertyNames/u.test(signatureReportVerifier) && /keys must exactly match the shared production dossier contract/u.test(signatureReportVerifier) && /maximumSignatureReportAgeDays/u.test(signatureReportVerifier) && /Get-FileHash -Algorithm SHA256/u.test(signatureReportVerifier) && /Assert-LiveEvidenceReportHasSemanticArtifacts/u.test(signatureReportVerifier) && /must be a JSON report retaining evidenceArtifacts/u.test(signatureReportVerifier) && /evidenceArtifacts must retain at least one semantic artifact/u.test(signatureReportVerifier) && /contains duplicate key ID/u.test(signatureReportVerifier) && /assigned to multiple principals/u.test(signatureReportVerifier) && /unique_live_evidence_id_count/u.test(signatureReportVerifier) && /unique_live_evidence_artifact_path_count/u.test(signatureReportVerifier) && /unique_signature_report_path_count/u.test(signatureReportVerifier) && /unique_detached_signature_artifact_path_count/u.test(signatureReportVerifier) && /live evidence id .* is reused/u.test(signatureReportVerifier) && /live evidence artifact path is reused/u.test(signatureReportVerifier) && /signature verification report path is reused/u.test(signatureReportVerifier) && /detached signature artifact path is reused/u.test(signatureReportVerifier) && /Test-SignatureReportArtifactSecretBundleName/u.test(signatureReportVerifier) && /Assert-NotStaticOrDemoVerifierInput/u.test(signatureReportVerifier) && /retained production verifier input/u.test(signatureReportVerifier) && /\(\?<!\[a-z0-9\]\)/u.test(signatureReportVerifier) && /\(\?!\[a-z0-9\]\)/u.test(signatureReportVerifier) && /Test-SignatureReportArtifactLooksStaticOrDemo/u.test(signatureReportVerifier) && /forbidden_static_or_demo_live_evidence_artifact_name_count/u.test(signatureReportVerifier) && /forbidden_static_or_demo_signature_report_reference_count/u.test(signatureReportVerifier) && /forbidden_static_or_demo_reported_artifact_name_count/u.test(signatureReportVerifier) && /forbidden_static_or_demo_detached_signature_artifact_name_count/u.test(signatureReportVerifier) && /forbidden_static_or_demo_verifier_input_count/u.test(signatureReportVerifier) && /forbidden_secret_bundle_live_evidence_artifact_name_count/u.test(signatureReportVerifier) && /forbidden_secret_bundle_signature_report_reference_count/u.test(signatureReportVerifier) && /forbidden_secret_bundle_reported_artifact_name_count/u.test(signatureReportVerifier) && /forbidden_secret_bundle_detached_signature_artifact_name_count/u.test(signatureReportVerifier) && /forbidden_secret_bundle_verifier_input_count/u.test(signatureReportVerifier) && /does not itself execute or replace the cryptographic verifier/u.test(signatureReportVerifier)),
  check('local proof pack runs the critical static guards before manifest generation', requiredStaticGuardEvidence.slice(2).every((name) => localProofPack.includes(name.replace(/[A-Z]/gu, (letter) => `-${letter.toLowerCase()}`)) || localProofPack.includes(name))),
  check('manifest writer and verifier retain production guard output, manifest hash, artifact hashes, and artifact-count drift rejection', /kubernetes_production_guard/u.test(manifestWriter) && /Assert-ArtifactHash/u.test(manifestVerifier) && /pending_evidence_exit/u.test(manifestVerifier) && /placeholder_manifest_hash_exit/u.test(manifestVerifier) && /Get-ManifestArtifactRecordCount/u.test(manifestWriter) && /artifact_count/u.test(manifestWriter) && /Manifest artifact_count/u.test(manifestVerifier) && /independently verified artifact count/u.test(manifestVerifier)),
  check('Kubernetes README documents production acceptance dossier flow, readiness, assembly, suite, manifest hash/signature records, static evidence, artifact custody, signer policy, batch signature-report generation, and signature-report verification', /production acceptance dossier/u.test(kubernetesReadme) && /acceptanceEvidenceManifestSha256/u.test(kubernetesReadme) && /write-production-dossier-live-evidence-readiness\.mjs/u.test(kubernetesReadme) && /assemble-production-dossier-artifact-set\.mjs/u.test(kubernetesReadme) && /run-production-dossier-verification-suite\.ps1/u.test(kubernetesReadme) && /run-production-acceptance-dossier-guard\.mjs/u.test(kubernetesReadme) && /verify-production-dossier-static-guard-evidence\.ps1/u.test(kubernetesReadme) && /verify-production-dossier-artifact-custody\.ps1/u.test(kubernetesReadme) && /verify-production-dossier-signer-policy\.ps1/u.test(kubernetesReadme) && /write-production-dossier-signature-report-set\.ps1/u.test(kubernetesReadme) && /write-production-dossier-signature-report\.ps1/u.test(kubernetesReadme) && /verify-production-dossier-signature-reports\.ps1/u.test(kubernetesReadme) && /SHA-256/u.test(kubernetesReadme) && /signature/u.test(kubernetesReadme)),
  check('end-to-end guide documents production acceptance dossier flow, readiness, assembly, suite, manifest hash/signature records, static evidence, artifact custody, signer policy, batch signature-report generation, and signature-report verification', /production acceptance dossier/u.test(endToEndGuide) && /acceptanceEvidenceManifestSha256/u.test(endToEndGuide) && /write-production-dossier-live-evidence-readiness\.mjs/u.test(endToEndGuide) && /assemble-production-dossier-artifact-set\.mjs/u.test(endToEndGuide) && /run-production-dossier-verification-suite\.ps1/u.test(endToEndGuide) && /run-production-acceptance-dossier-guard\.mjs/u.test(endToEndGuide) && /verify-production-dossier-static-guard-evidence\.ps1/u.test(endToEndGuide) && /verify-production-dossier-artifact-custody\.ps1/u.test(endToEndGuide) && /verify-production-dossier-signer-policy\.ps1/u.test(endToEndGuide) && /write-production-dossier-signature-report-set\.ps1/u.test(endToEndGuide) && /write-production-dossier-signature-report\.ps1/u.test(endToEndGuide) && /verify-production-dossier-signature-reports\.ps1/u.test(endToEndGuide) && /SHA-256/u.test(endToEndGuide) && /signature/u.test(endToEndGuide)),
  check('status page keeps production boundary and signed acceptance blockers explicit', /production VPN release/u.test(status) && /signed commissioning and\s+customer-acceptance record/u.test(status)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.production-acceptance-dossier-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    owner_approvals: countTrue(contract.signedApprovalsRequired),
    static_guard_evidence_requirements: countStringMapValues(contract.staticGuardEvidenceRequired),
    live_acceptance_evidence_requirements: countEvidenceRecords(contract.liveAcceptanceEvidenceRequired),
    production_invariants: countTrue(contract.productionPromotionInvariantsRequired),
    production_stop_conditions: productionStopConditionCoverage.length,
    unmapped_production_stop_conditions: unmappedStopConditions.length,
    duplicate_production_stop_condition_numbers: duplicateStopConditionNumbers.length,
    stop_condition_live_evidence_links: countCoverageLinks('liveEvidence'),
    stop_condition_static_guard_links: countCoverageLinks('staticGuardEvidence'),
    stop_condition_invariant_links: countCoverageLinks('invariants'),
    stop_condition_approval_links: countCoverageLinks('approvals'),
    stop_condition_retained_artifact_links: countCoverageLinks('retainedArtifacts'),
    product_requirements: productRequirementTraceability.length,
    product_requirement_stop_condition_links: countRequirementTraceabilityLinks('stopConditions'),
    product_requirement_static_guard_links: countRequirementTraceabilityLinks('staticGuardEvidence'),
    product_requirement_live_evidence_links: countRequirementTraceabilityLinks('liveEvidence'),
    product_requirement_invariant_links: countRequirementTraceabilityLinks('invariants'),
    product_requirement_retained_artifact_links: countRequirementTraceabilityLinks('retainedArtifacts'),
    retained_dossier_artifacts: retainedArtifacts.length,
    unique_retained_dossier_artifacts: new Set(retainedArtifacts).size,
    forbidden_secret_bundle_retained_dossier_artifacts: forbiddenSecretBundleRetainedDossierArtifacts.length,
    acceptance_evidence_id: contract.site?.acceptanceEvidenceId,
    acceptance_evidence_manifest_sha256: contract.site?.acceptanceEvidenceManifestSha256,
  },
  production_stop_condition_coverage: productionStopConditionCoverage,
  product_requirement_traceability: productRequirementTraceability,
  checks,
  result,
  proof_boundary:
    'Static local production acceptance dossier evidence. It proves the release package now requires a consolidated production dossier that cross-links the Helm acceptanceEvidenceId, verified local proof manifest SHA-256, every static guard, live site acceptance reports, signed owner approvals, retained artifacts, and production-promotion invariants before production. It does not replace the signed live on-prem evidence itself.',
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
