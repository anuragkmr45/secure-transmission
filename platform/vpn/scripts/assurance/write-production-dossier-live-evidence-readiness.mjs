import { constants as fsConstants } from 'node:fs';
import { access, mkdir, readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { requiredLiveEvidence } from './production-dossier-contract.mjs';
import { productionProductRequirementTraceability } from './production-product-requirement-traceability.mjs';
import { productionStopConditionCoverage } from './production-stop-condition-coverage.mjs';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const forbiddenSecretBundlePattern =
  /(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|password[-_]?bundle|secret[-_]?(?:material|bundle)|raw[-_]?(?:key|seed|secret)|exported[-_]?key)(?![a-z0-9])/iu;
const staticOrDemoPattern =
  /(?:^|\/)(?:static|test-evidence|demo-evidence-manifest|local-proof-pack|commissioning|examples?)(?:\/|$)|(?:^|\/)(?:run-|verify-|write-).*(?:guard|gate|manifest|proof-pack|verifier)|(?:guard|gate|proof-pack|demo-acceptance|demo-evidence-manifest|summary-verification|commissioning)\.json$/iu;
const maximumFutureSkewMs = 5 * 60 * 1000;
const semanticLiveEvidenceRequirements = {
  threeControlPlaneApiFailoverReport: {
    requiredTrueFields: [
      'apiFailoverVerified',
      'etcdQuorumVerified',
      'cniLoadBalancerReady',
      'kubeadmHaBootstrapGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'apiFailoverEvidence',
      'etcdQuorumEvidence',
      'cniLoadBalancerEvidence',
      'kubeadmHaBootstrapGuardResult',
    ],
  },
  externalPostgresHaRestoreReport: {
    requiredTrueFields: [
      'postgresHaVerified',
      'postgresRestoreVerified',
      'postgresTlsVerifyCaVerified',
      'onpremDependenciesCommissioningGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'postgresHaEvidence',
      'postgresRestoreEvidence',
      'postgresTlsEvidence',
      'onpremDependenciesCommissioningGuardResult',
    ],
  },
  idpMfaClaimAcceptanceReport: {
    requiredTrueFields: [
      'productionIdpMfaAccepted',
      'mfaFreshnessEnforced',
      'revokedOrDisabledUsersDenied',
      'oidcClaimsBoundToBrokerSession',
      'productionIdentityPkiAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'idpClaimsFreshnessEvidence',
      'disabledUserDenialEvidence',
      'mfaSessionBindingEvidence',
      'productionIdentityPkiAcceptanceGuardResult',
    ],
  },
  externalHaServicesAcceptanceReport: {
    requiredTrueFields: [
      'postgresHaFailoverVerified',
      'identityPkiHaFailClosedVerified',
      'dnsNtpFailoverVerified',
      'kubernetesNetworkHaVerified',
      'registryMonitoringBackupVerified',
      'dependencyFailClosedMatrixVerified',
      'externalHaServicesAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'postgresHaFailoverEvidence',
      'identityPkiHaEvidence',
      'dnsNtpFailoverEvidence',
      'kubernetesNetworkHaEvidence',
      'dependencyFailClosedMatrix',
      'externalHaServicesAcceptanceGuardResult',
    ],
  },
  backupRestoreDrillReport: {
    requiredTrueFields: [
      'observabilityAuditVerified',
      'siemWormAuditExportVerified',
      'backupRestoreDrillVerified',
      'rollbackBreakGlassDrillVerified',
      'supportBundleRedactionVerified',
      'operationsResilienceAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'observabilityAuditEvidence',
      'siemWormAuditExportEvidence',
      'backupRestoreDrillEvidence',
      'rollbackBreakGlassDrillEvidence',
      'supportBundleRedactionEvidence',
      'operationsResilienceAcceptanceGuardResult',
    ],
  },
  securityAssuranceKeyCeremonyFailureDrillReport: {
    requiredTrueFields: [
      'threatModelAndReviewAccepted',
      'penetrationRetestAccepted',
      'keyCeremonyWitnessed',
      'failureRollbackDrillAccepted',
      'riskCustomerAcceptanceSigned',
      'securityAssuranceAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'threatModelReviewEvidence',
      'penetrationRetestEvidence',
      'keyCeremonyEvidence',
      'failureRollbackDrillEvidence',
      'riskCustomerAcceptanceEvidence',
      'securityAssuranceAcceptanceGuardResult',
    ],
  },
  offlineSupplyChainSignatureSbomReport: {
    requiredTrueFields: [
      'offlineBundleChainOfCustodyVerified',
      'artifactPayloadSha256Verified',
      'signaturesSbomProvenanceVerified',
      'nodeRuntimeBaselineVerified',
      'installRuntimeEvidenceVerified',
      'offlineSupplyChainAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'bundleChainOfCustodyEvidence',
      'signatureSbomProvenanceEvidence',
      'nodeRuntimeBaselineEvidence',
      'installRuntimeEvidence',
      'offlineSupplyChainAcceptanceGuardResult',
    ],
  },
  siemWormAuditExportReport: {
    requiredTrueFields: [
      'observabilityAuditVerified',
      'siemWormAuditExportVerified',
      'auditChainAnchored',
      'operationsResilienceAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'siemWormAuditExportEvidence',
      'auditChainEvidence',
      'droppedEventEvidence',
      'operationsResilienceAcceptanceGuardResult',
    ],
  },
  threatModelPenetrationTestReport: {
    requiredTrueFields: [
      'threatModelAndReviewAccepted',
      'penetrationRetestAccepted',
      'riskCustomerAcceptanceSigned',
      'securityAssuranceAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'threatModelReviewEvidence',
      'penetrationRetestEvidence',
      'riskCustomerAcceptanceEvidence',
      'securityAssuranceAcceptanceGuardResult',
    ],
  },
  hsmCaCrlOcspRevocationReport: {
    requiredTrueFields: [
      'hsmOrApprovedCaKeyCustodyVerified',
      'crlPublished',
      'ocspOrCrlCheckedByBroker',
      'revokedCertificatesDenied',
    ],
    requiredEvidenceArtifacts: [
      'caKeyCustodyEvidence',
      'crlPublicationEvidence',
      'revocationDenialEvidence',
    ],
  },
  brokerEdgeMtlsCrlRolloverReport: {
    requiredTrueFields: [
      'brokerSniDedicated',
      'brokerClientCertificateRequired',
      'crlRolloverVerified',
      'revokedSerialRejectedOnEveryReplica',
      'brokerEdgeMtlsCrlAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'brokerMtlsRuntimeEvidence',
      'crlRolloverEvidence',
      'revokedSerialRejectionEvidence',
      'brokerEdgeMtlsCrlAcceptanceGuardResult',
    ],
  },
  adminJumpHostDevicePostureReport: {
    requiredTrueFields: [
      'adminJumpHostDevicePostureVerified',
      'adminPortalSourceCidrsRestricted',
      'adminMfaReauthenticationVerified',
      'adminMutationAuditHashChainVerified',
      'adminControlPlaneAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'adminDevicePostureEvidence',
      'adminPortalSourceRestrictionEvidence',
      'adminMfaReauthenticationEvidence',
      'adminControlPlaneAcceptanceGuardResult',
    ],
  },
  loadBalancerSourceIpAndSniReport: {
    requiredTrueFields: [
      'loadBalancerSourceIpPreserved',
      'portalBrokerSniVerified',
      'gatewayEndpointAdvertisementVerified',
      'externalAccessContractGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'sourceIpEvidence',
      'sniEvidence',
      'gatewayEndpointEvidence',
      'externalAccessContractGuardResult',
    ],
  },
  physicalNoBypassMatrixReport: {
    requiredTrueFields: [
      'clientLanDirectVipDenied',
      'clientLanDirectBackendDenied',
      'adminNetworkDirectBackendDenied',
      'sourceIpPreservationVerified',
      'physicalNoBypassExternalAccessGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'directDenialMatrix',
      'sourceIpPreservationEvidence',
      'externalAccessContractGuardResult',
    ],
  },
  linuxGatewayFirewallTargetHostReport: {
    requiredTrueFields: [
      'nftablesDefaultDropVerified',
      'conntrackCleanupVerified',
      'systemdOrderingVerified',
      'gatewayEndpointWithdrawalVerified',
      'linuxDataplaneCommissioningGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'nftablesReport',
      'conntrackReport',
      'endpointWithdrawalEvidence',
      'linuxDataplaneCommissioningGuardResult',
    ],
  },
  strongSwanIpsecTargetPacketPathReport: {
    requiredTrueFields: [
      'strongSwanRequired',
      'ikev2Only',
      'xfrmReady',
      'udp500And4500Exposed',
      'protectedTrafficObservedOnlyThroughTunnel',
      'packetCaptureRetained',
      'packetPathEvidenceBundleVerified',
    ],
    requiredEvidenceArtifacts: [
      'strongSwanIpsecVersionReport',
      'tunnelOnlyPacketCapture',
      'ipsecXfrmFailureEvidence',
      'targetPacketPathBundleVerification',
    ],
  },
  vpnHa300UserFailoverSoakReport: {
    requiredTrueFields: [
      'failoverSucceededOrFailedClosed',
      'rekeyUnderLoadSucceeded',
      'noDirectBypassDuringFailover',
      'vpnHaTrafficAcceptanceGuardPassed',
    ],
    minimumNumbers: {
      concurrentUsers: 300,
      survivingUsersAfterOneGatewayLoss: 300,
      soakHours: 24,
    },
    requiredEvidenceArtifacts: [
      'loadTestSummary',
      'failoverTimeline',
      'rekeyUnderLoadEvidence',
      'noBypassDuringFailoverEvidence',
      'vpnHaTrafficAcceptanceGuardResult',
    ],
  },
  gatewayFleetLifecycleFailoverReport: {
    requiredTrueFields: [
      'perGatewayEndpointAdvertisementVerified',
      'adminActivateDrainDisableVerified',
      'readinessLeaseAndFirewallAckFreshnessVerified',
      'gatewayEndpointWithdrawalVerified',
      'directNoBypassDuringGatewayFailoverVerified',
      'gatewayFleetLifecycleAcceptanceGuardPassed',
    ],
    minimumNumbers: {
      gatewayFirewallWorkers: 4,
      failureDomains: 3,
      survivingSessionsAfterGatewayLoss: 300,
    },
    requiredEvidenceArtifacts: [
      'gatewayFleetInventoryEvidence',
      'gatewayLifecycleAuditEvidence',
      'gatewayFailoverNoBypassEvidence',
      'gatewayFleetLifecycleAcceptanceGuardResult',
    ],
  },
  windowsClientSignedInstallerReport: {
    requiredTrueFields: [
      'signedMsiVerified',
      'signedExecutablesVerified',
      'signedDriversVerified',
      'rollbackFailClosedVerified',
      'elevatedUninstallVerified',
      'windowsClientReleaseAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'msiSignatureEvidence',
      'driverSignatureEvidence',
      'rollbackEvidence',
      'windowsClientReleaseAcceptanceGuardResult',
    ],
  },
  windowsClientInstallerEnrollmentReport: {
    requiredTrueFields: [
      'noPfxDistributed',
      'noCertificatePasswordPrompt',
      'tpmBackedNonExportableKeyCreated',
      'csrOnlyEnrollment',
      'adminInstalledPublicTrustAnchor',
      'windowsInstallerEnrollmentAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'csrEnrollmentEvidence',
      'tpmKeyEvidence',
      'trustAnchorInstallEvidence',
      'windowsInstallerEnrollmentAcceptanceGuardResult',
    ],
  },
  windowsClientAppGuardDnsReport: {
    requiredTrueFields: [
      'wfpApplicationPermitsVerified',
      'allProcessProtectedEndpointBlockVerified',
      'protectedDnsApplied',
      'dnsLeakDenied',
      'encryptedDnsAndQuicBypassDenied',
      'windowsClientAppGuardDnsAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'wfpFilterEvidence',
      'protectedDnsEvidence',
      'dnsLeakNegativeEvidence',
      'windowsClientAppGuardDnsAcceptanceGuardResult',
    ],
  },
  windowsClientTpmWfpBypassReport: {
    requiredTrueFields: [
      'tpmReady',
      'secureBootEnabled',
      'wfpNoBypassVerified',
      'localAdminBypassDenied',
    ],
    requiredEvidenceArtifacts: [
      'tpmSecureBootEvidence',
      'wfpNoBypassEvidence',
      'localAdminTamperEvidence',
    ],
  },
  windowsClientHardwareBypassMatrixReport: {
    requiredTrueFields: [
      'standardUserCovered',
      'localAdminCovered',
      'sleepResumeCovered',
      'adapterChangeCovered',
      'hostileDriverAssessed',
      'windowsClientBypassAcceptanceGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'hardwareBypassMatrix',
      'sleepResumeEvidence',
      'adapterChangeEvidence',
      'hostileDriverAssessment',
      'windowsClientBypassAcceptanceGuardResult',
    ],
  },
  windowsClientProductionPromotionReport: {
    requiredTrueFields: [
      'signedWindowsOwnerApproval',
      'noPfxNoPasswordProduction',
      'productionIdpMfaAccepted',
      'ikev2IpsecPacketPathAccepted',
      'noBypassAccepted',
      'windowsClientProductionPromotionGuardPassed',
    ],
    requiredEvidenceArtifacts: [
      'windowsOwnerApproval',
      'productionReadinessChecklist',
      'noPfxNoPasswordEvidence',
      'windowsClientProductionPromotionGuardResult',
    ],
  },
};

function parseArgs(argv) {
  const options = {
    dossierPath: undefined,
    artifactRoot: undefined,
    signerPolicyPath: undefined,
    signatureReportPolicyPath: undefined,
    generationManifestPath: undefined,
    outputPath: undefined,
    requireNoSentinels: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--dossier') {
      index += 1;
      if (!argv[index]) throw new Error('--dossier requires a path');
      options.dossierPath = resolve(argv[index]);
    } else if (arg === '--artifact-root') {
      index += 1;
      if (!argv[index]) throw new Error('--artifact-root requires a path');
      options.artifactRoot = resolve(argv[index]);
    } else if (arg === '--signer-policy') {
      index += 1;
      if (!argv[index]) throw new Error('--signer-policy requires a path');
      options.signerPolicyPath = resolve(argv[index]);
    } else if (arg === '--signature-report-policy') {
      index += 1;
      if (!argv[index]) throw new Error('--signature-report-policy requires a path');
      options.signatureReportPolicyPath = resolve(argv[index]);
    } else if (arg === '--generation-manifest') {
      index += 1;
      if (!argv[index]) throw new Error('--generation-manifest requires a path');
      options.generationManifestPath = resolve(argv[index]);
    } else if (arg === '--output') {
      index += 1;
      if (!argv[index]) throw new Error('--output requires a path');
      options.outputPath = resolve(argv[index]);
    } else if (arg === '--require-no-sentinels') {
      options.requireNoSentinels = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  if (!options.dossierPath) {
    options.dossierPath = resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json');
  }
  if (!options.artifactRoot) {
    throw new Error('--artifact-root is required');
  }
  return options;
}

function hasSentinel(value) {
  if (value === null || value === undefined) return false;
  if (typeof value === 'string') {
    return value.includes('CHANGE_ME') || value.includes('PENDING_ACCEPTANCE') || value.includes('REPLACE_WITH_');
  }
  if (Array.isArray(value)) return value.some(hasSentinel);
  if (typeof value === 'object') return Object.values(value).some(hasSentinel);
  return false;
}

async function readJson(path) {
  return JSON.parse((await readFile(path, 'utf8')).replace(/^\uFEFF/u, ''));
}

async function pathExists(path) {
  try {
    await access(path, fsConstants.F_OK);
    return true;
  } catch {
    return false;
  }
}

async function sha256File(path) {
  return createHash('sha256').update(await readFile(path)).digest('hex');
}

function isSignaturePathLike(value) {
  return (
    typeof value === 'string' &&
    (value.includes('/') ||
      value.includes('\\') ||
      value.endsWith('.json') ||
      value.endsWith('.sig') ||
      value.endsWith('.p7s') ||
      value.endsWith('.cms') ||
      value.endsWith('.minisig'))
  );
}

function normalizeRelativeArtifact(value, label, checks) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    checks.push({ name: `${label} is non-empty`, passed: false });
    return undefined;
  }
  const normalized = value.replaceAll('\\', '/');
  checks.push({ name: `${label} is not a URI`, passed: !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//u.test(normalized) });
  checks.push({ name: `${label} is relative to artifact root`, passed: !isAbsolute(normalized) });
  checks.push({ name: `${label} has no path traversal`, passed: !normalized.split('/').some((part) => part === '..' || part === '.' || part.length === 0) });
  checks.push({ name: `${label} name does not imply secret material`, passed: !forbiddenSecretBundlePattern.test(normalized) });
  return normalized;
}

function resolveArtifact(rootPath, relativePath) {
  const destination = resolve(rootPath, ...relativePath.split('/'));
  const rel = relative(rootPath, destination);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    return undefined;
  }
  return destination;
}

async function inspectArtifact(rootPath, value, label, checks, expectedSha256 = undefined) {
  const relativePath = normalizeRelativeArtifact(value, label, checks);
  if (!relativePath) {
    return { relativePath: value, path: undefined, exists: false, sha256: undefined };
  }
  const path = resolveArtifact(rootPath, relativePath);
  const contained = typeof path === 'string';
  checks.push({ name: `${label} stays inside artifact root`, passed: contained });
  if (!contained) {
    return { relativePath, path: undefined, exists: false, sha256: undefined };
  }
  const exists = await pathExists(path);
  checks.push({ name: `${label} exists`, passed: exists, details: exists ? undefined : { path } });
  if (!exists) {
    return { relativePath, path, exists: false, sha256: undefined };
  }
  const sha256 = await sha256File(path);
  if (expectedSha256 !== undefined) {
    checks.push({
      name: `${label} SHA-256 matches dossier`,
      passed: sha256 === String(expectedSha256).toLowerCase(),
      details: { expected: String(expectedSha256).toLowerCase(), actual: sha256 },
    });
  }
  return { relativePath, path, exists: true, sha256 };
}

function numberAtLeast(value, minimum) {
  return typeof value === 'number' && Number.isFinite(value) && value >= minimum;
}

function semanticLiveEvidenceKind(name) {
  return `secure-transmission.${name.replaceAll(/([a-z])([A-Z])/gu, '$1-$2').toLowerCase()}.v1`;
}

function isStrongSwanIpsecTargetPacketPathBundleVerification(name, evidenceArtifactName) {
  return name === 'strongSwanIpsecTargetPacketPathReport' && evidenceArtifactName === 'targetPacketPathBundleVerification';
}

function isVpnHaTrafficAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'vpnHa300UserFailoverSoakReport' && evidenceArtifactName === 'vpnHaTrafficAcceptanceGuardResult';
}

const vpnHaTrafficBoundaryChecks = [
  'topology requires four gateway/firewall workers across at least three failure domains',
  'topology requires 300 sessions before and after one gateway loss',
  'topology capacity math proves configured per-gateway session limits can carry the required pre-failure and post-failure loads',
  'topology forbids shared UDP VIP and requires immutable per-gateway endpoint mapping',
  'workload profile requires production-equivalent multi-application traffic',
  'workload profile requires rekey, reconnect storm, policy removal, and revocation under load',
  'performance thresholds include numeric latency, loss, throughput, reconnect, queue, and resource ceilings in completed site contracts',
  'firewall apply and revocation targets remain bounded to five seconds',
  'all required acceptance evidence switches are retained',
  'retained evidence exactly names load, traffic-profile, failover, reconnect, rekey, policy, revocation, performance, no-bypass, audit, soak, and signed acceptance artifacts',
  'retained evidence artifact names do not imply retained secret material, client bundles, or raw tunnel keys',
  'end-to-end guide requires 300 concurrent production-equivalent tunnels after one gateway loss',
  'status page records four-node N+1 and soak as production blockers',
  'Kubernetes runbook requires 300 sessions, loss of one gateway, and 24-72 hour soak before production',
  'firewall operations require 300-tunnel N-1 workload and soak thresholds',
];

function isPhysicalNoBypassExternalAccessGuardResult(name, evidenceArtifactName) {
  return (
    (name === 'physicalNoBypassMatrixReport' || name === 'loadBalancerSourceIpAndSniReport') &&
    evidenceArtifactName === 'externalAccessContractGuardResult'
  );
}

const externalAccessNoBypassBoundaryChecks = [
  'portal/broker load balancer uses L4 TLS pass-through',
  'portal/broker load balancer preserves SNI',
  'portal/broker rejects wrong SNI and unapproved source CIDRs',
  'completed site contract binds portal/broker source CIDRs to Kubernetes site values',
  'gateway advertisement mode is per-gateway endpoints',
  'shared UDP VIP is explicitly forbidden',
  'gateway contract requires at least four endpoints',
  'gateway advertisement health includes local firewall, IKEv2 listener, NAT-T listener, XFRM, lease, and interface',
  'protected application VIPs route only behind gateway/firewall',
  'backends allow only protected gateway/firewall path',
  'direct access is denied from all non-tunnel and infrastructure network classes',
  'direct-denial test matrix covers every source class against VIP and backend destinations',
  'backend default drop, route, source-IP preservation, physical ACL, packet capture, and firewall-log evidence are required',
  'production evidence requires protected VIP/backend direct denial, source-IP preservation, backend routes, and host firewall default-drop',
  'product charter requires protected applications only through tunnel/firewall and forbids routed or firewall-allowed direct paths',
];

function isKubeadmHaBootstrapGuardResult(name, evidenceArtifactName) {
  return name === 'threeControlPlaneApiFailoverReport' && evidenceArtifactName === 'kubeadmHaBootstrapGuardResult';
}

const kubeadmHaBootstrapBoundaryChecks = [
  'checked file keys exactly match the kubeadm HA bootstrap source contract',
  'expected node-layout role keys exactly match control-plane, control-worker, and gateway/firewall groups',
  'cluster template uses external API load-balancer endpoint',
  'local stacked etcd data directory is configured',
  'control-plane join uses API LB endpoint',
  'control-plane join requires certificate key',
  'worker join uses API LB endpoint',
  'worker join cannot create a control plane',
  'node layout has three control planes',
  'node layout has three control workers',
  'node layout has four gateway/firewall workers',
  'node layout spans three topology zones',
  'cluster validator requires three failure domains',
  'cluster validator verifies gateway/firewall capacity after largest zone loss',
  'cluster validator rejects control-plane/workload overlap',
  'cluster validator rejects control-workload and gateway/firewall overlap',
  'cluster validator requires default-deny namespaces',
  'node layout exact role counts are 3 control planes, 3 control workers, 4 gateway workers',
  'node layout placeholders are exact and unique across control-plane, control-worker, and gateway/firewall role labels',
  'node layout pins the commissioned three-zone distribution for each role',
  'node layout taints match every dedicated control-worker and gateway/firewall node exactly once',
  'gateway/firewall workers retain at least two nodes after the largest single-zone loss',
];

function isOnpremDependenciesCommissioningGuardResult(name, evidenceArtifactName) {
  return name === 'externalPostgresHaRestoreReport' && evidenceArtifactName === 'onpremDependenciesCommissioningGuardResult';
}

const onpremDependenciesCommissioningBoundaryChecks = [
  'contract has expected kind',
  'completed site contract contains no CHANGE_ME sentinels when required',
  'contract requires every chart site prerequisite',
  'site prerequisite keys exactly match the on-prem dependency contract',
  'PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO/RTO',
  'PostgreSQL HA evidence keys exactly match the on-prem dependency contract',
  'CA/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL, monitoring, key protection, and compromise runbook',
  'CA/revocation evidence keys exactly match the on-prem dependency contract',
  'IdP/MFA evidence covers production IdP, token contract, MFA freshness, admin MFA, mappings, fail-closed, and break-glass',
  'IdP/MFA evidence keys exactly match the on-prem dependency contract',
  'DNS/NTP evidence covers redundancy, controlled VIP names, AXFR/recursion denial, NTP redundancy, and clock skew',
  'DNS/NTP evidence keys exactly match the on-prem dependency contract',
  'offline registry evidence covers image digests, tool pins, bundle verification, chain of custody, no Internet pulls, and SBOM review',
  'offline registry evidence keys exactly match the on-prem dependency contract',
  'monitoring/audit evidence covers SIEM/WORM, gateway/firewall logs, dependency health, time/cert alerts, retention, and support bundles',
  'monitoring/audit evidence keys exactly match the on-prem dependency contract',
  'network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints, VIP/backend denies, ACLs, and CNI default deny',
  'network no-bypass evidence keys exactly match the on-prem dependency contract',
  'retained evidence names every PostgreSQL, CA/CRL, IdP/MFA, DNS/NTP, offline bundle, SIEM/WORM, no-bypass, and signed approval artifact exactly once',
  'retained evidence keys exactly match the on-prem dependency contract',
  'retained on-prem dependency evidence does not name PFX, password, private-key, raw-secret, database-dump, CA private-key, IdP secret, or registry credential artifacts',
  'site-values example lists all prerequisites as evidence-backed booleans',
  'chart values lists all prerequisites',
  'schema requires all prerequisite keys',
  'chart helper fails render on any unmet prerequisite',
  'root README states production requires HA PostgreSQL, DNS, CA, gateway, proxy, firewall, logging, and backup services',
  'Kubernetes README says production nodes must not download during install',
  'Kubernetes README requires completing site prerequisite evidence before production values',
  'end-to-end guide requires proof pack after LAN acceptance, packet-path, and capacity proofs',
  'end-to-end guide keeps production boundary for HA database, CA, IdP, DNS, load-balancer, strongSwan/IPsec, and no-bypass evidence',
  'acceptance doc requires DNS and HA acceptance',
  'operations doc monitors DNS, CA, database, SIEM, and certificate expiry',
];

function isWindowsInstallerEnrollmentAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'windowsClientInstallerEnrollmentReport' && evidenceArtifactName === 'windowsInstallerEnrollmentAcceptanceGuardResult';
}

const windowsClientInstallerEnrollmentBoundaryChecks = [
  'installer trust-anchor requirements forbid PFX/password bundles and require prompt-free public trust anchors, ACL evidence, manifest validation, and audit',
  'TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key, public CSR, RA attestation, cleanup, exact selector, and no prompt evidence',
  'certificate lifecycle requirements retain pinned endpoints, returned-chain validation, client-auth profile, mTLS renewal, 204 revocation, broker denial, CRL/OCSP, and SIEM evidence',
  'package lifecycle requirements retain signatures, publisher allow-list, SBOM/vulnerability, install/update/repair/rollback/uninstall, credential removal, and post-uninstall denial',
  'retained Windows installer/enrollment evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds',
  'Windows release contract already forbids PFX/password prompts and requires TPM/RA, lifecycle, signed package, rollback, and uninstall evidence',
  'Windows bypass contract already requires no-PFX enrollment, TPM key proof, certificate revocation, signed installer operations, and customer acceptance',
  'production dossier requires installer/enrollment static guard, live signed installer and TPM/WFP reports, and retained installer/enrollment evidence bundle',
  'core enrollment API permits only non-exportable TPM-backed public CSR/attestation enrollment and cleans temporary keys on failed enrollment',
  'installer manifest source enforces signature, protected ACL, rollback fail-closed, signed elevated uninstall, and no partial-failure success',
  'certificate lifecycle client sends only public CSR/attestation material and accepts revocation only as HTTP 204',
  'TPM key store uses non-exportable Microsoft Platform Crypto Provider LocalMachine key material',
  'TPM key store validates issued LocalMachine leaf certificate profile before install',
  'broker certificate selector binds LocalMachine certificate, exact thumbprint, CNG key, and non-exportable key policy',
  'Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested',
  'client README documents no PFX/password, installer trust anchors, TPM enrollment lifecycle, signed package lifecycle, and target evidence blockers',
  'end-to-end guide documents no bundle password, no production PFX, TPM/RA attestation, trust-anchor delivery, and signed installer evidence',
  'status page records installer/enrollment proof and release blocker boundary',
  'local proof pack runs and summarizes Windows installer/enrollment acceptance before production dossier',
  'manifest writer and verifier retain Windows installer/enrollment acceptance artifact hashes',
];

function isProductionIdentityPkiAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'idpMfaClaimAcceptanceReport' && evidenceArtifactName === 'productionIdentityPkiAcceptanceGuardResult';
}

const productionIdentityPkiBoundaryChecks = [
  'identity/MFA acceptance requires production IdP, OIDC claims, MFA freshness, admin session, and session invalidation evidence',
  'device certificate acceptance requires no-PFX CSR lifecycle, RA attestation, mTLS renewal/revocation, CRL, and revocation evidence',
  'admin/user access acceptance requires create/change/disable, grant/revoke, selected-user scope, policy epoch, audit, and break-glass evidence',
  'PKI monitoring acceptance requires root/issuing CA, CRL/OCSP, broker rejection, and compromise drill evidence',
  'retained production identity/PKI evidence does not name PFX, password, or private-key bundle artifacts',
  'auth route verifies OIDC issuer/audiences, subject consistency, approved MFA evidence, admin-device binding, password-admin bypass rejection, and token-expiry session ceiling',
  'certificate schemas/source reject lifecycle PFX/private-key material and accept CSR/attestation only',
  'certificate lifecycle requires bootstrap bearer only for enrollment and mTLS proof for renewal/revocation',
  'certificate authority fails closed without CA or RA attestation and supports RA-signed verdict verification',
  'certificate renewal requires RA-attested rotated CSR keys before CA issuance',
  'RA attestation binds device id, CSR SHA-256, and public-key SPKI SHA-256',
  'tunnel route requires current MFA and verified device certificate for tunnel assertions',
  'device tunnel credential mutation requires current MFA administrator evidence before audited write',
  'admin tunnel session termination requires current MFA administrator evidence before audited revocation',
];

function isAdminControlPlaneAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'adminJumpHostDevicePostureReport' && evidenceArtifactName === 'adminControlPlaneAcceptanceGuardResult';
}

const adminControlPlaneBoundaryChecks = [
  'administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence',
  'contract records exact commissioned admin portal source CIDRs that are canonical, unique, and narrow',
  'contract records exact commissioned admin jump hosts and administrator devices',
  'commissioned admin sources are explicitly tied to Kubernetes values, external-access contract, and retained tests',
  'NGINX portal server includes generated admin allow-list while broker remains separate mTLS SNI',
  'NetworkPolicy keeps web ingress CIDR-scoped and API ingress web-pod only',
  'server routes require named administrator sessions and privileged reauthentication',
  'server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass',
  'product charter requires approved admin devices, named MFA administrators, management-network access, audit, second approval, and no single admin-PC dependency',
];

function isBrokerEdgeMtlsCrlAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'brokerEdgeMtlsCrlRolloverReport' && evidenceArtifactName === 'brokerEdgeMtlsCrlAcceptanceGuardResult';
}

const brokerEdgeMtlsCrlBoundaryChecks = [
  'SNI/load-balancer acceptance requires dedicated broker SNI, L4 TLS pass-through, source IP preservation, SNI rejection, and two Ready replicas',
  'NGINX mTLS acceptance requires client CA/CRL, broker-only verification, disabled session resumption, recomputed forwarded leaf, exact proxy CIDRs, and hostile-header rejection',
  'revocation rollout acceptance requires current/no/revoked/expired certificate tests, CRL digest rollout, maxUnavailable=0, CRL freshness alerting, and fail-closed behavior',
  'retained broker edge mTLS/CRL evidence does not name PFX, password, or private-key bundle artifacts',
  'external access contract preserves broker L4 pass-through and two Ready web endpoint publication',
  'NGINX default server rejects no-SNI and broker mTLS disables session resumption',
  'NGINX broker requires client CA, client CRL, and verify_client when enabled and fails closed when disabled',
  'API mTLS peer handling trusts only allowed immediate proxy CIDRs and recomputes the leaf certificate thumbprint',
  'tunnel broker routes require the verified mTLS peer thumbprint for assertions and gateway operations',
  'Helm web deployment rolls pods on client CRL digest and uses maxUnavailable zero with at least two replicas',
];

function isGatewayFleetLifecycleAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'gatewayFleetLifecycleFailoverReport' && evidenceArtifactName === 'gatewayFleetLifecycleAcceptanceGuardResult';
}

const gatewayFleetLifecycleBoundaryChecks = [
  'fleet topology requires four gateway/firewall workers, three failure domains, 100-session worker cap, per-gateway endpoints, and no shared UDP VIP',
  'admin lifecycle requires disabled-by-default gateways, activate/drain/disable, MFA admin, audit, optimistic conflict, and disabled redemption rejection',
  'readiness, lease, capacity, and ACK requirements have positive finite heartbeat/lease bounds and fail closed',
  'failover policy requires fresh gateway assertions, no arbitrary selection, token revocation, endpoint withdrawal, 300 surviving sessions, no bypass, and audit export',
  'retained evidence includes every required gateway inventory, pools, admin lifecycle, heartbeat, ACK, revocation, withdrawal, failover, capacity, no-bypass, audit, and signed owner key',
  'retained evidence exactly names gateway fleet lifecycle artifacts',
  'retained evidence artifact names do not imply retained secret material, gateway tokens, ACK keys, or client bundles',
  'server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state',
  'server route code implements admin drain/disable and clears stale readiness on disable',
  'server route code requires current MFA administrator evidence before gateway lifecycle mutation',
  'server tests retain gateway admission, runtime heartbeat, capacity, policy freshness, and MFA-gated lifecycle coverage',
  'gateway production config guard preserves heartbeat, SignedEnvelopeV2 ACK, policy, and revocation freshness bounds',
  'external access contract requires per-gateway endpoints and local firewall/IKEv2/NAT-T/XFRM/listener/lease/interface health',
  'VPN HA contract preserves N+1 300-session failover, endpoint withdrawal, fresh assertion, and no-bypass load evidence',
  'production dossier requires gateway fleet lifecycle static guard, live failover report, and retained evidence bundle',
  'Kubernetes README documents gateway fleet lifecycle acceptance before production',
  'end-to-end guide documents gateway fleet lifecycle acceptance and stop conditions',
];

function isLinuxDataplaneCommissioningGuardResult(name, evidenceArtifactName) {
  return name === 'linuxGatewayFirewallTargetHostReport' && evidenceArtifactName === 'linuxDataplaneCommissioningGuardResult';
}

const linuxDataplaneCommissioningBoundaryChecks = [
  'contract has expected kind',
  'contract top-level keys exactly match the Linux target-host commissioning contract',
  'target-host keys exactly match the commissioned node identity and posture contract',
  'commissioned path keys exactly match the node-resident data-plane file contract',
  'self-check row keys exactly match the non-mutating command contract',
  'systemd evidence keys exactly match the fail-closed ordering contract',
  'firewall kernel evidence keys exactly match the nftables and conntrack contract',
  'tunnel gateway evidence keys exactly match the strongSwan/IPsec and revocation contract',
  'HA no-bypass evidence keys exactly match the local-health withdrawal and no-direct-path contract',
  'package evidence keys exactly match the target-host package and rollback contract',
  'retained evidence keys exactly match the target-host artifact retention contract',
  'completed site contract contains no CHANGE_ME sentinels when required',
  'target host is a dedicated node-resident gateway/firewall worker',
  'target host requires taint, NTP, and persistent local firewall state',
  'commissioned paths include systemd units, strongSwan config, XFRM interface, ACK keys, policy inbox, ACK file, and durable state',
  'all required Linux target-host self-check names are present',
  'all Linux target-host self-checks are non-mutating and require exit code zero',
  'contract requires fail-closed systemd ordering and gateway withdrawal evidence',
  'contract requires nftables default-drop, tuple, conntrack, expiry, replay, crash, and tamper evidence',
  'contract requires reviewed strongSwan/IKEv2, XFRM, PQ/rekey, CRL, broker-address, assertion, and revocation evidence',
  'contract requires HA, local-health withdrawal, and no-bypass evidence',
  'contract requires pinned package, permissions, unique ACK key, rollback, rotation, and monitoring evidence',
  'retained target-host evidence exactly names systemd, nftables, conntrack, XFRM/IPsec, load-balancer withdrawal, no-bypass, failover, and soak artifacts',
  'retained target-host evidence artifact names are unique',
  'retained target-host evidence artifact names do not imply retained secret material, ACK keys, tunnel profiles, or client bundles',
  'firewall unit starts before strongSwan and gateway agent',
  'firewall unit enforces default-drop baseline before watch',
  'firewall unit exposes ACK private key only through systemd credential',
  'firewall unit has only CAP_NET_ADMIN and protected write paths',
  'gateway agent requires and binds to firewall and strongSwan',
  'gateway agent runs unprivileged without Linux capabilities',
  'strongSwan drop-in cannot outlive authorization agent or firewall',
  'strongSwan drop-in starts after firewall and before gateway agent',
  'firewall drop-in watches gateway-owned policy inbox',
  'firewall operations require deny-all before VPN accepts clients',
  'firewall operations require unique per-gateway ACK private key',
  'firewall operations require 300-tunnel N-1 workload and soak evidence',
  'firewall operations require CNI, kube-proxy, load-balancer/BGP, and physical no-bypass composition',
  'Kubernetes runbook prefers node-resident systemd data plane for production',
  'Kubernetes runbook warns NetworkPolicy cannot isolate host-network traffic',
  'end-to-end guide requires node-resident data-plane services in first release',
  'end-to-end guide requires direct VIP/backend denial acceptance',
];

function isWindowsClientAppGuardDnsAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'windowsClientAppGuardDnsReport' && evidenceArtifactName === 'windowsClientAppGuardDnsAcceptanceGuardResult';
}

const windowsClientAppGuardDnsBoundaryChecks = [
  'final executable inventory requires signed installer-maintained inventory, roles, SHA-256, Authenticode publisher approval, runtime recheck, fail-closed inventory change, manifest parity, and WFP parity evidence',
  'WFP ALE application guard requires ALE_AUTH_CONNECT v4/v6, exact native application IDs, fingerprints, endpoint-bound permits, all-process block, shape readback, DACL repair/readback, and rollback rejection',
  'user scope requires any-authenticated and selected-identity modes, unauthorized-user denial, WTS multi-session isolation, SID/session/logon-LUID OIDC binding, protected IPC, epoch advancement, and audit correlation',
  'protected DNS transition requires exact signed bootstrap resolvers, only port 53, tunnel/gateway proof before protected DNS, bootstrap permit removal, signed protected resolver IPs, commissioned interface alias, rollback, and fail-closed disable behavior',
  'DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH/DoT/DoQ/QUIC, resolver failover, IPv4/IPv6 DNS leaks, route/adapter tamper, executable swap, and local-admin bypass attempts',
  'retained Windows app-guard/DNS evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds',
  'target/release/installer/bypass contracts already require executable inventory, WFP parity, protected DNS, user scope, signed installer, and DNS bypass evidence',
  'WFP compiler source enforces literal endpoint IPs, exact bootstrap DNS, one network role per executable path, active DNS phase switch, encrypted DNS/QUIC blocks, and no unconditional permits',
  'native WFP source resolves and fingerprints exact application IDs on ALE_AUTH_CONNECT v4/v6 and rejects rollback',
  'native WFP source creates protected DACLs, repairs managed ACLs, and reads back provider/sublayer/filter security descriptors',
  'runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy, uses commissioned protected DNS, validates DNS interface/server inputs, and leaves WFP active on cleanup failure',
  'installer manifest and program source bind final inventory to commissioned executable inventory and runtime digest/publisher checks',
  'client README and end-to-end guide keep app guard, protected DNS, spoofing/exfiltration, final inventory, and user-scope evidence as production blockers',
  'status page records ALE exact-executable and protected-DNS spoofing/exfiltration stop condition',
  'production dossier requires app-guard/DNS static guard, live signed report, and retained evidence bundle',
  'local proof pack runs and summarizes Windows app-guard/DNS acceptance before production dossier',
  'manifest writer and verifier retain Windows app-guard/DNS acceptance artifact hashes',
];

function isWindowsClientBypassAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'windowsClientHardwareBypassMatrixReport' && evidenceArtifactName === 'windowsClientBypassAcceptanceGuardResult';
}

const windowsClientBypassBoundaryChecks = [
  'target matrix requires Windows builds, hardware models, TPM/Secure Boot, user profiles, WTS, and adapter profiles',
  'target matrix keys exactly match the Windows client bypass contract',
  'WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition, encrypted DNS/QUIC, sleep, process kill, local admin, hostile driver, and failover',
  'WFP and network bypass keys exactly match the Windows client bypass contract',
  'identity, certificate, and tunnel matrix forbids PFX/password enrollment and requires TPM, MFA, IKEv2/IPsec binding, revocation, and protected DNS evidence',
  'identity, certificate, and tunnel keys exactly match the Windows client bypass contract',
  'installer and operations matrix requires signed package, executable inventory/WFP parity, rollback/uninstall, SIEM/WORM, health containment, and signed customer acceptance',
  'installer and operations keys exactly match the Windows client bypass contract',
  'retained evidence names every target hardware, bypass, identity, tunnel, installer, audit, and signed acceptance artifact',
  'retained evidence keys exactly match the Windows client bypass contract',
  'retained Windows bypass evidence artifact names are unique',
  'retained Windows bypass evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds',
  'release contract already keeps broad WFP, protected DNS, local-admin, IKEv2/IPsec, and no-PFX acceptance requirements',
  'strongSwan architecture keeps no-bypass, WFP, IPsec gateway binding, TPM, and target packet path explicit',
  'PQC architecture keeps no-PFX, protected DNS, Windows Filtering Platform, strongSwan gateway binding, and revocation explicit',
  'end-to-end guide names target hardware stop conditions and Windows bypass evidence',
  'status page keeps Windows target hardware bypass evidence as a production blocker',
  'production dossier requires Windows bypass static guard, live hardware/bypass report, and retained evidence bundle',
  'local proof pack runs and summarizes Windows client bypass acceptance before production dossier',
  'manifest writer and verifier retain Windows client bypass acceptance artifact hashes',
];

function isWindowsClientProductionPromotionGuardResult(name, evidenceArtifactName) {
  return name === 'windowsClientProductionPromotionReport' && evidenceArtifactName === 'windowsClientProductionPromotionGuardResult';
}

function isWindowsClientReleaseAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'windowsClientSignedInstallerReport' && evidenceArtifactName === 'windowsClientReleaseAcceptanceGuardResult';
}

const windowsClientReleaseBoundaryChecks = [
  'contract has expected kind',
  'completed site contract contains no CHANGE_ME sentinels when required',
  'target baseline requires TPM, Microsoft Platform Crypto Provider, BFE boot coverage, LocalSystem service, and signed drivers',
  'package acceptance requires signed install/update/rollback/repair/uninstall and SBOM evidence',
  'package acceptance keys exactly match the Windows client release contract',
  'identity acceptance forbids PFX/password prompts and requires TPM/RA, lifecycle, CRL/OCSP, OIDC/MFA, and broker bridge evidence',
  'identity/certificate acceptance keys exactly match the Windows client release contract',
  'network bypass acceptance requires WFP pre-readiness, early boot, ACL, leak, churn, local-admin, protected DNS, and disconnect evidence',
  'network bypass acceptance keys exactly match the Windows client release contract',
  'tunnel acceptance requires reviewed IKEv2/IPsec, exact gateway binding, failover assertion, packet path, XFRM/rekey/reconnect/revocation evidence',
  'tunnel acceptance keys exactly match the Windows client release contract',
  'retained evidence names signed package, WFP, TPM, certificate, IdP, tunnel, reconnect, and release approval reports',
  'retained Windows release evidence artifact names are unique',
  'retained Windows release evidence artifact names do not imply PFX, PKCS#12, private keys, client bundles, passwords, secrets, raw keys, or seeds',
  'client README states MSI signing and install remain blocked',
  'client README states no PFX importer or bundle password exists',
  'strongSwan architecture keeps IKEv2/IPsec and TPM-backed device key boundaries explicit',
  'PQC architecture requires TPM/device proof, protected DNS, WFP no-bypass, strongSwan gateway binding, and revocation',
  'strongSwan architecture keeps Windows client production architecture in scope',
  'installer manifest source enforces signed update, rollback fail-closed, and signed elevated uninstall evidence',
];

const windowsClientProductionPromotionBoundaryChecks = [
  'identity and enrollment promotion requires IdP/MFA, signed claims, TPM RA, no PFX/password distribution, non-exportable key, renewal/revocation, and CRL/OCSP denial evidence',
  'tunnel and IPsec promotion requires approved IKEv2/IPsec, negotiated IKE profile, target packet path, no non-IPsec fallback, gateway binding, rekey, failover, and capacity evidence',
  'WFP, DNS, and no-bypass promotion requires early boot fail-closed, persistent WFP, exact app permits, DACL readback, retained native-operation fault injection, protected DNS transition, leak denial, tamper denial, and local-admin/driver assessment evidence',
  'package lifecycle promotion requires signed package inventory, publisher thumbprints, prompt-free trust anchors, signed update/repair/rollback/uninstall, post-uninstall denial, support redaction, and SIEM/WORM evidence',
  'operator acceptance requires Windows client, security, network, identity/PKI, operations, and customer owner signoff',
  'Windows production client source contains no PFX/PKCS#12 import APIs, password-bearing certificate constructors, SecureString certificate-password plumbing, or X509KeyStorageFlags import policy',
  'tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup and refuses inactive or wrong-generation protection health',
];

function isExternalHaServicesAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'externalHaServicesAcceptanceReport' && evidenceArtifactName === 'externalHaServicesAcceptanceGuardResult';
}

const externalHaServicesBoundaryChecks = [
  'contract has expected kind',
  'completed site contract contains no CHANGE_ME sentinels when required',
  'PostgreSQL external HA acceptance retains topology, TLS, failover, readiness withdrawal, restore, PITR, capacity, and RPO/RTO requirements',
  'PostgreSQL external HA keys exactly match the external services contract',
  'identity/PKI acceptance retains production IdP/MFA, OIDC/JWKS claim behavior, MFA/admin freshness, fail-closed outage, CA key protection, TPM/RA, CRL/OCSP, and broker denial requirements',
  'identity/PKI keys exactly match the external services contract',
  'DNS/NTP acceptance retains authoritative and resolver failover, controlled VIP answers, AXFR/recursion denial, NTP failover, and clock-skew requirements',
  'DNS/NTP keys exactly match the external services contract',
  'Kubernetes/network acceptance retains API/etcd, CNI, load-balancer SNI/client IP, broker mTLS passthrough, per-gateway endpoint health, admin CIDR, no-bypass, and physical ACL requirements',
  'Kubernetes/network keys exactly match the external services contract',
  'offline registry/monitoring/backup acceptance retains registry HA, chain of custody, dashboards, SIEM/WORM, support bundle, backup/rollback/break-glass, alert firing, and signed acceptance requirements',
  'offline registry/monitoring/backup keys exactly match the external services contract',
  'target matrix covers failure domains, normal/failover/disaster modes, reconnect storm under dependency failover, negative fail-closed behavior, and owner signatures',
  'target matrix keys exactly match the external services contract',
  'retained evidence names every external dependency report, negative matrix, and signed acceptance artifact exactly once',
  'retained evidence keys exactly match the external services contract',
  'retained external HA services evidence does not name PFX, password, or private-key bundle artifacts',
  'on-prem dependency gate remains linked to HA PostgreSQL, CA, IdP, DNS/NTP, registry, monitoring, and no-bypass prerequisites',
  'operations and identity/PKI guards already require backup/restore, SIEM/WORM, IdP/MFA, RA/TPM, CRL/OCSP, and broker revoked-certificate denial evidence',
  'broker edge and external access guards already require per-replica CRL behavior, SNI pass-through, source IP preservation, endpoint health withdrawal, and physical no-bypass reports',
  'site values keeps production prerequisites false until evidence is attached',
  'production dossier requires external HA services static guard, live external service reports, and retained evidence bundle',
  'Kubernetes README documents the external HA services acceptance gate and its production boundary',
  'end-to-end guide documents the external HA services acceptance gate before production',
  'status page records external HA services proof and production blocker boundary',
  'local proof pack runs and summarizes external HA services acceptance before production dossier',
  'manifest writer and verifier retain external HA services artifact hashes',
];

function isOperationsResilienceAcceptanceGuardResult(name, evidenceArtifactName) {
  return (
    (name === 'backupRestoreDrillReport' || name === 'siemWormAuditExportReport') &&
    evidenceArtifactName === 'operationsResilienceAcceptanceGuardResult'
  );
}

const operationsResilienceBoundaryChecks = [
  'contract has expected kind',
  'completed site contract contains no CHANGE_ME sentinels when required',
  'observability/audit acceptance retains dashboard, alert, audit-chain, SIEM/WORM, dropped-event, time-sync, certificate, CRL, and OCSP requirements',
  'observability/audit keys exactly match the operations resilience contract',
  'backup/restore acceptance retains PostgreSQL, isolated restore, etcd, release media, CA/HSM, DNS, RPO/RTO, and audit continuity requirements',
  'backup/restore keys exactly match the operations resilience contract',
  'rollback/break-glass acceptance retains offline bundle, Helm values, database restore, high-water, retired key, dual-control, cleanup, and handover requirements',
  'rollback/break-glass keys exactly match the operations resilience contract',
  'support/incident acceptance retains encrypted bundle, secret exclusion, redaction, incident identifiers, approved channel, and post-incident retention requirements',
  'support/incident keys exactly match the operations resilience contract',
  'retained evidence names every dashboard, alert, SIEM/WORM, audit anchor, restore, RPO/RTO, rollback, high-water, support bundle, handover, and signed acceptance artifact exactly once',
  'retained evidence keys exactly match the operations resilience contract',
  'retained operations evidence does not name PFX, password, or private-key bundle artifacts',
  'on-prem dependency contract already requires monitoring/audit, support bundle, PostgreSQL restore, DNS/NTP, and network no-bypass evidence',
  'security assurance contract requires database restore, rollback, break-glass, backup escrow, and monitoring retention acceptance',
  'VPN HA contract requires monitoring/audit export for injected failures',
  'support bundle script encrypts to age recipient, writes manifest, redacts sensitive headers/fields, and excludes secret/private-key/database material',
  'operations guide defines daily/weekly/monthly monitoring, restore, rollback, break-glass, and backup requirements',
  'FDE manual requires no secrets in support tickets, external HA backup evidence, isolated restore, RPO/RTO, recovery gates, and SIEM missing-log response',
  'handover checklist requires backup/restore guide, high-water backup/disable procedure, SIEM/WORM audit-chain anchor, and operational failover tests',
  'production dossier requires operations resilience static guard and existing live SIEM/backup/security drill reports',
  'production dossier retains operations resilience site contract and drill evidence bundle',
  'Kubernetes README documents operations resilience acceptance before production',
  'end-to-end guide documents operations resilience acceptance and production evidence',
  'status page records operations resilience proof and production blocker boundary',
  'local proof pack runs and summarizes operations resilience acceptance before production dossier',
  'manifest writer and verifier retain operations resilience artifact hashes',
];

function isSecurityAssuranceAcceptanceGuardResult(name, evidenceArtifactName) {
  return (
    (name === 'securityAssuranceKeyCeremonyFailureDrillReport' || name === 'threatModelPenetrationTestReport') &&
    evidenceArtifactName === 'securityAssuranceAcceptanceGuardResult'
  );
}

const securityAssuranceBoundaryChecks = [
  'contract has expected kind',
  'completed site contract contains no CHANGE_ME sentinels when required',
  'checked file keys exactly match the security-assurance source contract',
  'contract top-level keys exactly match the security-assurance contract',
  'site keys exactly match the security-assurance contract',
  'assurance review keys exactly match the security-assurance contract',
  'penetration-test keys exactly match the security-assurance contract',
  'key-ceremony and secrets keys exactly match the security-assurance contract',
  'failure and rollback drill keys exactly match the security-assurance contract',
  'risk and customer acceptance keys exactly match the security-assurance contract',
  'all assurance review requirements are retained',
  'all penetration-test requirements are retained',
  'all key-ceremony and secrets requirements are retained',
  'all failure and rollback drill requirements are retained',
  'all risk and customer acceptance requirements are retained',
  'retained artifacts name every threat model, review, pentest/retest, key ceremony, backup escrow, emergency rotation, failure drill, risk, handover, and signed acceptance artifact exactly once',
  'retained security-assurance evidence does not name PFX, password, private-key, raw-secret, database-dump, or unencrypted-key artifacts',
  'production dossier requires entropy/key-rotation and security-assurance static guard evidence',
  'production dossier requires signed security assurance live evidence',
  'production dossier retains entropy and security-assurance artifacts',
  'Kubernetes README documents security assurance gate and signed live evidence',
  'end-to-end guide documents security assurance gate and signed live evidence',
  'acceptance guide requires evidence records and exception governance',
  'operations guide retains recurring drills and emergency security procedures',
  'risk register requires owner, scope, compensating controls, residual risk, expiry, and approvers',
  'proof pack and manifest retain the security assurance guard',
  'status page keeps final assurance stop condition explicit',
];

function isOfflineSupplyChainAcceptanceGuardResult(name, evidenceArtifactName) {
  return name === 'offlineSupplyChainSignatureSbomReport' && evidenceArtifactName === 'offlineSupplyChainAcceptanceGuardResult';
}

const offlineSupplyChainBoundaryChecks = [
  'checked file keys exactly match the offline supply-chain source contract',
  'contract top-level keys exactly match the offline supply-chain contract',
  'release candidate keys exactly match the offline supply-chain contract',
  'workload image rows contain only the exact offline supply-chain image contract keys',
  'workload image names exactly match the four project workloads',
  'offline bundle evidence keys exactly match the locked offline bundle contract',
  'signature/SBOM/provenance evidence keys exactly match the release-integrity contract',
  'Node runtime baseline evidence keys exactly match the approved runtime contract',
  'install runtime evidence keys exactly match the offline install contract',
  'contract has expected kind',
  'completed site contract contains no CHANGE_ME sentinels when required',
  'release candidate records version, source revision, evidence ID, bundle ID, registry, and Node runtime baseline',
  'contract lists the four project workload images with digest, signature, SBOM, provenance, and vulnerability requirements',
  'offline bundle evidence requires locked artifacts, local import/install, no Internet pulls, and chain of custody',
  'signature, SBOM, provenance, vulnerability, and release-approval evidence are required',
  'Node runtime baseline evidence covers host and container runtime pins plus scans',
  'install runtime evidence covers Helm/Kubernetes/containerd pins, Never pulls, digest schema, and production evidence ID',
  'retained evidence names every lock, signature, release approval, custody, SBOM, provenance, vuln, Node runtime, import, install, render, and version-pin artifact exactly once',
  'retained offline supply-chain evidence does not name PFX, password, private-key, raw-secret, signing-key, registry credential, Docker password, or npm token artifacts',
  'offline lock template has expected columns and project image rows',
  'offline lock template includes Kubernetes, containerd, chart, project image, kubeadm image, and CNI rows',
  'offline verifier rejects sentinels, unsafe paths, duplicate/missing required rows, symlink payloads, malformed SHA-256, missing artifacts, and checksum mismatch',
  'offline verifier requires image runtime references and canonical sha256 digests',
  'offline image importer verifies bundle, requires root, imports with ctr, and readbacks locked digest',
  'offline chart installer verifies bundle, binds site image references to the lock, and uses locked Helm/chart with atomic wait',
  'Dockerfile pins Node and NGINX base images by digest',
  'server, gateway, and firewall packages declare Node 22 or newer',
  'Dockerfile uses npm ci lockfile installs',
  'chart values default to imagePullPolicy Never and digest placeholders',
  'chart schema requires workload images by @sha256 digest and pullPolicy Never',
  'chart production guard requires commissioned evidence ID and rejects pending evidence',
  'Kubernetes README requires offline bundle build, scan, sign, SBOM/provenance, signature verification, and no Internet pulls',
  'end-to-end guide requires scan/SBOM/provenance/signing and Node 22 target runtime',
  'status page keeps offline bundle, signatures, SBOM, provenance, vulnerability policy, and Node runtime as stop condition',
  'version pins forbid stable/latest substitution and require new reviewed lock manifest for patches',
];

async function addTargetPacketPathBundleVerificationChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isStrongSwanIpsecTargetPacketPathBundleVerification(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before packet-path bundle verification parsing`,
      passed: false,
    });
    return;
  }

  let verification;
  try {
    verification = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as target packet-path bundle verification JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as target packet-path bundle verification JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const expectedArtifactCount = 23;
  const failedVerificationChecks = Array.isArray(verification.checks)
    ? verification.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected target packet-path verification kind`,
    passed: verification.kind === 'secure-transmission.target-packet-path-evidence-bundle-verification.v1',
    details: { actual: verification.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: verification.result === 'pass',
    details: { actual: verification.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all packet-path verifier checks passing`,
    passed: Array.isArray(verification.checks) && verification.checks.length > 0 && failedVerificationChecks.length === 0,
    details: failedVerificationChecks.length === 0 ? undefined : { failedVerificationChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} hash-binds the complete packet-path artifact set`,
    passed:
      verification.contract?.retainedEvidenceArtifacts === expectedArtifactCount &&
      verification.bundle?.expectedArtifactCount === expectedArtifactCount &&
      Array.isArray(verification.artifactHashes) &&
      verification.artifactHashes.length === expectedArtifactCount,
    details: {
      expectedArtifactCount,
      contractRetainedEvidenceArtifacts: verification.contract?.retainedEvidenceArtifacts,
      bundleExpectedArtifactCount: verification.bundle?.expectedArtifactCount,
      artifactHashes: Array.isArray(verification.artifactHashes) ? verification.artifactHashes.length : undefined,
    },
  });
}

async function addKubeadmHaBootstrapGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isKubeadmHaBootstrapGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before kubeadm HA bootstrap guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as kubeadm HA bootstrap guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as kubeadm HA bootstrap guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const layoutCounts = guardResult.layout_counts ?? {};
  const gatewayZoneCounts = guardResult.observed_zone_counts?.gateway_workers ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected kubeadm HA bootstrap guard kind`,
    passed: guardResult.kind === 'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all kubeadm HA bootstrap guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  for (const requiredCheckName of kubeadmHaBootstrapBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains kubeadm HA bootstrap guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves kubeadm HA bootstrap topology`,
    passed:
      layoutCounts.control_planes === 3 &&
      layoutCounts.control_workers === 3 &&
      layoutCounts.gateway_workers === 4 &&
      Object.keys(gatewayZoneCounts).length >= 3,
    details: { layout_counts: layoutCounts, gateway_zone_counts: gatewayZoneCounts },
  });
}

async function addOnpremDependenciesCommissioningGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isOnpremDependenciesCommissioningGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before on-prem dependencies commissioning guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as on-prem dependencies commissioning guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as on-prem dependencies commissioning guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected on-prem dependencies commissioning guard kind`,
    passed: guardResult.kind === 'secure-transmission.onprem-dependencies-commissioning-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all on-prem dependencies commissioning guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  for (const requiredCheckName of onpremDependenciesCommissioningBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains on-prem dependencies commissioning guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves on-prem dependencies commissioning guard summary`,
    passed:
      summary.site_prerequisites === 8 &&
      summary.postgres_ha_evidence_requirements >= 7 &&
      summary.ca_revocation_evidence_requirements >= 7 &&
      summary.idp_mfa_evidence_requirements >= 7 &&
      summary.dns_ntp_evidence_requirements >= 7 &&
      summary.offline_registry_evidence_requirements >= 6 &&
      summary.monitoring_audit_evidence_requirements >= 6 &&
      summary.network_no_bypass_evidence_requirements >= 7 &&
      summary.retained_evidence_artifacts === 10 &&
      summary.unique_retained_evidence_artifacts === 10 &&
      summary.forbidden_secret_material_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
}

async function addVpnHaTrafficAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isVpnHaTrafficAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before VPN HA traffic guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as VPN HA traffic guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as VPN HA traffic guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected VPN HA traffic guard kind`,
    passed: guardResult.kind === 'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all VPN HA traffic guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves 300-session N+1 HA traffic guard summary`,
    passed:
      summary.gateway_firewall_workers >= 4 &&
      summary.failure_domains >= 3 &&
      summary.sessions_per_gateway_worker_limit > 0 &&
      summary.computed_capacity_before_failure >= 300 &&
      summary.computed_capacity_after_failure >= 300 &&
      summary.required_sessions_before_failure >= 300 &&
      summary.failed_gateway_workers >= 1 &&
      summary.required_sessions_after_failure >= 300 &&
      summary.acceptance_evidence_requirements >= 13 &&
      summary.retained_evidence_artifacts === 15 &&
      summary.unique_retained_evidence_artifacts === 15 &&
      summary.forbidden_secret_material_evidence_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of vpnHaTrafficBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains VPN HA traffic guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addPhysicalNoBypassExternalAccessGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isPhysicalNoBypassExternalAccessGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before external-access guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as external-access guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as external-access guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected external-access guard kind`,
    passed: guardResult.kind === 'secure-transmission.external-access-contract-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all external-access guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves no-bypass external-access guard summary`,
    passed:
      summary.gateway_endpoints >= 4 &&
      summary.gateway_zones >= 3 &&
      summary.denied_direct_network_classes >= 7 &&
      summary.direct_denial_matrix_entries === 14 &&
      summary.unique_direct_denial_matrix_entries === 14 &&
      summary.retained_no_bypass_artifacts === 10 &&
      summary.unique_retained_no_bypass_artifacts === 10 &&
      summary.forbidden_secret_material_evidence_artifacts === 0 &&
      summary.portal_broker_mode === 'l4-tcp-tls-passthrough' &&
      summary.gateway_advertisement_mode === 'per-gateway-endpoints',
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of externalAccessNoBypassBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains external-access no-bypass guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addWindowsInstallerEnrollmentAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isWindowsInstallerEnrollmentAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before Windows installer/enrollment guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows installer/enrollment guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows installer/enrollment guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected Windows installer/enrollment guard kind`,
    passed: guardResult.kind === 'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all Windows installer/enrollment guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves no-PFX TPM installer/enrollment guard summary`,
    passed:
      summary.installer_trust_anchor_requirements >= 8 &&
      summary.tpm_enrollment_requirements >= 8 &&
      summary.certificate_lifecycle_requirements >= 8 &&
      summary.package_lifecycle_requirements >= 8 &&
      summary.target_matrix_requirements >= 6 &&
      summary.retained_evidence_artifacts === 14 &&
      summary.unique_retained_evidence_artifacts === 14 &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of windowsClientInstallerEnrollmentBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains Windows installer/enrollment guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addProductionIdentityPkiAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isProductionIdentityPkiAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before production identity/PKI guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as production identity/PKI guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as production identity/PKI guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected production identity/PKI guard kind`,
    passed: guardResult.kind === 'secure-transmission.production-identity-pki-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all production identity/PKI guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves MFA admin/user/device access guard summary`,
    passed:
      summary.identity_mfa_requirements >= 12 &&
      summary.device_certificate_requirements >= 14 &&
      summary.admin_user_access_requirements >= 10 &&
      summary.pki_revocation_monitoring_requirements >= 8 &&
      summary.retained_evidence_artifacts === 18 &&
      summary.unique_retained_evidence_artifacts === 18 &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of productionIdentityPkiBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains production identity/PKI guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addAdminControlPlaneAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isAdminControlPlaneAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before admin control-plane guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as admin control-plane guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as admin control-plane guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected admin control-plane guard kind`,
    passed: guardResult.kind === 'secure-transmission.admin-control-plane-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all admin control-plane guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves administrator device/control-plane guard summary`,
    passed:
      summary.administrator_access_requirements >= 12 &&
      summary.commissioned_admin_source_cidrs >= 1 &&
      summary.commissioned_admin_jump_hosts >= 1 &&
      summary.commissioned_administrator_devices >= 2 &&
      summary.kubernetes_ingress_requirements >= 10 &&
      summary.administrator_device_requirements >= 8 &&
      summary.retained_evidence_artifacts === 16 &&
      summary.unique_retained_evidence_artifacts === 16 &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of adminControlPlaneBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains admin control-plane guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addBrokerEdgeMtlsCrlAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isBrokerEdgeMtlsCrlAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before broker edge mTLS/CRL guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as broker edge mTLS/CRL guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as broker edge mTLS/CRL guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected broker edge mTLS/CRL guard kind`,
    passed: guardResult.kind === 'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all broker edge mTLS/CRL guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves broker edge mTLS/CRL rollover guard summary`,
    passed:
      summary.sni_load_balancer_requirements >= 8 &&
      summary.nginx_mtls_requirements >= 9 &&
      summary.revocation_rollover_requirements >= 8 &&
      summary.retained_evidence_artifacts === 16 &&
      summary.unique_retained_evidence_artifacts === 16 &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of brokerEdgeMtlsCrlBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains broker edge mTLS/CRL guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addGatewayFleetLifecycleAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isGatewayFleetLifecycleAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before gateway fleet lifecycle guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as gateway fleet lifecycle guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as gateway fleet lifecycle guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected gateway fleet lifecycle guard kind`,
    passed: guardResult.kind === 'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all gateway fleet lifecycle guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves gateway fleet lifecycle HA guard summary`,
    passed:
      summary.fleet_topology_requirements >= 5 &&
      summary.admin_lifecycle_requirements >= 8 &&
      summary.readiness_lease_capacity_requirements >= 8 &&
      summary.heartbeat_interval_maximum_seconds > 0 &&
      summary.heartbeat_interval_maximum_seconds <= 5 &&
      summary.lease_maximum_seconds > summary.heartbeat_interval_maximum_seconds &&
      summary.lease_maximum_seconds <= 20 &&
      summary.failover_policy_requirements >= 7 &&
      summary.retained_evidence_artifacts === 14 &&
      summary.unique_retained_evidence_artifacts === 14 &&
      summary.forbidden_secret_material_evidence_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of gatewayFleetLifecycleBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains gateway fleet lifecycle guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addLinuxDataplaneCommissioningGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isLinuxDataplaneCommissioningGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before Linux dataplane commissioning guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Linux dataplane commissioning guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Linux dataplane commissioning guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected Linux dataplane commissioning guard kind`,
    passed: guardResult.kind === 'secure-transmission.linux-dataplane-commissioning-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all Linux dataplane commissioning guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves Linux gateway/firewall dataplane guard summary`,
    passed:
      summary.self_checks === 8 &&
      summary.required_self_checks === 8 &&
      summary.systemd_evidence_requirements >= 8 &&
      summary.firewall_kernel_evidence_requirements >= 9 &&
      summary.tunnel_gateway_evidence_requirements >= 8 &&
      summary.ha_no_bypass_evidence_requirements >= 9 &&
      summary.package_evidence_requirements >= 8 &&
      summary.retained_evidence_artifacts === 8 &&
      summary.unique_retained_evidence_artifacts === 8 &&
      summary.forbidden_secret_material_evidence_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of linuxDataplaneCommissioningBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains Linux dataplane commissioning guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addWindowsClientAppGuardDnsAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isWindowsClientAppGuardDnsAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before Windows app-guard/DNS guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows app-guard/DNS guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows app-guard/DNS guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected Windows app-guard/DNS guard kind`,
    passed: guardResult.kind === 'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all Windows app-guard/DNS guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves Windows app-guard/DNS guard summary`,
    passed:
      summary.final_executable_inventory_requirements === 8 &&
      summary.wfp_ale_application_guard_requirements === 8 &&
      summary.user_scope_session_requirements === 8 &&
      summary.protected_dns_transition_requirements === 8 &&
      summary.dns_abuse_negative_matrix_requirements === 8 &&
      summary.retained_evidence_artifacts === 16 &&
      summary.unique_retained_evidence_artifacts === 16 &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of windowsClientAppGuardDnsBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains Windows app-guard/DNS guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addWindowsClientBypassAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isWindowsClientBypassAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before Windows client bypass guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows client bypass guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows client bypass guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected Windows client bypass guard kind`,
    passed: guardResult.kind === 'secure-transmission.windows-client-bypass-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all Windows client bypass guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves Windows hardware/WFP bypass guard summary`,
    passed:
      summary.target_matrix_requirements === 6 &&
      summary.wfp_network_bypass_requirements === 12 &&
      summary.identity_certificate_tunnel_requirements === 6 &&
      summary.installer_operations_requirements === 6 &&
      summary.retained_evidence_artifacts >= 18 &&
      summary.unique_retained_evidence_artifacts === summary.retained_evidence_artifacts &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of windowsClientBypassBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains Windows bypass guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { matchingChecks: matchingChecks.length },
    });
  }
}

async function addWindowsClientProductionPromotionGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isWindowsClientProductionPromotionGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before Windows client production-promotion guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows client production-promotion guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows client production-promotion guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected Windows client production-promotion guard kind`,
    passed: guardResult.kind === 'secure-transmission.windows-client-production-promotion-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all Windows client production-promotion guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves Windows client production-promotion guard summary`,
    passed:
      summary.identity_enrollment_requirements === 8 &&
      summary.tunnel_ipsec_requirements === 8 &&
      summary.wfp_dns_no_bypass_requirements === 9 &&
      summary.package_lifecycle_requirements === 8 &&
      summary.operator_acceptance_requirements === 6 &&
      summary.retained_evidence_artifacts >= 13 &&
      summary.unique_retained_evidence_artifacts === summary.retained_evidence_artifacts &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of windowsClientProductionPromotionBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains Windows client production-promotion guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addWindowsClientReleaseAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isWindowsClientReleaseAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before Windows client release guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows client release guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as Windows client release guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected Windows client release guard kind`,
    passed: guardResult.kind === 'secure-transmission.windows-client-release-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all Windows client release guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves Windows signed-client release guard summary`,
    passed:
      summary.package_acceptance_requirements === 10 &&
      summary.identity_certificate_acceptance_requirements === 8 &&
      summary.network_bypass_acceptance_requirements === 8 &&
      summary.tunnel_acceptance_requirements === 8 &&
      summary.retained_evidence_artifacts >= 12 &&
      summary.unique_retained_evidence_artifacts === summary.retained_evidence_artifacts &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of windowsClientReleaseBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains Windows release guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { matchingChecks: matchingChecks.length },
    });
  }
}

async function addExternalHaServicesAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isExternalHaServicesAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before external HA services guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as external HA services guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as external HA services guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected external HA services guard kind`,
    passed: guardResult.kind === 'secure-transmission.external-ha-services-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all external HA services guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves external HA services guard summary`,
    passed:
      summary.postgres_requirements === 8 &&
      summary.identity_pki_requirements === 8 &&
      summary.dns_ntp_requirements === 6 &&
      summary.kubernetes_network_requirements === 8 &&
      summary.registry_monitoring_backup_requirements === 8 &&
      summary.target_matrix_requirements === 5 &&
      summary.retained_evidence_artifacts === 14 &&
      summary.unique_retained_evidence_artifacts === 14 &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of externalHaServicesBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains external HA services guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { matchingChecks: matchingChecks.length },
    });
  }
}

async function addOperationsResilienceAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isOperationsResilienceAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before operations resilience guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as operations resilience guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as operations resilience guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected operations resilience guard kind`,
    passed: guardResult.kind === 'secure-transmission.operations-resilience-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all operations resilience guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves operations resilience guard summary`,
    passed:
      summary.observability_audit_requirements >= 8 &&
      summary.backup_restore_requirements >= 8 &&
      summary.rollback_break_glass_requirements >= 8 &&
      summary.support_incident_requirements >= 6 &&
      summary.retained_evidence_artifacts === 11 &&
      summary.unique_retained_evidence_artifacts === 11 &&
      summary.forbidden_secret_bundle_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of operationsResilienceBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains operations resilience guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addSecurityAssuranceAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isSecurityAssuranceAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before security assurance guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as security assurance guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as security assurance guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected security assurance guard kind`,
    passed: guardResult.kind === 'secure-transmission.security-assurance-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all security assurance guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves security assurance guard summary`,
    passed:
      summary.assurance_review_requirements >= 8 &&
      summary.penetration_testing_requirements >= 7 &&
      summary.key_ceremony_secret_requirements >= 7 &&
      summary.failure_rollback_drill_requirements >= 8 &&
      summary.risk_customer_acceptance_requirements >= 6 &&
      summary.retained_evidence_artifacts === 20 &&
      summary.unique_retained_evidence_artifacts === 20 &&
      summary.forbidden_secret_material_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of securityAssuranceBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains security assurance guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function addOfflineSupplyChainAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, checks) {
  if (!isOfflineSupplyChainAcceptanceGuardResult(name, evidenceArtifactName)) return;

  if (!artifactRecord.exists) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} exists before offline supply-chain guard parsing`,
      passed: false,
    });
    return;
  }

  let guardResult;
  try {
    guardResult = await readJson(artifactRecord.path);
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as offline supply-chain guard JSON`,
      passed: true,
    });
  } catch (error) {
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} parses as offline supply-chain guard JSON`,
      passed: false,
      details: { error: error.message },
    });
    return;
  }

  const failedGuardChecks = Array.isArray(guardResult.checks)
    ? guardResult.checks.filter((check) => check?.passed !== true).map((check) => check?.name)
    : [];
  const summary = guardResult.contract_summary ?? {};
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} has expected offline supply-chain guard kind`,
    passed: guardResult.kind === 'secure-transmission.offline-supply-chain-acceptance-guard-result.v1',
    details: { actual: guardResult.kind },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} reports pass`,
    passed: guardResult.result === 'pass',
    details: { actual: guardResult.result },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} records all offline supply-chain guard checks passing`,
    passed: Array.isArray(guardResult.checks) && guardResult.checks.length > 0 && failedGuardChecks.length === 0,
    details: failedGuardChecks.length === 0 ? undefined : { failedGuardChecks },
  });
  checks.push({
    name: `${name} semantic evidence artifact ${evidenceArtifactName} proves offline supply-chain guard summary`,
    passed:
      summary.workload_images === 4 &&
      summary.offline_bundle_evidence_requirements >= 12 &&
      summary.signature_sbom_provenance_requirements >= 10 &&
      summary.node_runtime_baseline_requirements >= 8 &&
      summary.install_runtime_evidence_requirements >= 8 &&
      summary.retained_evidence_artifacts === 16 &&
      summary.unique_retained_evidence_artifacts === 16 &&
      summary.forbidden_secret_material_retained_artifacts === 0,
    details: { contract_summary: summary },
  });
  for (const requiredCheckName of offlineSupplyChainBoundaryChecks) {
    const matchingChecks = Array.isArray(guardResult.checks)
      ? guardResult.checks.filter((check) => check?.name === requiredCheckName && check?.passed === true)
      : [];
    checks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} retains offline supply-chain guard check: ${requiredCheckName}`,
      passed: matchingChecks.length === 1,
      details: { requiredCheckName, matchingChecks: matchingChecks.length },
    });
  }
}

async function inspectSemanticEvidenceArtifactRefs(rootPath, name, report, requirement, liveArtifactRelativePath, checks) {
  const requiredEvidenceArtifacts = requirement.requiredEvidenceArtifacts ?? [];
  if (requiredEvidenceArtifacts.length === 0) return [];

  const evidenceArtifacts = report.evidenceArtifacts;
  const hasArtifactMap =
    evidenceArtifacts !== null && typeof evidenceArtifacts === 'object' && !Array.isArray(evidenceArtifacts);
  checks.push({
    name: `${name} semantic live-evidence artifact has evidenceArtifacts map`,
    passed: hasArtifactMap,
  });
  const evidenceArtifactSha256 = report.evidenceArtifactSha256;
  const hasArtifactHashMap =
    evidenceArtifactSha256 !== null &&
    typeof evidenceArtifactSha256 === 'object' &&
    !Array.isArray(evidenceArtifactSha256);
  checks.push({
    name: `${name} semantic live-evidence artifact has evidenceArtifactSha256 map`,
    passed: hasArtifactHashMap,
  });

  if (!hasArtifactMap || !hasArtifactHashMap) {
    checks.push({
      name: `${name} semantic live-evidence artifact retains required evidence artifacts`,
      passed: false,
      details: { missingEvidenceArtifacts: requiredEvidenceArtifacts },
    });
    return [];
  }

  const evidenceArtifactNames = Object.keys(evidenceArtifacts);
  const evidenceArtifactSha256Names = Object.keys(evidenceArtifactSha256);
  const unknownEvidenceArtifactNames = evidenceArtifactNames
    .filter((artifactName) => !requiredEvidenceArtifacts.includes(artifactName));
  const missingRequiredEvidenceArtifactNames = requiredEvidenceArtifacts
    .filter((artifactName) => !evidenceArtifactNames.includes(artifactName));
  const semanticArtifactKeysExactlyMatchRequired =
    unknownEvidenceArtifactNames.length === 0 &&
    missingRequiredEvidenceArtifactNames.length === 0 &&
    evidenceArtifactNames.length === requiredEvidenceArtifacts.length;
  checks.push({
    name: `${name} semantic live-evidence artifact evidenceArtifacts keys exactly match required evidence artifacts`,
    passed: semanticArtifactKeysExactlyMatchRequired,
    details: semanticArtifactKeysExactlyMatchRequired
      ? undefined
      : { unknownEvidenceArtifactNames, missingRequiredEvidenceArtifactNames },
  });
  const unknownEvidenceArtifactSha256Names = evidenceArtifactSha256Names
    .filter((hashName) => !evidenceArtifactNames.includes(hashName));
  const missingEvidenceArtifactSha256Names = evidenceArtifactNames
    .filter((artifactName) => !evidenceArtifactSha256Names.includes(artifactName));
  const semanticHashKeysExactlyMatchArtifactKeys =
    unknownEvidenceArtifactSha256Names.length === 0 &&
    missingEvidenceArtifactSha256Names.length === 0 &&
    evidenceArtifactSha256Names.length === evidenceArtifactNames.length;
  checks.push({
    name: `${name} semantic live-evidence artifact evidenceArtifactSha256 keys exactly match evidenceArtifacts keys`,
    passed: semanticHashKeysExactlyMatchArtifactKeys,
    details: semanticHashKeysExactlyMatchArtifactKeys
      ? undefined
      : { unknownEvidenceArtifactSha256Names, missingEvidenceArtifactSha256Names },
  });

  const records = [];
  const missingEvidenceArtifacts = [];
  const missingEvidenceArtifactHashes = [];
  const failingEvidenceArtifacts = [];
  const normalizedRequiredEvidenceArtifactPaths = [];
  for (const evidenceArtifactName of requiredEvidenceArtifacts) {
    const artifactValue = evidenceArtifacts[evidenceArtifactName];
    if (typeof artifactValue !== 'string' || artifactValue.trim().length === 0) {
      missingEvidenceArtifacts.push(evidenceArtifactName);
      continue;
    }
    const expectedSha256 = evidenceArtifactSha256[evidenceArtifactName];
    const hasSha256Binding = /^[a-f0-9]{64}$/iu.test(String(expectedSha256 ?? ''));
    if (!hasSha256Binding) {
      missingEvidenceArtifactHashes.push(evidenceArtifactName);
    }
    const artifactChecks = [];
    artifactChecks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} has SHA-256 binding`,
      passed: hasSha256Binding,
    });
    const artifactRecord = await inspectArtifact(
      rootPath,
      artifactValue,
      `${name} semantic evidence artifact ${evidenceArtifactName}`,
      artifactChecks,
      hasSha256Binding ? expectedSha256 : undefined,
    );
    const normalized = typeof artifactRecord.relativePath === 'string'
      ? artifactRecord.relativePath.replaceAll('\\', '/')
      : '';
    if (normalized.length > 0) {
      normalizedRequiredEvidenceArtifactPaths.push({ name: evidenceArtifactName, path: normalized.toLowerCase() });
    }
    artifactChecks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} path does not look static/demo/proof-pack/test`,
      passed: !staticOrDemoPattern.test(normalized),
    });
    artifactChecks.push({
      name: `${name} semantic evidence artifact ${evidenceArtifactName} is not the live report artifact itself`,
      passed: normalized.length > 0 && normalized.toLowerCase() !== String(liveArtifactRelativePath ?? '').replaceAll('\\', '/').toLowerCase(),
    });
    await addTargetPacketPathBundleVerificationChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addKubeadmHaBootstrapGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addOnpremDependenciesCommissioningGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addVpnHaTrafficAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addPhysicalNoBypassExternalAccessGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addWindowsInstallerEnrollmentAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addProductionIdentityPkiAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addAdminControlPlaneAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addBrokerEdgeMtlsCrlAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addGatewayFleetLifecycleAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addLinuxDataplaneCommissioningGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addWindowsClientAppGuardDnsAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addWindowsClientBypassAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addWindowsClientProductionPromotionGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addWindowsClientReleaseAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addExternalHaServicesAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addOperationsResilienceAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addSecurityAssuranceAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    await addOfflineSupplyChainAcceptanceGuardResultChecks(name, evidenceArtifactName, artifactRecord, artifactChecks);
    checks.push(...artifactChecks);
    if (!artifactChecks.every((check) => check.passed)) {
      failingEvidenceArtifacts.push(evidenceArtifactName);
    }
    records.push({ name: evidenceArtifactName, ...artifactRecord });
  }

  const duplicatePaths = [...normalizedRequiredEvidenceArtifactPaths
    .reduce((map, item) => map.set(item.path, [...(map.get(item.path) ?? []), item.name]), new Map())
    .entries()]
    .filter(([, names]) => names.length > 1)
    .map(([path, names]) => ({ path, names }));
  checks.push({
    name: `${name} semantic live-evidence artifact retained evidence artifact paths are unique`,
    passed: duplicatePaths.length === 0,
    details: duplicatePaths.length === 0 ? undefined : { duplicatePaths },
  });

  checks.push({
    name: `${name} semantic live-evidence artifact retains required evidence artifacts`,
    passed:
      missingEvidenceArtifacts.length === 0 &&
      missingEvidenceArtifactHashes.length === 0 &&
      failingEvidenceArtifacts.length === 0,
    details:
      missingEvidenceArtifacts.length === 0 &&
      missingEvidenceArtifactHashes.length === 0 &&
      failingEvidenceArtifacts.length === 0
      ? undefined
      : { missingEvidenceArtifacts, missingEvidenceArtifactHashes, failingEvidenceArtifacts },
  });
  return records;
}

async function addSemanticLiveEvidenceChecks(rootPath, siteId, name, artifact, checks) {
  const requirement = semanticLiveEvidenceRequirements[name];
  if (!requirement) return undefined;
  checks.push({ name: `${name} has semantic live-evidence requirements`, passed: true });
  if (!artifact?.exists) {
    checks.push({ name: `${name} semantic live-evidence artifact exists before parsing`, passed: false });
    return undefined;
  }

  let report;
  try {
    report = await readJson(artifact.path);
    checks.push({ name: `${name} semantic live-evidence artifact parses as JSON`, passed: true });
  } catch (error) {
    checks.push({
      name: `${name} semantic live-evidence artifact parses as JSON`,
      passed: false,
      details: { error: error.message },
    });
    return undefined;
  }

  checks.push({
    name: `${name} semantic live-evidence artifact has exact expected secure-transmission kind`,
    passed: report.kind === semanticLiveEvidenceKind(name),
    details: { expected: semanticLiveEvidenceKind(name), actual: report.kind },
  });
  checks.push({ name: `${name} semantic live-evidence artifact reports pass`, passed: report.result === 'pass' });
  checks.push({ name: `${name} semantic live-evidence artifact matches dossier site`, passed: report.siteId === siteId });
  checks.push({ name: `${name} semantic live-evidence artifact matches evidence name`, passed: report.evidenceName === name });

  const failedTrueFields = (requirement.requiredTrueFields ?? []).filter((field) => report[field] !== true);
  checks.push({
    name: `${name} semantic live-evidence artifact records required production booleans`,
    passed: failedTrueFields.length === 0,
    details: failedTrueFields.length === 0 ? undefined : { failedTrueFields },
  });

  const failedMinimumNumbers = Object.entries(requirement.minimumNumbers ?? {})
    .filter(([field, minimum]) => !numberAtLeast(report[field], minimum))
    .map(([field, minimum]) => ({ field, minimum, actual: report[field] }));
  checks.push({
    name: `${name} semantic live-evidence artifact records required production thresholds`,
    passed: failedMinimumNumbers.length === 0,
    details: failedMinimumNumbers.length === 0 ? undefined : { failedMinimumNumbers },
  });

  const evidenceArtifactRecords = await inspectSemanticEvidenceArtifactRefs(
    rootPath,
    name,
    report,
    requirement,
    artifact.relativePath,
    checks,
  );

  return { ...report, evidenceArtifactRecords };
}

function collectOwnerPrincipals(signerPolicy) {
  const principals = new Set();
  for (const values of Object.values(signerPolicy?.ownerPrincipalsByRole ?? {})) {
    for (const principal of values ?? []) principals.add(String(principal).toLowerCase());
  }
  return principals;
}

function boundedMaximumAgeDays(value) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < 1 || number > 366) return undefined;
  return number;
}

function parseUtcTimestamp(value) {
  if (typeof value !== 'string' || value.trim().length === 0 || !value.endsWith('Z')) {
    return undefined;
  }
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)) return undefined;
  return new Date(milliseconds);
}

function addTimestampFreshnessChecks(checks, label, value, now, maximumAgeDays, maximumAgeLabel) {
  const parsed = parseUtcTimestamp(value);
  checks.push({ name: `${label} is a valid UTC timestamp`, passed: parsed !== undefined });
  if (!parsed) return;

  checks.push({
    name: `${label} is not in the future`,
    passed: parsed.getTime() <= now.getTime() + maximumFutureSkewMs,
  });

  if (maximumAgeDays !== undefined) {
    checks.push({
      name: `${label} is within ${maximumAgeLabel}`,
      passed: now.getTime() - parsed.getTime() <= maximumAgeDays * 24 * 60 * 60 * 1000,
      details: { maximumAgeDays },
    });
  }
}

function addPolicyChecks(name, evidence, signerPolicy, signaturePolicy, generationManifest, checks) {
  if (signerPolicy) {
    const roles = signerPolicy.liveEvidenceSignerRoles?.[name] ?? [];
    checks.push({ name: `${name} has signer-policy role mapping`, passed: Array.isArray(roles) && roles.length > 0 });
    const approvedPrincipals = collectOwnerPrincipals(signerPolicy);
    checks.push({
      name: `${name} signer is approved by signer policy`,
      passed: approvedPrincipals.has(String(evidence.signedBy).toLowerCase()),
      details: { signedBy: evidence.signedBy },
    });
  }
  if (signaturePolicy) {
    const keyIds = signaturePolicy.acceptedSignerKeyIds?.[evidence.signedBy] ?? [];
    checks.push({
      name: `${name} signer has accepted signature-report key IDs`,
      passed: Array.isArray(keyIds) && keyIds.length > 0,
      details: { signedBy: evidence.signedBy },
    });
  }
  if (generationManifest) {
    const report = generationManifest.reports?.[name];
    checks.push({ name: `${name} has signature-report generation manifest entry`, passed: typeof report === 'object' && report !== null });
    if (report) {
      checks.push({ name: `${name} generation entry names detached signature artifact`, passed: typeof report.signatureArtifact === 'string' && report.signatureArtifact.length > 0 });
      checks.push({ name: `${name} generation entry names keyId`, passed: typeof report.keyId === 'string' && report.keyId.length > 0 });
    }
  }
}

function addGenerationManifestSignatureReportBindingChecks(name, signatureReport, generationManifest, checks) {
  if (!generationManifest || !signatureReport) return;
  const report = generationManifest.reports?.[name];
  if (typeof report !== 'object' || report === null) return;
  checks.push({
    name: `${name} generation entry detached signature artifact matches signature verification report`,
    passed: report.signatureArtifact === signatureReport.signatureArtifact,
    details: { generationManifest: report.signatureArtifact, signatureVerificationReport: signatureReport.signatureArtifact },
  });
  checks.push({
    name: `${name} generation entry keyId matches signature verification report`,
    passed: report.keyId === signatureReport.keyId,
    details: { generationManifest: report.keyId, signatureVerificationReport: signatureReport.keyId },
  });
}

async function inspectSignatureReport(rootPath, siteId, signaturePolicy, name, evidence, checks) {
  const signatureReference = String(evidence.signature ?? '');
  const isPath = isSignaturePathLike(signatureReference);
  checks.push({ name: `${name} signature reference is a retained report path`, passed: isPath && signatureReference.endsWith('.json') });
  if (!isPath) return undefined;
  checks.push({
    name: `${name} signature verification report path does not look static/demo/proof-pack/test`,
    passed: !staticOrDemoPattern.test(signatureReference.replaceAll('\\', '/')),
  });

  const reportArtifact = await inspectArtifact(rootPath, signatureReference, `${name} signature verification report`, checks);
  if (!reportArtifact.exists) return reportArtifact;

  let report;
  try {
    report = await readJson(reportArtifact.path);
    checks.push({ name: `${name} signature verification report parses as JSON`, passed: true });
  } catch (error) {
    checks.push({ name: `${name} signature verification report parses as JSON`, passed: false, details: { error: error.message } });
    return reportArtifact;
  }

  checks.push({ name: `${name} signature verification report has expected kind`, passed: report.kind === 'secure-transmission.signature-verification-report.v1' });
  checks.push({ name: `${name} signature verification report passed`, passed: report.result === 'pass' });
  checks.push({
    name: `${name} signature verification report matches dossier site`,
    passed: report.siteId === siteId,
    details: { signatureVerificationReport: report.siteId, dossier: siteId },
  });
  checks.push({ name: `${name} signature verification report matches evidence name`, passed: report.evidenceName === name });
  checks.push({ name: `${name} signature verification report matches evidence id`, passed: report.evidenceId === evidence.id });
  checks.push({ name: `${name} signature verification report matches signer`, passed: report.signedBy === evidence.signedBy });
  if (signaturePolicy) {
    const acceptedKeyIds = signaturePolicy.acceptedSignerKeyIds?.[report.signedBy] ?? [];
    checks.push({
      name: `${name} signature verification report keyId is accepted for signer`,
      passed: Array.isArray(acceptedKeyIds) && acceptedKeyIds.includes(report.keyId),
      details: { signedBy: report.signedBy, keyId: report.keyId },
    });
  }
  checks.push({
    name: `${name} signature verification report artifact path matches dossier`,
    passed: report.artifact === evidence.artifact,
    details: { signatureVerificationReport: report.artifact, dossier: evidence.artifact },
  });
  checks.push({
    name: `${name} signature verification report artifact path does not imply secret material`,
    passed: !forbiddenSecretBundlePattern.test(String(report.artifact ?? '').replaceAll('\\', '/')),
  });
  checks.push({
    name: `${name} signature verification report artifact path does not look static/demo/proof-pack/test`,
    passed: !staticOrDemoPattern.test(String(report.artifact ?? '').replaceAll('\\', '/')),
  });
  checks.push({
    name: `${name} signature verification report artifact SHA matches dossier`,
    passed: String(report.artifactSha256).toLowerCase() === String(evidence.sha256).toLowerCase(),
  });
  checks.push({
    name: `${name} detached signature artifact path does not look static/demo/proof-pack/test`,
    passed: !staticOrDemoPattern.test(String(report.signatureArtifact ?? '').replaceAll('\\', '/')),
  });
  const detached = await inspectArtifact(rootPath, report.signatureArtifact, `${name} detached signature artifact from report`, checks, report.signatureSha256);
  return { ...reportArtifact, report, detached_signature_artifact: detached };
}

function duplicateValues(records, selector) {
  const counts = new Map();
  for (const record of records) {
    const value = selector(record);
    if (typeof value !== 'string' || value.length === 0) continue;
    const key = value.replaceAll('\\', '/').toLowerCase();
    counts.set(key, [...(counts.get(key) ?? []), record.name]);
  }
  return [...counts.entries()]
    .filter(([, names]) => names.length > 1)
    .map(([value, names]) => ({ value, names }));
}

function exactSharedLiveEvidenceContractCheck(recordObject, label) {
  const actualNames = Object.keys(recordObject ?? {});
  const missing = requiredLiveEvidence.filter((name) => !actualNames.includes(name));
  const unknown = actualNames.filter((name) => !requiredLiveEvidence.includes(name));
  return {
    name: `${label} keys exactly match the shared production dossier contract`,
    passed: missing.length === 0 && unknown.length === 0 && actualNames.length === requiredLiveEvidence.length,
    details: missing.length === 0 && unknown.length === 0 ? undefined : { missing, unknown },
  };
}

export async function buildProductionDossierLiveEvidenceReadiness(options) {
  const artifactRoot = resolve(options.artifactRoot);
  const now = new Date();
  const dossier = await readJson(options.dossierPath);
  const signerPolicy = options.signerPolicyPath ? await readJson(options.signerPolicyPath) : undefined;
  const signaturePolicy = options.signatureReportPolicyPath ? await readJson(options.signatureReportPolicyPath) : undefined;
  const generationManifest = options.generationManifestPath ? await readJson(options.generationManifestPath) : undefined;
  const maximumEvidenceAgeDays = signerPolicy ? boundedMaximumAgeDays(signerPolicy.maximumEvidenceAgeDays) : undefined;
  const maximumSignatureReportAgeDays = signaturePolicy ? boundedMaximumAgeDays(signaturePolicy.maximumSignatureReportAgeDays) : undefined;
  const checks = [
    { name: 'production dossier has expected kind', passed: dossier.kind === 'secure-transmission.production-acceptance-dossier.v1' },
    { name: 'production dossier has no sentinels when required', passed: !options.requireNoSentinels || !hasSentinel(dossier) },
    { name: 'artifact root exists', passed: await pathExists(artifactRoot), details: { artifactRoot } },
    exactSharedLiveEvidenceContractCheck(dossier.liveAcceptanceEvidenceRequired, 'live acceptance evidence'),
  ];

  if (signerPolicy) {
    checks.push({ name: 'signer policy has expected kind', passed: signerPolicy.kind === 'secure-transmission.production-dossier-signer-policy.v1' });
    checks.push({ name: 'signer policy siteId matches dossier', passed: signerPolicy.siteId === dossier.site?.siteId });
    checks.push({ name: 'signer policy maximumEvidenceAgeDays is bounded', passed: maximumEvidenceAgeDays !== undefined });
    checks.push(exactSharedLiveEvidenceContractCheck(signerPolicy.liveEvidenceSignerRoles, 'signer policy live evidence mapping'));
  }
  if (signaturePolicy) {
    checks.push({ name: 'signature report policy has expected kind', passed: signaturePolicy.kind === 'secure-transmission.production-dossier-signature-report-policy.v1' });
    checks.push({ name: 'signature report policy siteId matches dossier', passed: signaturePolicy.siteId === dossier.site?.siteId });
    checks.push({ name: 'signature report policy maximumSignatureReportAgeDays is bounded', passed: maximumSignatureReportAgeDays !== undefined });
  }
  if (generationManifest) {
    checks.push({ name: 'signature-report generation manifest has expected kind', passed: generationManifest.kind === 'secure-transmission.production-dossier-signature-report-generation-manifest.v1' });
    checks.push({ name: 'signature-report generation manifest siteId matches dossier', passed: generationManifest.siteId === dossier.site?.siteId });
  }

  const liveEvidenceRecords = [];
  const liveEvidenceUniquenessRecords = [];
  for (const [name, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired ?? {})) {
    const recordChecks = [
      { name: `${name} result is pass`, passed: evidence.result === 'pass' },
      { name: `${name} has non-empty id`, passed: typeof evidence.id === 'string' && evidence.id.length > 0 },
      { name: `${name} has signer`, passed: typeof evidence.signedBy === 'string' && evidence.signedBy.length > 0 },
      { name: `${name} has acceptedAtUtc`, passed: typeof evidence.acceptedAtUtc === 'string' && evidence.acceptedAtUtc.length > 0 },
      { name: `${name} has lowercase-or-uppercase SHA-256`, passed: /^[a-f0-9]{64}$/iu.test(String(evidence.sha256 ?? '')) },
      { name: `${name} live artifact name does not look static/demo/proof-pack/test`, passed: !staticOrDemoPattern.test(String(evidence.artifact ?? '').replaceAll('\\', '/')) },
    ];
    addTimestampFreshnessChecks(
      recordChecks,
      `${name} acceptedAtUtc`,
      evidence.acceptedAtUtc,
      now,
      maximumEvidenceAgeDays,
      'maximumEvidenceAgeDays',
    );
    addPolicyChecks(name, evidence, signerPolicy, signaturePolicy, generationManifest, recordChecks);
    const artifact = await inspectArtifact(artifactRoot, evidence.artifact, `${name} live evidence artifact`, recordChecks, evidence.sha256);
    const semanticReport = await addSemanticLiveEvidenceChecks(artifactRoot, dossier.site?.siteId, name, artifact, recordChecks);
    const signatureReport = await inspectSignatureReport(artifactRoot, dossier.site?.siteId, signaturePolicy, name, evidence, recordChecks);
    if (signatureReport?.report) {
      addGenerationManifestSignatureReportBindingChecks(name, signatureReport.report, generationManifest, recordChecks);
      addTimestampFreshnessChecks(
        recordChecks,
        `${name} signature verification report verifiedAtUtc`,
        signatureReport.report.verifiedAtUtc,
        now,
        maximumSignatureReportAgeDays,
        'maximumSignatureReportAgeDays',
      );
    }
    const passed = recordChecks.every((check) => check.passed);
    liveEvidenceRecords.push({
      name,
      artifact,
      semantic_report: semanticReport,
      signature_report: signatureReport,
      checks: recordChecks,
      result: passed ? 'pass' : 'fail',
    });
    liveEvidenceUniquenessRecords.push({
      name,
      id: evidence.id,
      artifact: evidence.artifact,
      signature: evidence.signature,
    });
    checks.push(...recordChecks);
  }

  const duplicateLiveIds = duplicateValues(liveEvidenceUniquenessRecords, (record) => String(record.id ?? ''));
  const duplicateLiveArtifacts = duplicateValues(liveEvidenceUniquenessRecords, (record) => String(record.artifact ?? ''));
  const duplicateSignatureReports = duplicateValues(liveEvidenceUniquenessRecords, (record) => String(record.signature ?? ''));
  checks.push({
    name: 'live evidence IDs are unique',
    passed: duplicateLiveIds.length === 0,
    details: duplicateLiveIds.length === 0 ? undefined : { duplicateLiveIds },
  });
  checks.push({
    name: 'live evidence artifact paths are unique',
    passed: duplicateLiveArtifacts.length === 0,
    details: duplicateLiveArtifacts.length === 0 ? undefined : { duplicateLiveArtifacts },
  });
  checks.push({
    name: 'signature verification report paths are unique',
    passed: duplicateSignatureReports.length === 0,
    details: duplicateSignatureReports.length === 0 ? undefined : { duplicateSignatureReports },
  });

  if (generationManifest) {
    const dossierNames = new Set(Object.keys(dossier.liveAcceptanceEvidenceRequired ?? {}));
    const manifestNames = Object.keys(generationManifest.reports ?? {});
    for (const name of manifestNames) {
      checks.push({ name: `generation manifest entry '${name}' exists in dossier live evidence`, passed: dossierNames.has(name) });
    }
  }

  const expectedStopConditionNumbers = Array.from({ length: 10 }, (_, index) => index + 1);
  const coveredStopConditionNumbers = productionStopConditionCoverage.map((item) => item.number);
  const duplicateStopConditionNumbers = coveredStopConditionNumbers.filter(
    (number, index) => coveredStopConditionNumbers.indexOf(number) !== index,
  );
  const liveEvidenceByName = new Map(liveEvidenceRecords.map((record) => [record.name, record]));
  const missingStopConditionNumbers = expectedStopConditionNumbers.filter((number) => !coveredStopConditionNumbers.includes(number));
  const unknownStopConditionLiveEvidence = productionStopConditionCoverage.flatMap((item) =>
    item.liveEvidence
      .filter((name) => !liveEvidenceByName.has(name))
      .map((name) => ({ stop_condition: item.number, live_evidence: name })),
  );
  checks.push({
    name: 'production stop-condition live-evidence coverage contains exactly ten stop conditions',
    passed:
      productionStopConditionCoverage.length === 10 &&
      missingStopConditionNumbers.length === 0 &&
      duplicateStopConditionNumbers.length === 0,
    details:
      missingStopConditionNumbers.length === 0 && duplicateStopConditionNumbers.length === 0
        ? undefined
        : { missingStopConditionNumbers, duplicateStopConditionNumbers },
  });
  checks.push({
    name: 'production stop-condition live-evidence coverage references only dossier live evidence',
    passed: unknownStopConditionLiveEvidence.length === 0,
    details: unknownStopConditionLiveEvidence.length === 0 ? undefined : { unknownStopConditionLiveEvidence },
  });

  const productionStopConditionReadiness = productionStopConditionCoverage.map((item) => {
    const missingLiveEvidence = item.liveEvidence.filter((name) => !liveEvidenceByName.has(name));
    const failingLiveEvidence = item.liveEvidence.filter((name) => liveEvidenceByName.get(name)?.result !== 'pass');
    const passed = item.liveEvidence.length > 0 && missingLiveEvidence.length === 0 && failingLiveEvidence.length === 0;
    checks.push({
      name: `production stop condition ${item.number} live evidence is ready`,
      passed,
      details: passed ? undefined : { missingLiveEvidence, failingLiveEvidence },
    });
    return {
      number: item.number,
      summary: item.summary,
      live_evidence: item.liveEvidence,
      missing_live_evidence: missingLiveEvidence,
      failing_live_evidence: failingLiveEvidence,
      result: passed ? 'pass' : 'fail',
    };
  });

  const unknownProductRequirementLiveEvidence = productionProductRequirementTraceability.flatMap((item) =>
    item.liveEvidence
      .filter((name) => !liveEvidenceByName.has(name))
      .map((name) => ({ product_requirement: item.id, live_evidence: name })),
  );
  checks.push({
    name: 'product-requirement live-evidence readiness contains exactly eight product requirements',
    passed: productionProductRequirementTraceability.length === 8,
  });
  checks.push({
    name: 'product-requirement live-evidence readiness references only dossier live evidence',
    passed: unknownProductRequirementLiveEvidence.length === 0,
    details: unknownProductRequirementLiveEvidence.length === 0 ? undefined : { unknownProductRequirementLiveEvidence },
  });

  const productRequirementReadiness = productionProductRequirementTraceability.map((item) => {
    const missingLiveEvidence = item.liveEvidence.filter((name) => !liveEvidenceByName.has(name));
    const failingLiveEvidence = item.liveEvidence.filter((name) => liveEvidenceByName.get(name)?.result !== 'pass');
    const passed = item.liveEvidence.length > 0 && missingLiveEvidence.length === 0 && failingLiveEvidence.length === 0;
    checks.push({
      name: `product requirement ${item.id} live evidence is ready`,
      passed,
      details: passed ? undefined : { missingLiveEvidence, failingLiveEvidence },
    });
    return {
      id: item.id,
      summary: item.summary,
      stop_conditions: item.stopConditions,
      live_evidence: item.liveEvidence,
      missing_live_evidence: missingLiveEvidence,
      failing_live_evidence: failingLiveEvidence,
      result: passed ? 'pass' : 'fail',
    };
  });

  const failedChecks = checks.filter((check) => !check.passed);
  const readyStopConditions = productionStopConditionReadiness.filter((item) => item.result === 'pass').length;
  const readyProductRequirements = productRequirementReadiness.filter((item) => item.result === 'pass').length;
  return {
    kind: 'secure-transmission.production-dossier-live-evidence-readiness.v1',
    generated_at_utc: new Date().toISOString(),
    dossier: options.dossierPath,
    artifact_root: artifactRoot,
    signer_policy: options.signerPolicyPath ?? null,
    signature_report_policy: options.signatureReportPolicyPath ?? null,
    generation_manifest: options.generationManifestPath ?? null,
    live_acceptance_evidence_count: liveEvidenceRecords.length,
    production_stop_conditions: productionStopConditionReadiness.length,
    production_stop_conditions_ready: readyStopConditions,
    production_stop_conditions_failed: productionStopConditionReadiness.length - readyStopConditions,
    production_stop_condition_live_evidence_coverage: productionStopConditionReadiness,
    product_requirements: productRequirementReadiness.length,
    product_requirements_ready: readyProductRequirements,
    product_requirements_failed: productRequirementReadiness.length - readyProductRequirements,
    product_requirement_live_evidence_readiness: productRequirementReadiness,
    failed_check_count: failedChecks.length,
    failed_checks: failedChecks,
    live_acceptance_evidence: liveEvidenceRecords,
    result: failedChecks.length === 0 ? 'pass' : 'fail',
    proof_boundary:
      'Read-only production dossier live-evidence readiness checklist. It reports missing or mismatched live artifacts, semantic JSON live-evidence report shape for critical production reports including SHA-256-bound, distinct, non-self-referential retained semantic evidence artifacts, signature-verification reports including reported live-artifact path binding, detached signature artifacts, signer-policy mappings, generation-manifest entries, per-stop-condition live-evidence readiness, and per-product-requirement live-evidence readiness before the final production dossier suite. It does not execute signature verifiers, sign artifacts, run live acceptance tests, or replace custody/signature/owner acceptance gates.',
  };
}

export async function writeReadiness(outputPath, result) {
  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`);
}

if (import.meta.url === `file://${process.argv[1]?.replaceAll('\\', '/')}` || process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const options = parseArgs(process.argv.slice(2));
    const result = await buildProductionDossierLiveEvidenceReadiness(options);
    if (options.outputPath) {
      await writeReadiness(options.outputPath, result);
    }
    console.log(JSON.stringify(result));
    if (result.result !== 'pass') {
      process.exitCode = 1;
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
