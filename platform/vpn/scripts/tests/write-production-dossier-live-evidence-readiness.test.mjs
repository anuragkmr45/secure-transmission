import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import {
  buildProductionDossierLiveEvidenceReadiness,
  writeReadiness,
} from '../assurance/write-production-dossier-live-evidence-readiness.mjs';

const execFileAsync = promisify(execFile);
const dossierExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-acceptance-dossier.example.json', import.meta.url),
);
const signerPolicyExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-dossier-signer-policy.example.json', import.meta.url),
);
const signaturePolicyExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-dossier-signature-report-policy.example.json', import.meta.url),
);
const generationExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-dossier-signature-report-generation.example.json', import.meta.url),
);
const sourceText = await readFile(new URL('../assurance/write-production-dossier-live-evidence-readiness.mjs', import.meta.url), 'utf8');

const kubeadmHaBootstrapChecks = [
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
].map((name) => ({ name, passed: true }));

const onpremDependenciesCommissioningChecks = [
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
].map((name) => ({ name, passed: true }));

const externalHaServicesAcceptanceChecks = [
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
].map((name) => ({ name, passed: true }));

const operationsResilienceAcceptanceChecks = [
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
].map((name) => ({ name, passed: true }));

const securityAssuranceAcceptanceChecks = [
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
].map((name) => ({ name, passed: true }));

const offlineSupplyChainAcceptanceChecks = [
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
].map((name) => ({ name, passed: true }));

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

function principalForRole(role) {
  return `${role}@example.invalid`;
}

function keyIdForPrincipal(principal) {
  return `key-${principal.replaceAll(/[^a-z0-9]+/giu, '-').replaceAll(/^-|-$/gu, '').toLowerCase()}`;
}

function semanticEvidenceArtifactNames(name) {
  const fieldsByName = {
    threeControlPlaneApiFailoverReport: [
      'apiFailoverEvidence',
      'etcdQuorumEvidence',
      'cniLoadBalancerEvidence',
      'kubeadmHaBootstrapGuardResult',
    ],
    externalPostgresHaRestoreReport: [
      'postgresHaEvidence',
      'postgresRestoreEvidence',
      'postgresTlsEvidence',
      'onpremDependenciesCommissioningGuardResult',
    ],
    idpMfaClaimAcceptanceReport: [
      'idpClaimsFreshnessEvidence',
      'disabledUserDenialEvidence',
      'mfaSessionBindingEvidence',
      'productionIdentityPkiAcceptanceGuardResult',
    ],
    externalHaServicesAcceptanceReport: [
      'postgresHaFailoverEvidence',
      'identityPkiHaEvidence',
      'dnsNtpFailoverEvidence',
      'kubernetesNetworkHaEvidence',
      'dependencyFailClosedMatrix',
      'externalHaServicesAcceptanceGuardResult',
    ],
    backupRestoreDrillReport: [
      'observabilityAuditEvidence',
      'siemWormAuditExportEvidence',
      'backupRestoreDrillEvidence',
      'rollbackBreakGlassDrillEvidence',
      'supportBundleRedactionEvidence',
      'operationsResilienceAcceptanceGuardResult',
    ],
    securityAssuranceKeyCeremonyFailureDrillReport: [
      'threatModelReviewEvidence',
      'penetrationRetestEvidence',
      'keyCeremonyEvidence',
      'failureRollbackDrillEvidence',
      'riskCustomerAcceptanceEvidence',
      'securityAssuranceAcceptanceGuardResult',
    ],
    offlineSupplyChainSignatureSbomReport: [
      'bundleChainOfCustodyEvidence',
      'signatureSbomProvenanceEvidence',
      'nodeRuntimeBaselineEvidence',
      'installRuntimeEvidence',
      'offlineSupplyChainAcceptanceGuardResult',
    ],
    siemWormAuditExportReport: [
      'siemWormAuditExportEvidence',
      'auditChainEvidence',
      'droppedEventEvidence',
      'operationsResilienceAcceptanceGuardResult',
    ],
    threatModelPenetrationTestReport: [
      'threatModelReviewEvidence',
      'penetrationRetestEvidence',
      'riskCustomerAcceptanceEvidence',
      'securityAssuranceAcceptanceGuardResult',
    ],
    hsmCaCrlOcspRevocationReport: [
      'caKeyCustodyEvidence',
      'crlPublicationEvidence',
      'revocationDenialEvidence',
    ],
    brokerEdgeMtlsCrlRolloverReport: [
      'brokerMtlsRuntimeEvidence',
      'crlRolloverEvidence',
      'revokedSerialRejectionEvidence',
      'brokerEdgeMtlsCrlAcceptanceGuardResult',
    ],
    adminJumpHostDevicePostureReport: [
      'adminDevicePostureEvidence',
      'adminPortalSourceRestrictionEvidence',
      'adminMfaReauthenticationEvidence',
      'adminControlPlaneAcceptanceGuardResult',
    ],
    loadBalancerSourceIpAndSniReport: [
      'sourceIpEvidence',
      'sniEvidence',
      'gatewayEndpointEvidence',
      'externalAccessContractGuardResult',
    ],
    physicalNoBypassMatrixReport: [
      'directDenialMatrix',
      'sourceIpPreservationEvidence',
      'externalAccessContractGuardResult',
    ],
    linuxGatewayFirewallTargetHostReport: [
      'nftablesReport',
      'conntrackReport',
      'endpointWithdrawalEvidence',
      'linuxDataplaneCommissioningGuardResult',
    ],
    strongSwanIpsecTargetPacketPathReport: [
      'strongSwanIpsecVersionReport',
      'tunnelOnlyPacketCapture',
      'ipsecXfrmFailureEvidence',
      'targetPacketPathBundleVerification',
    ],
    vpnHa300UserFailoverSoakReport: [
      'loadTestSummary',
      'failoverTimeline',
      'rekeyUnderLoadEvidence',
      'noBypassDuringFailoverEvidence',
      'vpnHaTrafficAcceptanceGuardResult',
    ],
    gatewayFleetLifecycleFailoverReport: [
      'gatewayFleetInventoryEvidence',
      'gatewayLifecycleAuditEvidence',
      'gatewayFailoverNoBypassEvidence',
      'gatewayFleetLifecycleAcceptanceGuardResult',
    ],
    windowsClientSignedInstallerReport: [
      'msiSignatureEvidence',
      'driverSignatureEvidence',
      'rollbackEvidence',
      'windowsClientReleaseAcceptanceGuardResult',
    ],
    windowsClientInstallerEnrollmentReport: [
      'csrEnrollmentEvidence',
      'tpmKeyEvidence',
      'trustAnchorInstallEvidence',
      'windowsInstallerEnrollmentAcceptanceGuardResult',
    ],
    windowsClientAppGuardDnsReport: [
      'wfpFilterEvidence',
      'protectedDnsEvidence',
      'dnsLeakNegativeEvidence',
      'windowsClientAppGuardDnsAcceptanceGuardResult',
    ],
    windowsClientTpmWfpBypassReport: [
      'tpmSecureBootEvidence',
      'wfpNoBypassEvidence',
      'localAdminTamperEvidence',
    ],
    windowsClientHardwareBypassMatrixReport: [
      'hardwareBypassMatrix',
      'sleepResumeEvidence',
      'adapterChangeEvidence',
      'hostileDriverAssessment',
      'windowsClientBypassAcceptanceGuardResult',
    ],
    windowsClientProductionPromotionReport: [
      'windowsOwnerApproval',
      'productionReadinessChecklist',
      'noPfxNoPasswordEvidence',
      'windowsClientProductionPromotionGuardResult',
    ],
  };
  return fieldsByName[name] ?? [];
}

function semanticEvidenceArtifacts(name, overrides = {}) {
  const entries = Object.fromEntries(
    semanticEvidenceArtifactNames(name).map((field) => [
      field,
      `semantic-evidence/${name}/${field}.json`,
    ]),
  );
  return { ...entries, ...overrides };
}

async function writeArtifact(root, relativePath, content) {
  const fullPath = join(root, ...relativePath.split('/'));
  await mkdir(dirname(fullPath), { recursive: true });
  await writeFile(fullPath, content);
  return digest(content);
}

function semanticLiveArtifact(name, siteId, overrides = {}) {
  const base = {
    kind: `secure-transmission.${name.replaceAll(/([a-z])([A-Z])/gu, '$1-$2').toLowerCase()}.v1`,
    result: 'pass',
    siteId,
    evidenceName: name,
    evidenceArtifacts: semanticEvidenceArtifacts(name, overrides.evidenceArtifacts ?? {}),
  };
  const fieldsByName = {
    threeControlPlaneApiFailoverReport: {
      apiFailoverVerified: true,
      etcdQuorumVerified: true,
      cniLoadBalancerReady: true,
      kubeadmHaBootstrapGuardPassed: true,
    },
    externalPostgresHaRestoreReport: {
      postgresHaVerified: true,
      postgresRestoreVerified: true,
      postgresTlsVerifyCaVerified: true,
      onpremDependenciesCommissioningGuardPassed: true,
    },
    idpMfaClaimAcceptanceReport: {
      productionIdpMfaAccepted: true,
      mfaFreshnessEnforced: true,
      revokedOrDisabledUsersDenied: true,
      oidcClaimsBoundToBrokerSession: true,
      productionIdentityPkiAcceptanceGuardPassed: true,
    },
    externalHaServicesAcceptanceReport: {
      postgresHaFailoverVerified: true,
      identityPkiHaFailClosedVerified: true,
      dnsNtpFailoverVerified: true,
      kubernetesNetworkHaVerified: true,
      registryMonitoringBackupVerified: true,
      dependencyFailClosedMatrixVerified: true,
      externalHaServicesAcceptanceGuardPassed: true,
    },
    backupRestoreDrillReport: {
      observabilityAuditVerified: true,
      siemWormAuditExportVerified: true,
      backupRestoreDrillVerified: true,
      rollbackBreakGlassDrillVerified: true,
      supportBundleRedactionVerified: true,
      operationsResilienceAcceptanceGuardPassed: true,
    },
    securityAssuranceKeyCeremonyFailureDrillReport: {
      threatModelAndReviewAccepted: true,
      penetrationRetestAccepted: true,
      keyCeremonyWitnessed: true,
      failureRollbackDrillAccepted: true,
      riskCustomerAcceptanceSigned: true,
      securityAssuranceAcceptanceGuardPassed: true,
    },
    offlineSupplyChainSignatureSbomReport: {
      offlineBundleChainOfCustodyVerified: true,
      artifactPayloadSha256Verified: true,
      signaturesSbomProvenanceVerified: true,
      nodeRuntimeBaselineVerified: true,
      installRuntimeEvidenceVerified: true,
      offlineSupplyChainAcceptanceGuardPassed: true,
    },
    siemWormAuditExportReport: {
      observabilityAuditVerified: true,
      siemWormAuditExportVerified: true,
      auditChainAnchored: true,
      operationsResilienceAcceptanceGuardPassed: true,
    },
    threatModelPenetrationTestReport: {
      threatModelAndReviewAccepted: true,
      penetrationRetestAccepted: true,
      riskCustomerAcceptanceSigned: true,
      securityAssuranceAcceptanceGuardPassed: true,
    },
    hsmCaCrlOcspRevocationReport: {
      hsmOrApprovedCaKeyCustodyVerified: true,
      crlPublished: true,
      ocspOrCrlCheckedByBroker: true,
      revokedCertificatesDenied: true,
    },
    brokerEdgeMtlsCrlRolloverReport: {
      brokerSniDedicated: true,
      brokerClientCertificateRequired: true,
      crlRolloverVerified: true,
      revokedSerialRejectedOnEveryReplica: true,
      brokerEdgeMtlsCrlAcceptanceGuardPassed: true,
    },
    adminJumpHostDevicePostureReport: {
      adminJumpHostDevicePostureVerified: true,
      adminPortalSourceCidrsRestricted: true,
      adminMfaReauthenticationVerified: true,
      adminMutationAuditHashChainVerified: true,
      adminControlPlaneAcceptanceGuardPassed: true,
    },
    loadBalancerSourceIpAndSniReport: {
      loadBalancerSourceIpPreserved: true,
      portalBrokerSniVerified: true,
      gatewayEndpointAdvertisementVerified: true,
      externalAccessContractGuardPassed: true,
    },
    physicalNoBypassMatrixReport: {
      clientLanDirectVipDenied: true,
      clientLanDirectBackendDenied: true,
      adminNetworkDirectBackendDenied: true,
      sourceIpPreservationVerified: true,
      physicalNoBypassExternalAccessGuardPassed: true,
    },
    linuxGatewayFirewallTargetHostReport: {
      nftablesDefaultDropVerified: true,
      conntrackCleanupVerified: true,
      systemdOrderingVerified: true,
      gatewayEndpointWithdrawalVerified: true,
      linuxDataplaneCommissioningGuardPassed: true,
    },
    strongSwanIpsecTargetPacketPathReport: {
      strongSwanRequired: true,
      xfrmReady: true,
      ikev2Only: true,
      udp500And4500Exposed: true,
      protectedTrafficObservedOnlyThroughTunnel: true,
      packetCaptureRetained: true,
      packetPathEvidenceBundleVerified: true,
    },
    vpnHa300UserFailoverSoakReport: {
      failoverSucceededOrFailedClosed: true,
      rekeyUnderLoadSucceeded: true,
      noDirectBypassDuringFailover: true,
      vpnHaTrafficAcceptanceGuardPassed: true,
      concurrentUsers: 300,
      survivingUsersAfterOneGatewayLoss: 300,
      soakHours: 24,
    },
    gatewayFleetLifecycleFailoverReport: {
      perGatewayEndpointAdvertisementVerified: true,
      adminActivateDrainDisableVerified: true,
      readinessLeaseAndFirewallAckFreshnessVerified: true,
      gatewayEndpointWithdrawalVerified: true,
      directNoBypassDuringGatewayFailoverVerified: true,
      gatewayFleetLifecycleAcceptanceGuardPassed: true,
      gatewayFirewallWorkers: 4,
      failureDomains: 3,
      survivingSessionsAfterGatewayLoss: 300,
    },
    windowsClientSignedInstallerReport: {
      signedMsiVerified: true,
      signedExecutablesVerified: true,
      signedDriversVerified: true,
      rollbackFailClosedVerified: true,
      elevatedUninstallVerified: true,
      windowsClientReleaseAcceptanceGuardPassed: true,
    },
    windowsClientInstallerEnrollmentReport: {
      noPfxDistributed: true,
      noCertificatePasswordPrompt: true,
      tpmBackedNonExportableKeyCreated: true,
      csrOnlyEnrollment: true,
      adminInstalledPublicTrustAnchor: true,
      windowsInstallerEnrollmentAcceptanceGuardPassed: true,
    },
    windowsClientAppGuardDnsReport: {
      wfpApplicationPermitsVerified: true,
      allProcessProtectedEndpointBlockVerified: true,
      protectedDnsApplied: true,
      dnsLeakDenied: true,
      encryptedDnsAndQuicBypassDenied: true,
      windowsClientAppGuardDnsAcceptanceGuardPassed: true,
    },
    windowsClientTpmWfpBypassReport: {
      tpmReady: true,
      secureBootEnabled: true,
      wfpNoBypassVerified: true,
      localAdminBypassDenied: true,
    },
    windowsClientHardwareBypassMatrixReport: {
      standardUserCovered: true,
      localAdminCovered: true,
      sleepResumeCovered: true,
      adapterChangeCovered: true,
      hostileDriverAssessed: true,
      windowsClientBypassAcceptanceGuardPassed: true,
    },
    windowsClientProductionPromotionReport: {
      signedWindowsOwnerApproval: true,
      noPfxNoPasswordProduction: true,
      productionIdpMfaAccepted: true,
      ikev2IpsecPacketPathAccepted: true,
      noBypassAccepted: true,
      windowsClientProductionPromotionGuardPassed: true,
    },
  };
  return `${JSON.stringify({ ...base, ...(fieldsByName[name] ?? {}), ...overrides }, null, 2)}\n`;
}

function targetPacketPathBundleVerificationArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.target-packet-path-evidence-bundle-verification.v1',
    result: 'pass',
    contract: {
      retainedEvidenceArtifacts: 23,
    },
    bundle: {
      expectedArtifactCount: 23,
    },
    artifactHashes: Array.from({ length: 23 }, (_, index) => ({
      file: `packet-path-artifact-${index + 1}.json`,
      sha256: String(index + 1).padStart(64, '0'),
      bytes: 128 + index,
    })),
    checks: [
      {
        name: 'complete target packet-path verifier fixture',
        passed: true,
      },
    ],
    ...overrides,
  }, null, 2)}\n`;
}

function kubeadmHaBootstrapGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1',
    result: 'pass',
    layout_counts: {
      control_planes: 3,
      control_workers: 3,
      gateway_workers: 4,
    },
    observed_zone_counts: {
      gateway_workers: {
        zone_a: 2,
        zone_b: 1,
        zone_c: 1,
      },
    },
    checks: kubeadmHaBootstrapChecks,
    ...overrides,
  }, null, 2)}\n`;
}

function onpremDependenciesCommissioningGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.onprem-dependencies-commissioning-guard-result.v1',
    result: 'pass',
    contract_summary: {
      site_prerequisites: 8,
      postgres_ha_evidence_requirements: 7,
      ca_revocation_evidence_requirements: 7,
      idp_mfa_evidence_requirements: 7,
      dns_ntp_evidence_requirements: 7,
      offline_registry_evidence_requirements: 6,
      monitoring_audit_evidence_requirements: 6,
      network_no_bypass_evidence_requirements: 7,
      retained_evidence_artifacts: 10,
      unique_retained_evidence_artifacts: 10,
      forbidden_secret_material_retained_artifacts: 0,
    },
    checks: onpremDependenciesCommissioningChecks,
    ...overrides,
  }, null, 2)}\n`;
}

function vpnHaTrafficAcceptanceGuardResultArtifact(overrides = {}) {
  const checks = overrides.checks ?? [
    {
      name: 'topology requires four gateway/firewall workers across at least three failure domains',
      passed: true,
    },
    {
      name: 'topology requires 300 sessions before and after one gateway loss',
      passed: true,
    },
    {
      name: 'topology capacity math proves configured per-gateway session limits can carry the required pre-failure and post-failure loads',
      passed: true,
    },
    {
      name: 'topology forbids shared UDP VIP and requires immutable per-gateway endpoint mapping',
      passed: true,
    },
    {
      name: 'workload profile requires production-equivalent multi-application traffic',
      passed: true,
    },
    {
      name: 'workload profile requires rekey, reconnect storm, policy removal, and revocation under load',
      passed: true,
    },
    {
      name: 'performance thresholds include numeric latency, loss, throughput, reconnect, queue, and resource ceilings in completed site contracts',
      passed: true,
    },
    {
      name: 'firewall apply and revocation targets remain bounded to five seconds',
      passed: true,
    },
    {
      name: 'all required acceptance evidence switches are retained',
      passed: true,
    },
    {
      name: 'retained evidence exactly names load, traffic-profile, failover, reconnect, rekey, policy, revocation, performance, no-bypass, audit, soak, and signed acceptance artifacts',
      passed: true,
    },
    {
      name: 'retained evidence artifact names do not imply retained secret material, client bundles, or raw tunnel keys',
      passed: true,
    },
    {
      name: 'end-to-end guide requires 300 concurrent production-equivalent tunnels after one gateway loss',
      passed: true,
    },
    {
      name: 'status page records four-node N+1 and soak as production blockers',
      passed: true,
    },
    {
      name: 'Kubernetes runbook requires 300 sessions, loss of one gateway, and 24-72 hour soak before production',
      passed: true,
    },
    {
      name: 'firewall operations require 300-tunnel N-1 workload and soak thresholds',
      passed: true,
    },
  ];
  return `${JSON.stringify({
    kind: 'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      gateway_firewall_workers: 4,
      failure_domains: 3,
      sessions_per_gateway_worker_limit: 100,
      computed_capacity_before_failure: 400,
      computed_capacity_after_failure: 300,
      required_sessions_before_failure: 300,
      failed_gateway_workers: 1,
      required_sessions_after_failure: 300,
      minimum_protected_applications: 2,
      minimum_application_flows_per_session: 2,
      soak_duration_hours: 24,
      acceptance_evidence_requirements: 13,
      retained_evidence_artifacts: 15,
      unique_retained_evidence_artifacts: 15,
      forbidden_secret_material_evidence_artifacts: 0,
    },
    ...overrides,
    checks,
  }, null, 2)}\n`;
}

function externalAccessContractGuardResultArtifact(overrides = {}) {
  const checks = overrides.checks ?? [
    {
      name: 'portal/broker load balancer uses L4 TLS pass-through',
      passed: true,
    },
    {
      name: 'portal/broker load balancer preserves SNI',
      passed: true,
    },
    {
      name: 'portal/broker rejects wrong SNI and unapproved source CIDRs',
      passed: true,
    },
    {
      name: 'completed site contract binds portal/broker source CIDRs to Kubernetes site values',
      passed: true,
    },
    {
      name: 'gateway advertisement mode is per-gateway endpoints',
      passed: true,
    },
    {
      name: 'shared UDP VIP is explicitly forbidden',
      passed: true,
    },
    {
      name: 'gateway contract requires at least four endpoints',
      passed: true,
    },
    {
      name: 'gateway advertisement health includes local firewall, IKEv2 listener, NAT-T listener, XFRM, lease, and interface',
      passed: true,
    },
    {
      name: 'protected application VIPs route only behind gateway/firewall',
      passed: true,
    },
    {
      name: 'backends allow only protected gateway/firewall path',
      passed: true,
    },
    {
      name: 'direct access is denied from all non-tunnel and infrastructure network classes',
      passed: true,
    },
    {
      name: 'direct-denial test matrix covers every source class against VIP and backend destinations',
      passed: true,
    },
    {
      name: 'backend default drop, route, source-IP preservation, physical ACL, packet capture, and firewall-log evidence are required',
      passed: true,
    },
    {
      name: 'production evidence requires protected VIP/backend direct denial, source-IP preservation, backend routes, and host firewall default-drop',
      passed: true,
    },
    {
      name: 'product charter requires protected applications only through tunnel/firewall and forbids routed or firewall-allowed direct paths',
      passed: true,
    },
  ];
  return `${JSON.stringify({
    kind: 'secure-transmission.external-access-contract-guard-result.v1',
    result: 'pass',
    contract_summary: {
      gateway_endpoints: 4,
      gateway_zones: 3,
      denied_direct_network_classes: 7,
      direct_denial_matrix_entries: 14,
      retained_no_bypass_artifacts: 10,
      unique_direct_denial_matrix_entries: 14,
      unique_retained_no_bypass_artifacts: 10,
      forbidden_secret_material_evidence_artifacts: 0,
      portal_broker_mode: 'l4-tcp-tls-passthrough',
      gateway_advertisement_mode: 'per-gateway-endpoints',
    },
    ...overrides,
    checks,
  }, null, 2)}\n`;
}

const windowsClientInstallerEnrollmentChecks = [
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
].map((name) => ({ name, passed: true }));

function windowsInstallerEnrollmentAcceptanceGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      installer_trust_anchor_requirements: 8,
      tpm_enrollment_requirements: 8,
      certificate_lifecycle_requirements: 8,
      package_lifecycle_requirements: 8,
      target_matrix_requirements: 6,
      retained_evidence_artifacts: 14,
      unique_retained_evidence_artifacts: 14,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    checks: windowsClientInstallerEnrollmentChecks,
    ...overrides,
  }, null, 2)}\n`;
}

function productionIdentityPkiAcceptanceGuardResultArtifact(overrides = {}) {
  const checks = overrides.checks ?? [
    {
      name: 'identity/MFA acceptance requires production IdP, OIDC claims, MFA freshness, admin session, and session invalidation evidence',
      passed: true,
    },
    {
      name: 'device certificate acceptance requires no-PFX CSR lifecycle, RA attestation, mTLS renewal/revocation, CRL, and revocation evidence',
      passed: true,
    },
    {
      name: 'admin/user access acceptance requires create/change/disable, grant/revoke, selected-user scope, policy epoch, audit, and break-glass evidence',
      passed: true,
    },
    {
      name: 'PKI monitoring acceptance requires root/issuing CA, CRL/OCSP, broker rejection, and compromise drill evidence',
      passed: true,
    },
    {
      name: 'retained production identity/PKI evidence does not name PFX, password, or private-key bundle artifacts',
      passed: true,
    },
    {
      name: 'auth route verifies OIDC issuer/audiences, subject consistency, approved MFA evidence, admin-device binding, password-admin bypass rejection, and token-expiry session ceiling',
      passed: true,
    },
    {
      name: 'certificate schemas/source reject lifecycle PFX/private-key material and accept CSR/attestation only',
      passed: true,
    },
    {
      name: 'certificate lifecycle requires bootstrap bearer only for enrollment and mTLS proof for renewal/revocation',
      passed: true,
    },
    {
      name: 'certificate authority fails closed without CA or RA attestation and supports RA-signed verdict verification',
      passed: true,
    },
    {
      name: 'certificate renewal requires RA-attested rotated CSR keys before CA issuance',
      passed: true,
    },
    {
      name: 'RA attestation binds device id, CSR SHA-256, and public-key SPKI SHA-256',
      passed: true,
    },
    {
      name: 'tunnel route requires current MFA and verified device certificate for tunnel assertions',
      passed: true,
    },
    {
      name: 'device tunnel credential mutation requires current MFA administrator evidence before audited write',
      passed: true,
    },
    {
      name: 'admin tunnel session termination requires current MFA administrator evidence before audited revocation',
      passed: true,
    },
  ];
  return `${JSON.stringify({
    kind: 'secure-transmission.production-identity-pki-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      identity_mfa_requirements: 12,
      device_certificate_requirements: 14,
      admin_user_access_requirements: 10,
      pki_revocation_monitoring_requirements: 8,
      retained_evidence_artifacts: 18,
      unique_retained_evidence_artifacts: 18,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    ...overrides,
    checks,
  }, null, 2)}\n`;
}

function adminControlPlaneAcceptanceGuardResultArtifact(overrides = {}) {
  const checks = overrides.checks ?? [
    {
      name: 'administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence',
      passed: true,
    },
    {
      name: 'contract records exact commissioned admin portal source CIDRs that are canonical, unique, and narrow',
      passed: true,
    },
    {
      name: 'contract records exact commissioned admin jump hosts and administrator devices',
      passed: true,
    },
    {
      name: 'commissioned admin sources are explicitly tied to Kubernetes values, external-access contract, and retained tests',
      passed: true,
    },
    {
      name: 'NGINX portal server includes generated admin allow-list while broker remains separate mTLS SNI',
      passed: true,
    },
    {
      name: 'NetworkPolicy keeps web ingress CIDR-scoped and API ingress web-pod only',
      passed: true,
    },
    {
      name: 'server routes require named administrator sessions and privileged reauthentication',
      passed: true,
    },
    {
      name: 'server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass',
      passed: true,
    },
    {
      name: 'product charter requires approved admin devices, named MFA administrators, management-network access, audit, second approval, and no single admin-PC dependency',
      passed: true,
    },
  ];
  return `${JSON.stringify({
    kind: 'secure-transmission.admin-control-plane-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      administrator_access_requirements: 12,
      commissioned_admin_source_cidrs: 1,
      commissioned_admin_jump_hosts: 1,
      commissioned_administrator_devices: 2,
      kubernetes_ingress_requirements: 10,
      administrator_device_requirements: 8,
      retained_evidence_artifacts: 16,
      unique_retained_evidence_artifacts: 16,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    ...overrides,
    checks,
  }, null, 2)}\n`;
}

function brokerEdgeMtlsCrlAcceptanceGuardResultArtifact(overrides = {}) {
  const checks = overrides.checks ?? [
    {
      name: 'SNI/load-balancer acceptance requires dedicated broker SNI, L4 TLS pass-through, source IP preservation, SNI rejection, and two Ready replicas',
      passed: true,
    },
    {
      name: 'NGINX mTLS acceptance requires client CA/CRL, broker-only verification, disabled session resumption, recomputed forwarded leaf, exact proxy CIDRs, and hostile-header rejection',
      passed: true,
    },
    {
      name: 'revocation rollout acceptance requires current/no/revoked/expired certificate tests, CRL digest rollout, maxUnavailable=0, CRL freshness alerting, and fail-closed behavior',
      passed: true,
    },
    {
      name: 'retained broker edge mTLS/CRL evidence does not name PFX, password, or private-key bundle artifacts',
      passed: true,
    },
    {
      name: 'external access contract preserves broker L4 pass-through and two Ready web endpoint publication',
      passed: true,
    },
    {
      name: 'NGINX default server rejects no-SNI and broker mTLS disables session resumption',
      passed: true,
    },
    {
      name: 'NGINX broker requires client CA, client CRL, and verify_client when enabled and fails closed when disabled',
      passed: true,
    },
    {
      name: 'API mTLS peer handling trusts only allowed immediate proxy CIDRs and recomputes the leaf certificate thumbprint',
      passed: true,
    },
    {
      name: 'tunnel broker routes require the verified mTLS peer thumbprint for assertions and gateway operations',
      passed: true,
    },
    {
      name: 'Helm web deployment rolls pods on client CRL digest and uses maxUnavailable zero with at least two replicas',
      passed: true,
    },
  ];
  return `${JSON.stringify({
    kind: 'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      sni_load_balancer_requirements: 8,
      nginx_mtls_requirements: 9,
      revocation_rollover_requirements: 8,
      retained_evidence_artifacts: 16,
      unique_retained_evidence_artifacts: 16,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    ...overrides,
    checks,
  }, null, 2)}\n`;
}

function gatewayFleetLifecycleAcceptanceGuardResultArtifact(overrides = {}) {
  const checks = overrides.checks ?? [
    {
      name: 'fleet topology requires four gateway/firewall workers, three failure domains, 100-session worker cap, per-gateway endpoints, and no shared UDP VIP',
      passed: true,
    },
    {
      name: 'admin lifecycle requires disabled-by-default gateways, activate/drain/disable, MFA admin, audit, optimistic conflict, and disabled redemption rejection',
      passed: true,
    },
    {
      name: 'readiness, lease, capacity, and ACK requirements have positive finite heartbeat/lease bounds and fail closed',
      passed: true,
    },
    {
      name: 'failover policy requires fresh gateway assertions, no arbitrary selection, token revocation, endpoint withdrawal, 300 surviving sessions, no bypass, and audit export',
      passed: true,
    },
    {
      name: 'retained evidence includes every required gateway inventory, pools, admin lifecycle, heartbeat, ACK, revocation, withdrawal, failover, capacity, no-bypass, audit, and signed owner key',
      passed: true,
    },
    {
      name: 'retained evidence exactly names gateway fleet lifecycle artifacts',
      passed: true,
    },
    {
      name: 'retained evidence artifact names do not imply retained secret material, gateway tokens, ACK keys, or client bundles',
      passed: true,
    },
    {
      name: 'server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state',
      passed: true,
    },
    {
      name: 'server route code implements admin drain/disable and clears stale readiness on disable',
      passed: true,
    },
    {
      name: 'server route code requires current MFA administrator evidence before gateway lifecycle mutation',
      passed: true,
    },
    {
      name: 'server tests retain gateway admission, runtime heartbeat, capacity, policy freshness, and MFA-gated lifecycle coverage',
      passed: true,
    },
    {
      name: 'gateway production config guard preserves heartbeat, SignedEnvelopeV2 ACK, policy, and revocation freshness bounds',
      passed: true,
    },
    {
      name: 'external access contract requires per-gateway endpoints and local firewall/IKEv2/NAT-T/XFRM/listener/lease/interface health',
      passed: true,
    },
    {
      name: 'VPN HA contract preserves N+1 300-session failover, endpoint withdrawal, fresh assertion, and no-bypass load evidence',
      passed: true,
    },
    {
      name: 'production dossier requires gateway fleet lifecycle static guard, live failover report, and retained evidence bundle',
      passed: true,
    },
    {
      name: 'Kubernetes README documents gateway fleet lifecycle acceptance before production',
      passed: true,
    },
    {
      name: 'end-to-end guide documents gateway fleet lifecycle acceptance and stop conditions',
      passed: true,
    },
  ];
  return `${JSON.stringify({
    kind: 'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      fleet_topology_requirements: 5,
      admin_lifecycle_requirements: 8,
      readiness_lease_capacity_requirements: 8,
      heartbeat_interval_maximum_seconds: 5,
      lease_maximum_seconds: 20,
      failover_policy_requirements: 7,
      retained_evidence_artifacts: 14,
      unique_retained_evidence_artifacts: 14,
      forbidden_secret_material_evidence_artifacts: 0,
    },
    ...overrides,
    checks,
  }, null, 2)}\n`;
}

function linuxDataplaneCommissioningGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.linux-dataplane-commissioning-guard-result.v1',
    result: 'pass',
    contract_summary: {
      self_checks: 8,
      required_self_checks: 8,
      systemd_evidence_requirements: 8,
      firewall_kernel_evidence_requirements: 9,
      tunnel_gateway_evidence_requirements: 8,
      ha_no_bypass_evidence_requirements: 9,
      package_evidence_requirements: 8,
      retained_evidence_artifacts: 8,
      unique_retained_evidence_artifacts: 8,
      forbidden_secret_material_evidence_artifacts: 0,
    },
    checks: linuxDataplaneCommissioningChecks,
    ...overrides,
  }, null, 2)}\n`;
}

const linuxDataplaneCommissioningChecks = [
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
].map((name) => ({ name, passed: true }));

const windowsClientAppGuardDnsChecks = [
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
].map((name) => ({ name, passed: true }));

function windowsClientAppGuardDnsAcceptanceGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      final_executable_inventory_requirements: 8,
      wfp_ale_application_guard_requirements: 8,
      user_scope_session_requirements: 8,
      protected_dns_transition_requirements: 8,
      dns_abuse_negative_matrix_requirements: 8,
      retained_evidence_artifacts: 16,
      unique_retained_evidence_artifacts: 16,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    checks: windowsClientAppGuardDnsChecks,
    ...overrides,
  }, null, 2)}\n`;
}

const windowsClientBypassChecks = [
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
].map((name) => ({ name, passed: true }));

function windowsClientBypassAcceptanceGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.windows-client-bypass-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      target_matrix_requirements: 6,
      wfp_network_bypass_requirements: 12,
      identity_certificate_tunnel_requirements: 6,
      installer_operations_requirements: 6,
      retained_evidence_artifacts: 18,
      unique_retained_evidence_artifacts: 18,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    checks: windowsClientBypassChecks,
    ...overrides,
  }, null, 2)}\n`;
}

function windowsClientProductionPromotionGuardResultArtifact(overrides = {}) {
  const checks = overrides.checks ?? [
    {
      name: 'identity and enrollment promotion requires IdP/MFA, signed claims, TPM RA, no PFX/password distribution, non-exportable key, renewal/revocation, and CRL/OCSP denial evidence',
      passed: true,
    },
    {
      name: 'tunnel and IPsec promotion requires approved IKEv2/IPsec, negotiated IKE profile, target packet path, no non-IPsec fallback, gateway binding, rekey, failover, and capacity evidence',
      passed: true,
    },
    {
      name: 'WFP, DNS, and no-bypass promotion requires early boot fail-closed, persistent WFP, exact app permits, DACL readback, retained native-operation fault injection, protected DNS transition, leak denial, tamper denial, and local-admin/driver assessment evidence',
      passed: true,
    },
    {
      name: 'package lifecycle promotion requires signed package inventory, publisher thumbprints, prompt-free trust anchors, signed update/repair/rollback/uninstall, post-uninstall denial, support redaction, and SIEM/WORM evidence',
      passed: true,
    },
    {
      name: 'operator acceptance requires Windows client, security, network, identity/PKI, operations, and customer owner signoff',
      passed: true,
    },
    {
      name: 'Windows production client source contains no PFX/PKCS#12 import APIs, password-bearing certificate constructors, SecureString certificate-password plumbing, or X509KeyStorageFlags import policy',
      passed: true,
    },
    {
      name: 'tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup and refuses inactive or wrong-generation protection health',
      passed: true,
    },
  ];
  return `${JSON.stringify({
    kind: 'secure-transmission.windows-client-production-promotion-guard-result.v1',
    result: 'pass',
    contract_summary: {
      identity_enrollment_requirements: 8,
        tunnel_ipsec_requirements: 8,
      wfp_dns_no_bypass_requirements: 9,
      package_lifecycle_requirements: 8,
      operator_acceptance_requirements: 6,
      retained_evidence_artifacts: 13,
      unique_retained_evidence_artifacts: 13,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    ...overrides,
    checks,
  }, null, 2)}\n`;
}

const windowsClientReleaseChecks = [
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
].map((name) => ({ name, passed: true }));

function windowsClientReleaseAcceptanceGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.windows-client-release-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      package_acceptance_requirements: 10,
      identity_certificate_acceptance_requirements: 8,
      network_bypass_acceptance_requirements: 8,
      tunnel_acceptance_requirements: 8,
      retained_evidence_artifacts: 12,
      unique_retained_evidence_artifacts: 12,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    checks: windowsClientReleaseChecks,
    ...overrides,
  }, null, 2)}\n`;
}

function externalHaServicesAcceptanceGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.external-ha-services-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      postgres_requirements: 8,
      identity_pki_requirements: 8,
      dns_ntp_requirements: 6,
      kubernetes_network_requirements: 8,
      registry_monitoring_backup_requirements: 8,
      target_matrix_requirements: 5,
      retained_evidence_artifacts: 14,
      unique_retained_evidence_artifacts: 14,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    checks: externalHaServicesAcceptanceChecks,
    ...overrides,
  }, null, 2)}\n`;
}

function operationsResilienceAcceptanceGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.operations-resilience-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      observability_audit_requirements: 8,
      backup_restore_requirements: 8,
      rollback_break_glass_requirements: 8,
      support_incident_requirements: 6,
      retained_evidence_artifacts: 11,
      unique_retained_evidence_artifacts: 11,
      forbidden_secret_bundle_retained_artifacts: 0,
    },
    checks: operationsResilienceAcceptanceChecks,
    ...overrides,
  }, null, 2)}\n`;
}

function securityAssuranceAcceptanceGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.security-assurance-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      assurance_review_requirements: 8,
      penetration_testing_requirements: 7,
      key_ceremony_secret_requirements: 7,
      failure_rollback_drill_requirements: 8,
      risk_customer_acceptance_requirements: 6,
      retained_evidence_artifacts: 20,
      unique_retained_evidence_artifacts: 20,
      forbidden_secret_material_retained_artifacts: 0,
    },
    checks: securityAssuranceAcceptanceChecks,
    ...overrides,
  }, null, 2)}\n`;
}

function offlineSupplyChainAcceptanceGuardResultArtifact(overrides = {}) {
  return `${JSON.stringify({
    kind: 'secure-transmission.offline-supply-chain-acceptance-guard-result.v1',
    result: 'pass',
    contract_summary: {
      workload_images: 4,
      offline_bundle_evidence_requirements: 12,
      signature_sbom_provenance_requirements: 10,
      node_runtime_baseline_requirements: 8,
      install_runtime_evidence_requirements: 8,
      retained_evidence_artifacts: 16,
      unique_retained_evidence_artifacts: 16,
      forbidden_secret_material_retained_artifacts: 0,
    },
    checks: offlineSupplyChainAcceptanceChecks,
    ...overrides,
  }, null, 2)}\n`;
}

async function makeCompletedInputs(options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'st-live-readiness-'));
  const artifactRoot = join(root, 'artifacts');
  await mkdir(artifactRoot, { recursive: true });
  const dossier = JSON.parse(await readFile(dossierExamplePath, 'utf8'));
  const signerPolicy = JSON.parse(await readFile(signerPolicyExamplePath, 'utf8'));
  const signaturePolicy = JSON.parse(await readFile(signaturePolicyExamplePath, 'utf8'));
  const generation = JSON.parse(await readFile(generationExamplePath, 'utf8'));
  const now = new Date().toISOString();
  const staleEvidenceAt = new Date(Date.now() - 60 * 24 * 60 * 60 * 1000).toISOString();
  const staleSignatureReportAt = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();
  const futureAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

  dossier.site.siteId = 'site-prod-001';
  dossier.site.acceptanceEvidenceId = 'signed-acceptance-20260724-001';
  dossier.site.acceptanceEvidenceManifestSha256 = 'a'.repeat(64);
  dossier.site.customerChangeRecordId = 'change-20260724-001';
  dossier.site.acceptedAtUtc = now;
  dossier.releaseCandidate.releaseVersion = '2026.07.24-prod-candidate';
  dossier.releaseCandidate.sourceRevision = 'abcdef1234567890';
  dossier.releaseCandidate.chartPackageSha256 = 'b'.repeat(64);
  dossier.releaseCandidate.offlineBundleId = 'offline-bundle-20260724';
  dossier.releaseCandidate.offlineBundleSha256 = 'c'.repeat(64);
  dossier.releaseCandidate.demoEvidenceManifestSha256 = 'd'.repeat(64);
  signerPolicy.siteId = dossier.site.siteId;
  signaturePolicy.siteId = dossier.site.siteId;
  signaturePolicy.acceptedSignerKeyIds = {};
  generation.siteId = dossier.site.siteId;

  for (const key of Object.keys(dossier.staticGuardEvidenceRequired)) {
    dossier.staticGuardEvidenceRequired[key] = `static/${key}.json`;
  }

  for (const role of Object.keys(signerPolicy.ownerPrincipalsByRole)) {
    const principal = principalForRole(role);
    signerPolicy.ownerPrincipalsByRole[role] = [principal];
    signaturePolicy.acceptedSignerKeyIds[principal] = [keyIdForPrincipal(principal)];
  }

  for (const [name, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired)) {
    const role = signerPolicy.liveEvidenceSignerRoles[name][0];
    const signedBy = principalForRole(role);
    const artifact = `live/${name}.json`;
    const detachedSignatureArtifact = `detached-signatures/${name}.sig`;
    const reportArtifact = `signature-reports/${name}.json`;
    const semanticOverrides = options.weakSemanticArtifacts?.[name] ?? {};
    const semanticArtifactPaths = semanticEvidenceArtifacts(name, semanticOverrides.evidenceArtifacts ?? {});
    const semanticArtifactSha256 = {};
    for (const [semanticArtifactName, artifactPath] of Object.entries(semanticArtifactPaths)) {
      if (typeof artifactPath === 'string' && !artifactPath.includes('missing')) {
        const semanticArtifactContent =
          name === 'threeControlPlaneApiFailoverReport' && artifactPath.endsWith('/kubeadmHaBootstrapGuardResult.json')
            ? kubeadmHaBootstrapGuardResultArtifact(options.kubeadmHaBootstrapGuardResultOverrides)
            : name === 'externalPostgresHaRestoreReport' && artifactPath.endsWith('/onpremDependenciesCommissioningGuardResult.json')
              ? onpremDependenciesCommissioningGuardResultArtifact(options.onpremDependenciesCommissioningGuardResultOverrides)
              : name === 'strongSwanIpsecTargetPacketPathReport' && artifactPath.endsWith('/targetPacketPathBundleVerification.json')
            ? targetPacketPathBundleVerificationArtifact(options.targetPacketPathBundleVerificationOverrides)
            : name === 'vpnHa300UserFailoverSoakReport' && artifactPath.endsWith('/vpnHaTrafficAcceptanceGuardResult.json')
              ? vpnHaTrafficAcceptanceGuardResultArtifact(options.vpnHaTrafficAcceptanceGuardResultOverrides)
            : name === 'physicalNoBypassMatrixReport' && artifactPath.endsWith('/externalAccessContractGuardResult.json')
                ? externalAccessContractGuardResultArtifact(options.externalAccessContractGuardResultOverrides)
                : name === 'loadBalancerSourceIpAndSniReport' && artifactPath.endsWith('/externalAccessContractGuardResult.json')
                  ? externalAccessContractGuardResultArtifact(options.externalAccessContractGuardResultOverrides)
                : name === 'windowsClientInstallerEnrollmentReport' && artifactPath.endsWith('/windowsInstallerEnrollmentAcceptanceGuardResult.json')
                  ? windowsInstallerEnrollmentAcceptanceGuardResultArtifact(options.windowsInstallerEnrollmentAcceptanceGuardResultOverrides)
                  : name === 'idpMfaClaimAcceptanceReport' && artifactPath.endsWith('/productionIdentityPkiAcceptanceGuardResult.json')
                    ? productionIdentityPkiAcceptanceGuardResultArtifact(options.productionIdentityPkiAcceptanceGuardResultOverrides)
                    : name === 'adminJumpHostDevicePostureReport' && artifactPath.endsWith('/adminControlPlaneAcceptanceGuardResult.json')
                      ? adminControlPlaneAcceptanceGuardResultArtifact(options.adminControlPlaneAcceptanceGuardResultOverrides)
                      : name === 'brokerEdgeMtlsCrlRolloverReport' && artifactPath.endsWith('/brokerEdgeMtlsCrlAcceptanceGuardResult.json')
                        ? brokerEdgeMtlsCrlAcceptanceGuardResultArtifact(options.brokerEdgeMtlsCrlAcceptanceGuardResultOverrides)
                        : name === 'gatewayFleetLifecycleFailoverReport' && artifactPath.endsWith('/gatewayFleetLifecycleAcceptanceGuardResult.json')
                          ? gatewayFleetLifecycleAcceptanceGuardResultArtifact(options.gatewayFleetLifecycleAcceptanceGuardResultOverrides)
                          : name === 'linuxGatewayFirewallTargetHostReport' && artifactPath.endsWith('/linuxDataplaneCommissioningGuardResult.json')
                            ? linuxDataplaneCommissioningGuardResultArtifact(options.linuxDataplaneCommissioningGuardResultOverrides)
                            : name === 'windowsClientAppGuardDnsReport' && artifactPath.endsWith('/windowsClientAppGuardDnsAcceptanceGuardResult.json')
                              ? windowsClientAppGuardDnsAcceptanceGuardResultArtifact(options.windowsClientAppGuardDnsAcceptanceGuardResultOverrides)
                              : name === 'windowsClientHardwareBypassMatrixReport' && artifactPath.endsWith('/windowsClientBypassAcceptanceGuardResult.json')
                                ? windowsClientBypassAcceptanceGuardResultArtifact(options.windowsClientBypassAcceptanceGuardResultOverrides)
                                : name === 'windowsClientProductionPromotionReport' && artifactPath.endsWith('/windowsClientProductionPromotionGuardResult.json')
                                  ? windowsClientProductionPromotionGuardResultArtifact(options.windowsClientProductionPromotionGuardResultOverrides)
                                  : name === 'windowsClientSignedInstallerReport' && artifactPath.endsWith('/windowsClientReleaseAcceptanceGuardResult.json')
                                    ? windowsClientReleaseAcceptanceGuardResultArtifact(options.windowsClientReleaseAcceptanceGuardResultOverrides)
                                    : name === 'externalHaServicesAcceptanceReport' && artifactPath.endsWith('/externalHaServicesAcceptanceGuardResult.json')
                                      ? externalHaServicesAcceptanceGuardResultArtifact(options.externalHaServicesAcceptanceGuardResultOverrides)
                                      : name === 'backupRestoreDrillReport' && artifactPath.endsWith('/operationsResilienceAcceptanceGuardResult.json')
                                        ? operationsResilienceAcceptanceGuardResultArtifact(options.operationsResilienceAcceptanceGuardResultOverrides)
                                        : name === 'siemWormAuditExportReport' && artifactPath.endsWith('/operationsResilienceAcceptanceGuardResult.json')
                                          ? operationsResilienceAcceptanceGuardResultArtifact(options.operationsResilienceAcceptanceGuardResultOverrides)
                                          : name === 'securityAssuranceKeyCeremonyFailureDrillReport' && artifactPath.endsWith('/securityAssuranceAcceptanceGuardResult.json')
                                            ? securityAssuranceAcceptanceGuardResultArtifact(options.securityAssuranceAcceptanceGuardResultOverrides)
                                            : name === 'threatModelPenetrationTestReport' && artifactPath.endsWith('/securityAssuranceAcceptanceGuardResult.json')
                                              ? securityAssuranceAcceptanceGuardResultArtifact(options.securityAssuranceAcceptanceGuardResultOverrides)
                                              : name === 'offlineSupplyChainSignatureSbomReport' && artifactPath.endsWith('/offlineSupplyChainAcceptanceGuardResult.json')
                                                ? offlineSupplyChainAcceptanceGuardResultArtifact(options.offlineSupplyChainAcceptanceGuardResultOverrides)
              : `${JSON.stringify({ kind: 'secure-transmission.semantic-evidence-artifact.v1', result: 'pass', name, artifactPath }, null, 2)}\n`;
        semanticArtifactSha256[semanticArtifactName] = await writeArtifact(artifactRoot, artifactPath, semanticArtifactContent);
      } else if (typeof artifactPath === 'string') {
        semanticArtifactSha256[semanticArtifactName] = digest(`missing semantic artifact ${name} ${semanticArtifactName}`);
      }
    }
    const semanticLiveOverrides = {
      ...semanticOverrides,
      evidenceArtifacts: semanticArtifactPaths,
      evidenceArtifactSha256: {
        ...semanticArtifactSha256,
        ...(semanticOverrides.evidenceArtifactSha256 ?? {}),
      },
    };
    if (options.missingSemanticArtifactHash && name === 'strongSwanIpsecTargetPacketPathReport') {
      delete semanticLiveOverrides.evidenceArtifactSha256.tunnelOnlyPacketCapture;
    }
    if (options.mismatchedSemanticArtifactHash && name === 'windowsClientProductionPromotionReport') {
      semanticLiveOverrides.evidenceArtifactSha256.noPfxNoPasswordEvidence = '0'.repeat(64);
    }
    if (options.extraSemanticArtifactHash && name === 'windowsClientAppGuardDnsReport') {
      semanticLiveOverrides.evidenceArtifactSha256.staleRetainedEvidence = 'a'.repeat(64);
    }
    const artifactSha256 = await writeArtifact(
      artifactRoot,
      artifact,
      semanticLiveArtifact(name, dossier.site.siteId, semanticLiveOverrides),
    );
    const signatureSha256 = await writeArtifact(artifactRoot, detachedSignatureArtifact, `detached signature ${name}`);
    const report = {
      kind: 'secure-transmission.signature-verification-report.v1',
      result: 'pass',
      siteId: options.mismatchedSignatureReportSite && name === 'windowsClientProductionPromotionReport'
        ? 'site-other-999'
        : dossier.site.siteId,
      evidenceName: name,
      evidenceId: `signed-report-${name}`,
      artifact: options.mismatchedSignatureReportArtifactPath && name === 'windowsClientProductionPromotionReport'
        ? 'live/windowsClientProductionPromotionReport-other.json'
        : options.staticDemoReportedArtifactPath && name === 'windowsClientAppGuardDnsReport'
          ? 'test-evidence/windows-client-app-guard-dns-reported-artifact.json'
          : options.secretLikeReportedArtifactPath && name === 'windowsClientTpmWfpBypassReport'
            ? 'live/windows-client-private-key-client-bundle.pfx'
            : artifact,
      artifactSha256,
      signatureArtifact: detachedSignatureArtifact,
      signatureSha256,
      signedBy,
      keyId: options.unacceptedSignatureReportKeyId && name === 'windowsClientProductionPromotionReport'
        ? 'key-unaccepted-windows-client-production-promotion-report'
        : keyIdForPrincipal(signedBy),
      verificationTool: 'node-test-verifier',
      verifiedAtUtc: options.staleSignatureReport && name === 'windowsClientAppGuardDnsReport'
        ? staleSignatureReportAt
        : now,
    };
    await writeArtifact(artifactRoot, reportArtifact, `${JSON.stringify(report, null, 2)}\n`);
    evidence.id = report.evidenceId;
    evidence.artifact = artifact;
    evidence.sha256 = artifactSha256;
    evidence.signature = reportArtifact;
    evidence.signedBy = signedBy;
    if (options.invalidAcceptedAt && name === 'strongSwanIpsecTargetPacketPathReport') {
      evidence.acceptedAtUtc = 'not-a-date';
    } else if (options.futureAcceptedAt && name === 'linuxGatewayFirewallTargetHostReport') {
      evidence.acceptedAtUtc = futureAt;
    } else if (options.staleAcceptedAt && name === 'vpnHa300UserFailoverSoakReport') {
      evidence.acceptedAtUtc = staleEvidenceAt;
    } else {
      evidence.acceptedAtUtc = now;
    }
    evidence.result = 'pass';
    generation.reports[name] = { signatureArtifact: detachedSignatureArtifact, keyId: report.keyId };
  }

  if (options.missingLiveArtifact) {
    dossier.liveAcceptanceEvidenceRequired.vpnHa300UserFailoverSoakReport.artifact = 'live/missing-soak-report.json';
  }
  if (options.missingGenerationEntry) {
    delete generation.reports.windowsClientProductionPromotionReport;
  }
  if (options.mismatchedGenerationSignatureArtifact) {
    generation.reports.windowsClientProductionPromotionReport.signatureArtifact =
      'detached-signatures/windowsClientProductionPromotionReport-other.sig';
  }
  if (options.mismatchedGenerationKeyId) {
    generation.reports.windowsClientProductionPromotionReport.keyId =
      'key-windows-client-production-promotion-report-other';
  }
  if (options.staticDemoLiveArtifactName) {
    const evidence = dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport;
    evidence.artifact = 'test-evidence/windows-client-production-promotion-guard.json';
    evidence.sha256 = await writeArtifact(artifactRoot, evidence.artifact, 'bad static demo artifact');
  }
  if (options.duplicateLiveEvidenceId) {
    dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport.id =
      dossier.liveAcceptanceEvidenceRequired.windowsClientHardwareBypassMatrixReport.id;
  }
  if (options.duplicateSignatureReportPath) {
    dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport.signature =
      dossier.liveAcceptanceEvidenceRequired.windowsClientHardwareBypassMatrixReport.signature;
  }
  if (options.staticDemoSignatureReportPath) {
    const evidence = dossier.liveAcceptanceEvidenceRequired.windowsClientAppGuardDnsReport;
    const reportArtifact = 'test-evidence/windows-client-app-guard-dns-signature-report.json';
    const artifactSha256 = evidence.sha256;
    const detachedSignatureArtifact = 'detached-signatures/windowsClientAppGuardDnsReport.sig';
    const signatureSha256 = await writeArtifact(artifactRoot, detachedSignatureArtifact, 'detached signature replacement');
    await writeArtifact(
      artifactRoot,
      reportArtifact,
      `${JSON.stringify({
        kind: 'secure-transmission.signature-verification-report.v1',
        result: 'pass',
        siteId: dossier.site.siteId,
        evidenceName: 'windowsClientAppGuardDnsReport',
        evidenceId: evidence.id,
        artifact: evidence.artifact,
        artifactSha256,
        signatureArtifact: detachedSignatureArtifact,
        signatureSha256,
        signedBy: evidence.signedBy,
        keyId: keyIdForPrincipal(evidence.signedBy),
        verificationTool: 'node-test-verifier',
        verifiedAtUtc: now,
      }, null, 2)}\n`,
    );
    evidence.signature = reportArtifact;
  }
  if (options.staticDemoDetachedSignaturePath) {
    const evidence = dossier.liveAcceptanceEvidenceRequired.windowsClientTpmWfpBypassReport;
    const reportArtifact = evidence.signature;
    const reportPath = join(artifactRoot, ...reportArtifact.split('/'));
    const report = JSON.parse(await readFile(reportPath, 'utf8'));
    const detachedSignatureArtifact = 'local-proof-pack/windowsClientTpmWfpBypassReport.sig';
    const signatureSha256 = await writeArtifact(artifactRoot, detachedSignatureArtifact, 'static-looking detached signature');
    report.signatureArtifact = detachedSignatureArtifact;
    report.signatureSha256 = signatureSha256;
    await writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`);
  }
  if (options.deleteLiveAcceptanceEvidence) {
    delete dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport;
  }
  if (options.extraLiveAcceptanceEvidence) {
    dossier.liveAcceptanceEvidenceRequired.unapprovedLiveReport = {
      id: 'signed-report-unapprovedLiveReport',
      artifact: 'live/unapprovedLiveReport.json',
      sha256: digest('unapproved live report'),
      signature: 'signature-reports/unapprovedLiveReport.json',
      signedBy: principalForRole('securityOwner'),
      acceptedAtUtc: now,
      result: 'pass',
    };
  }
  if (options.deleteSignerPolicyLiveEvidenceMapping) {
    delete signerPolicy.liveEvidenceSignerRoles.windowsClientProductionPromotionReport;
  }
  if (options.extraSignerPolicyLiveEvidenceMapping) {
    signerPolicy.liveEvidenceSignerRoles.unapprovedLiveReport = ['securityOwner'];
  }

  const dossierPath = join(root, 'production-acceptance-dossier.site.json');
  const signerPolicyPath = join(root, 'production-dossier-signer-policy.site.json');
  const signaturePolicyPath = join(root, 'production-dossier-signature-report-policy.site.json');
  const generationManifestPath = join(root, 'production-dossier-signature-report-generation.site.json');
  await writeFile(dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  await writeFile(signerPolicyPath, `${JSON.stringify(signerPolicy, null, 2)}\n`);
  await writeFile(signaturePolicyPath, `${JSON.stringify(signaturePolicy, null, 2)}\n`);
  await writeFile(generationManifestPath, `${JSON.stringify(generation, null, 2)}\n`);
  return { artifactRoot, dossierPath, signerPolicyPath, signaturePolicyPath, generationManifestPath };
}

test('production dossier live-evidence readiness source-locks read-only checklist scope', () => {
  assert.match(sourceText, /secure-transmission\.production-dossier-live-evidence-readiness\.v1/u);
  assert.match(sourceText, /liveAcceptanceEvidenceRequired/u);
  assert.match(sourceText, /requiredLiveEvidence/u);
  assert.match(sourceText, /exactSharedLiveEvidenceContractCheck/u);
  assert.match(sourceText, /keys exactly match the shared production dossier contract/u);
  assert.match(sourceText, /signer policy live evidence mapping/u);
  assert.match(sourceText, /signature-verification-report\.v1/u);
  assert.match(sourceText, /signature verification report matches dossier site/u);
  assert.match(sourceText, /signature verification report keyId is accepted for signer/u);
  assert.match(sourceText, /signature verification report artifact path matches dossier/u);
  assert.match(sourceText, /signature verification report artifact path does not imply secret material/u);
  assert.match(sourceText, /signature verification report artifact path does not look static\/demo\/proof-pack\/test/u);
  assert.match(sourceText, /semanticLiveEvidenceRequirements/u);
  assert.match(sourceText, /addSemanticLiveEvidenceChecks/u);
  assert.match(sourceText, /semanticLiveEvidenceKind/u);
  assert.match(sourceText, /semantic live-evidence artifact has exact expected secure-transmission kind/u);
  assert.match(sourceText, /semantic live-evidence artifact records required production booleans/u);
  assert.match(sourceText, /semantic live-evidence artifact records required production thresholds/u);
  assert.match(sourceText, /requiredEvidenceArtifacts/u);
  assert.match(sourceText, /inspectSemanticEvidenceArtifactRefs/u);
  assert.match(sourceText, /semantic live-evidence artifact has evidenceArtifacts map/u);
  assert.match(sourceText, /semantic live-evidence artifact has evidenceArtifactSha256 map/u);
  assert.match(sourceText, /evidenceArtifacts keys exactly match required evidence artifacts/u);
  assert.match(sourceText, /unknownEvidenceArtifactNames/u);
  assert.match(sourceText, /missingRequiredEvidenceArtifactNames/u);
  assert.match(sourceText, /evidenceArtifactSha256 keys exactly match evidenceArtifacts keys/u);
  assert.match(sourceText, /unknownEvidenceArtifactSha256Names/u);
  assert.match(sourceText, /missingEvidenceArtifactSha256Names/u);
  assert.match(sourceText, /semantic evidence artifact \$\{evidenceArtifactName\} has SHA-256 binding/u);
  assert.match(sourceText, /semantic live-evidence artifact retained evidence artifact paths are unique/u);
  assert.match(sourceText, /is not the live report artifact itself/u);
  assert.match(sourceText, /semantic live-evidence artifact retains required evidence artifacts/u);
  assert.match(sourceText, /semantic evidence artifact \$\{evidenceArtifactName\}/u);
  assert.match(sourceText, /threeControlPlaneApiFailoverReport/u);
  assert.match(sourceText, /kubeadmHaBootstrapGuardPassed/u);
  assert.match(sourceText, /kubeadmHaBootstrapGuardResult/u);
  assert.match(sourceText, /kubeadm-ha-bootstrap-guard-result\.v1/u);
  assert.match(sourceText, /kubeadmHaBootstrapBoundaryChecks/u);
  assert.match(sourceText, /cluster template uses external API load-balancer endpoint/u);
  assert.match(sourceText, /worker join cannot create a control plane/u);
  assert.match(sourceText, /cluster validator verifies gateway\/firewall capacity after largest zone loss/u);
  assert.match(sourceText, /gateway\/firewall workers retain at least two nodes after the largest single-zone loss/u);
  assert.match(sourceText, /retains kubeadm HA bootstrap guard check/u);
  assert.match(sourceText, /proves kubeadm HA bootstrap topology/u);
  assert.match(sourceText, /externalPostgresHaRestoreReport/u);
  assert.match(sourceText, /onpremDependenciesCommissioningGuardPassed/u);
  assert.match(sourceText, /onpremDependenciesCommissioningGuardResult/u);
  assert.match(sourceText, /onprem-dependencies-commissioning-guard-result\.v1/u);
  assert.match(sourceText, /onpremDependenciesCommissioningBoundaryChecks/u);
  assert.match(sourceText, /PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO\/RTO/u);
  assert.match(sourceText, /CA\/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL/u);
  assert.match(sourceText, /IdP\/MFA evidence covers production IdP, token contract, MFA freshness/u);
  assert.match(sourceText, /network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints/u);
  assert.match(sourceText, /retains on-prem dependencies commissioning guard check/u);
  assert.match(sourceText, /proves on-prem dependencies commissioning guard summary/u);
  assert.match(sourceText, /idpMfaClaimAcceptanceReport/u);
  assert.match(sourceText, /productionIdentityPkiAcceptanceGuardPassed/u);
  assert.match(sourceText, /productionIdentityPkiAcceptanceGuardResult/u);
  assert.match(sourceText, /production-identity-pki-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves MFA admin\/user\/device access guard summary/u);
  assert.match(sourceText, /productionIdentityPkiBoundaryChecks/u);
  assert.match(sourceText, /identity\/MFA acceptance requires production IdP/u);
  assert.match(sourceText, /device certificate acceptance requires no-PFX CSR lifecycle/u);
  assert.match(sourceText, /certificate renewal requires RA-attested rotated CSR keys before CA issuance/u);
  assert.match(sourceText, /RA attestation binds device id, CSR SHA-256, and public-key SPKI SHA-256/u);
  assert.match(sourceText, /tunnel route requires current MFA and verified device certificate for tunnel assertions/u);
  assert.match(sourceText, /device tunnel credential mutation requires current MFA administrator evidence before audited write/u);
  assert.match(sourceText, /admin tunnel session termination requires current MFA administrator evidence before audited revocation/u);
  assert.match(sourceText, /retains production identity\/PKI guard check/u);
  assert.match(sourceText, /externalHaServicesAcceptanceReport/u);
  assert.match(sourceText, /externalHaServicesAcceptanceGuardPassed/u);
  assert.match(sourceText, /externalHaServicesAcceptanceGuardResult/u);
  assert.match(sourceText, /external-ha-services-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves external HA services guard summary/u);
  assert.match(sourceText, /externalHaServicesBoundaryChecks/u);
  assert.match(sourceText, /PostgreSQL external HA acceptance retains topology, TLS, failover/u);
  assert.match(sourceText, /identity\/PKI acceptance retains production IdP\/MFA, OIDC\/JWKS claim behavior/u);
  assert.match(sourceText, /DNS\/NTP acceptance retains authoritative and resolver failover/u);
  assert.match(sourceText, /Kubernetes\/network acceptance retains API\/etcd, CNI, load-balancer SNI\/client IP/u);
  assert.match(sourceText, /offline registry\/monitoring\/backup acceptance retains registry HA/u);
  assert.match(sourceText, /target matrix covers failure domains, normal\/failover\/disaster modes/u);
  assert.match(sourceText, /retains external HA services guard check/u);
  assert.match(sourceText, /backupRestoreDrillReport/u);
  assert.match(sourceText, /operationsResilienceAcceptanceGuardPassed/u);
  assert.match(sourceText, /operationsResilienceAcceptanceGuardResult/u);
  assert.match(sourceText, /operations-resilience-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves operations resilience guard summary/u);
  assert.match(sourceText, /operationsResilienceBoundaryChecks/u);
  assert.match(sourceText, /observability\/audit acceptance retains dashboard, alert, audit-chain, SIEM\/WORM/u);
  assert.match(sourceText, /backup\/restore acceptance retains PostgreSQL, isolated restore, etcd/u);
  assert.match(sourceText, /rollback\/break-glass acceptance retains offline bundle, Helm values, database restore/u);
  assert.match(sourceText, /support bundle script encrypts to age recipient, writes manifest, redacts sensitive headers\/fields/u);
  assert.match(sourceText, /retains operations resilience guard check/u);
  assert.match(sourceText, /securityAssuranceKeyCeremonyFailureDrillReport/u);
  assert.match(sourceText, /securityAssuranceAcceptanceGuardPassed/u);
  assert.match(sourceText, /securityAssuranceAcceptanceGuardResult/u);
  assert.match(sourceText, /security-assurance-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves security assurance guard summary/u);
  assert.match(sourceText, /securityAssuranceBoundaryChecks/u);
  assert.match(sourceText, /all assurance review requirements are retained/u);
  assert.match(sourceText, /all penetration-test requirements are retained/u);
  assert.match(sourceText, /all key-ceremony and secrets requirements are retained/u);
  assert.match(sourceText, /risk register requires owner, scope, compensating controls/u);
  assert.match(sourceText, /retains security assurance guard check/u);
  assert.match(sourceText, /offlineSupplyChainSignatureSbomReport/u);
  assert.match(sourceText, /offlineSupplyChainAcceptanceGuardPassed/u);
  assert.match(sourceText, /offlineSupplyChainAcceptanceGuardResult/u);
  assert.match(sourceText, /offline-supply-chain-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves offline supply-chain guard summary/u);
  assert.match(sourceText, /offlineSupplyChainBoundaryChecks/u);
  assert.match(sourceText, /workload image names exactly match the four project workloads/u);
  assert.match(sourceText, /offline verifier rejects sentinels, unsafe paths, duplicate\/missing required rows/u);
  assert.match(sourceText, /Dockerfile pins Node and NGINX base images by digest/u);
  assert.match(sourceText, /version pins forbid stable\/latest substitution/u);
  assert.match(sourceText, /retains offline supply-chain guard check/u);
  assert.match(sourceText, /siemWormAuditExportReport/u);
  assert.match(sourceText, /auditChainAnchored/u);
  assert.match(sourceText, /threatModelPenetrationTestReport/u);
  assert.match(sourceText, /penetrationRetestAccepted/u);
  assert.match(sourceText, /adminJumpHostDevicePostureReport/u);
  assert.match(sourceText, /adminControlPlaneAcceptanceGuardPassed/u);
  assert.match(sourceText, /adminControlPlaneAcceptanceGuardResult/u);
  assert.match(sourceText, /admin-control-plane-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves administrator device\/control-plane guard summary/u);
  assert.match(sourceText, /adminControlPlaneBoundaryChecks/u);
  assert.match(sourceText, /administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence/u);
  assert.match(sourceText, /contract records exact commissioned admin portal source CIDRs that are canonical, unique, and narrow/u);
  assert.match(sourceText, /contract records exact commissioned admin jump hosts and administrator devices/u);
  assert.match(sourceText, /NGINX portal server includes generated admin allow-list while broker remains separate mTLS SNI/u);
  assert.match(sourceText, /server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass/u);
  assert.match(sourceText, /no single admin-PC dependency/u);
  assert.match(sourceText, /retains admin control-plane guard check/u);
  assert.match(sourceText, /loadBalancerSourceIpAndSniReport/u);
  assert.match(sourceText, /loadBalancerSourceIpPreserved/u);
  assert.match(sourceText, /externalAccessContractGuardPassed/u);
  assert.match(sourceText, /brokerEdgeMtlsCrlRolloverReport/u);
  assert.match(sourceText, /brokerEdgeMtlsCrlAcceptanceGuardPassed/u);
  assert.match(sourceText, /brokerEdgeMtlsCrlAcceptanceGuardResult/u);
  assert.match(sourceText, /broker-edge-mtls-crl-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves broker edge mTLS\/CRL rollover guard summary/u);
  assert.match(sourceText, /brokerEdgeMtlsCrlBoundaryChecks/u);
  assert.match(sourceText, /SNI\/load-balancer acceptance requires dedicated broker SNI, L4 TLS pass-through, source IP preservation, SNI rejection, and two Ready replicas/u);
  assert.match(sourceText, /NGINX mTLS acceptance requires client CA\/CRL, broker-only verification, disabled session resumption, recomputed forwarded leaf, exact proxy CIDRs, and hostile-header rejection/u);
  assert.match(sourceText, /revocation rollout acceptance requires current\/no\/revoked\/expired certificate tests, CRL digest rollout, maxUnavailable=0, CRL freshness alerting, and fail-closed behavior/u);
  assert.match(sourceText, /tunnel broker routes require the verified mTLS peer thumbprint for assertions and gateway operations/u);
  assert.match(sourceText, /Helm web deployment rolls pods on client CRL digest and uses maxUnavailable zero with at least two replicas/u);
  assert.match(sourceText, /retains broker edge mTLS\/CRL guard check/u);
  assert.match(sourceText, /physicalNoBypassMatrixReport/u);
  assert.match(sourceText, /physicalNoBypassExternalAccessGuardPassed/u);
  assert.match(sourceText, /externalAccessContractGuardResult/u);
  assert.match(sourceText, /external-access-contract-guard-result\.v1/u);
  assert.match(sourceText, /proves no-bypass external-access guard summary/u);
  assert.match(sourceText, /externalAccessNoBypassBoundaryChecks/u);
  assert.match(sourceText, /portal\/broker load balancer uses L4 TLS pass-through/u);
  assert.match(sourceText, /shared UDP VIP is explicitly forbidden/u);
  assert.match(sourceText, /protected application VIPs route only behind gateway\/firewall/u);
  assert.match(sourceText, /direct access is denied from all non-tunnel and infrastructure network classes/u);
  assert.match(sourceText, /product charter requires protected applications only through tunnel\/firewall/u);
  assert.match(sourceText, /retains external-access no-bypass guard check/u);
  assert.match(sourceText, /windowsClientInstallerEnrollmentReport/u);
  assert.match(sourceText, /windowsInstallerEnrollmentAcceptanceGuardPassed/u);
  assert.match(sourceText, /windowsInstallerEnrollmentAcceptanceGuardResult/u);
  assert.match(sourceText, /windows-client-installer-enrollment-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves no-PFX TPM installer\/enrollment guard summary/u);
  assert.match(sourceText, /windowsClientInstallerEnrollmentBoundaryChecks/u);
  assert.match(sourceText, /installer trust-anchor requirements forbid PFX\/password bundles and require prompt-free public trust anchors/u);
  assert.match(sourceText, /TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key/u);
  assert.match(sourceText, /certificate lifecycle client sends only public CSR\/attestation material and accepts revocation only as HTTP 204/u);
  assert.match(sourceText, /Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested/u);
  assert.match(sourceText, /retains Windows installer\/enrollment guard check/u);
  assert.match(sourceText, /windowsClientAppGuardDnsReport/u);
  assert.match(sourceText, /windowsClientAppGuardDnsAcceptanceGuardPassed/u);
  assert.match(sourceText, /windowsClientAppGuardDnsAcceptanceGuardResult/u);
  assert.match(sourceText, /windows-client-app-guard-dns-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves Windows app-guard\/DNS guard summary/u);
  assert.match(sourceText, /windowsClientAppGuardDnsBoundaryChecks/u);
  assert.match(sourceText, /final executable inventory requires signed installer-maintained inventory/u);
  assert.match(sourceText, /WFP ALE application guard requires ALE_AUTH_CONNECT v4\/v6/u);
  assert.match(sourceText, /protected DNS transition requires exact signed bootstrap resolvers/u);
  assert.match(sourceText, /DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH\/DoT\/DoQ\/QUIC/u);
  assert.match(sourceText, /runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy/u);
  assert.match(sourceText, /retains Windows app-guard\/DNS guard check/u);
  assert.match(sourceText, /windowsClientHardwareBypassMatrixReport/u);
  assert.match(sourceText, /windowsClientBypassAcceptanceGuardPassed/u);
  assert.match(sourceText, /windowsClientBypassAcceptanceGuardResult/u);
  assert.match(sourceText, /windows-client-bypass-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves Windows hardware\/WFP bypass guard summary/u);
  assert.match(sourceText, /windowsClientBypassBoundaryChecks/u);
  assert.match(sourceText, /target matrix requires Windows builds, hardware models, TPM\/Secure Boot/u);
  assert.match(sourceText, /WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition/u);
  assert.match(sourceText, /identity, certificate, and tunnel matrix forbids PFX\/password enrollment/u);
  assert.match(sourceText, /installer and operations matrix requires signed package, executable inventory\/WFP parity/u);
  assert.match(sourceText, /status page keeps Windows target hardware bypass evidence as a production blocker/u);
  assert.match(sourceText, /retains Windows bypass guard check/u);
  assert.match(sourceText, /strongSwanIpsecTargetPacketPathReport/u);
  assert.match(sourceText, /packetPathEvidenceBundleVerified/u);
  assert.match(sourceText, /targetPacketPathBundleVerification/u);
  assert.match(sourceText, /target-packet-path-evidence-bundle-verification\.v1/u);
  assert.match(sourceText, /hash-binds the complete packet-path artifact set/u);
  assert.match(sourceText, /vpnHa300UserFailoverSoakReport/u);
  assert.match(sourceText, /vpnHaTrafficAcceptanceGuardPassed/u);
  assert.match(sourceText, /vpnHaTrafficAcceptanceGuardResult/u);
  assert.match(sourceText, /vpn-ha-traffic-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves 300-session N\+1 HA traffic guard summary/u);
  assert.match(sourceText, /vpnHaTrafficBoundaryChecks/u);
  assert.match(sourceText, /topology requires four gateway\/firewall workers across at least three failure domains/u);
  assert.match(sourceText, /topology requires 300 sessions before and after one gateway loss/u);
  assert.match(sourceText, /topology capacity math proves configured per-gateway session limits/u);
  assert.match(sourceText, /workload profile requires rekey, reconnect storm, policy removal, and revocation under load/u);
  assert.match(sourceText, /retained evidence exactly names load, traffic-profile, failover/u);
  assert.match(sourceText, /retains VPN HA traffic guard check/u);
  assert.match(sourceText, /gatewayFleetLifecycleFailoverReport/u);
  assert.match(sourceText, /gatewayFleetLifecycleAcceptanceGuardPassed/u);
  assert.match(sourceText, /gatewayFleetLifecycleAcceptanceGuardResult/u);
  assert.match(sourceText, /gateway-fleet-lifecycle-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves gateway fleet lifecycle HA guard summary/u);
  assert.match(sourceText, /gatewayFleetLifecycleBoundaryChecks/u);
  assert.match(sourceText, /fleet topology requires four gateway\/firewall workers, three failure domains/u);
  assert.match(sourceText, /admin lifecycle requires disabled-by-default gateways, activate\/drain\/disable/u);
  assert.match(sourceText, /readiness, lease, capacity, and ACK requirements have positive finite heartbeat\/lease bounds/u);
  assert.match(sourceText, /failover policy requires fresh gateway assertions, no arbitrary selection, token revocation/u);
  assert.match(sourceText, /retains gateway fleet lifecycle guard check/u);
  assert.match(sourceText, /linuxGatewayFirewallTargetHostReport/u);
  assert.match(sourceText, /linuxDataplaneCommissioningGuardPassed/u);
  assert.match(sourceText, /linuxDataplaneCommissioningGuardResult/u);
  assert.match(sourceText, /linux-dataplane-commissioning-guard-result\.v1/u);
  assert.match(sourceText, /proves Linux gateway\/firewall dataplane guard summary/u);
  assert.match(sourceText, /linuxDataplaneCommissioningBoundaryChecks/u);
  assert.match(sourceText, /target host is a dedicated node-resident gateway\/firewall worker/u);
  assert.match(sourceText, /contract requires fail-closed systemd ordering and gateway withdrawal evidence/u);
  assert.match(sourceText, /contract requires nftables default-drop, tuple, conntrack, expiry, replay, crash, and tamper evidence/u);
  assert.match(sourceText, /contract requires reviewed strongSwan\/IKEv2, XFRM, PQ\/rekey, CRL, broker-address, assertion, and revocation evidence/u);
  assert.match(sourceText, /contract requires HA, local-health withdrawal, and no-bypass evidence/u);
  assert.match(sourceText, /firewall operations require 300-tunnel N-1 workload and soak evidence/u);
  assert.match(sourceText, /retains Linux dataplane commissioning guard check/u);
  assert.match(sourceText, /windowsClientProductionPromotionReport/u);
  assert.match(sourceText, /noPfxNoPasswordProduction/u);
  assert.match(sourceText, /windowsClientProductionPromotionGuardPassed/u);
  assert.match(sourceText, /windowsClientProductionPromotionGuardResult/u);
  assert.match(sourceText, /windows-client-production-promotion-guard-result\.v1/u);
  assert.match(sourceText, /proves Windows client production-promotion guard summary/u);
  assert.match(sourceText, /windowsClientProductionPromotionBoundaryChecks/u);
  assert.match(sourceText, /no PFX\/password distribution/u);
  assert.match(sourceText, /negotiated IKE profile/u);
  assert.match(sourceText, /WFP, DNS, and no-bypass promotion requires early boot fail-closed/u);
  assert.match(sourceText, /retains Windows client production-promotion guard check/u);
  assert.match(sourceText, /windowsClientSignedInstallerReport/u);
  assert.match(sourceText, /windowsClientReleaseAcceptanceGuardPassed/u);
  assert.match(sourceText, /windowsClientReleaseAcceptanceGuardResult/u);
  assert.match(sourceText, /windows-client-release-acceptance-guard-result\.v1/u);
  assert.match(sourceText, /proves Windows signed-client release guard summary/u);
  assert.match(sourceText, /windowsClientReleaseBoundaryChecks/u);
  assert.match(sourceText, /package acceptance requires signed install\/update\/rollback\/repair\/uninstall and SBOM evidence/u);
  assert.match(sourceText, /identity acceptance forbids PFX\/password prompts and requires TPM\/RA/u);
  assert.match(sourceText, /network bypass acceptance requires WFP pre-readiness, early boot, ACL/u);
  assert.match(sourceText, /tunnel acceptance requires reviewed IKEv2\/IPsec, exact gateway binding/u);
  assert.match(sourceText, /strongSwan architecture keeps IKEv2\/IPsec and TPM-backed device key boundaries explicit/u);
  assert.match(sourceText, /retains Windows release guard check/u);
  assert.match(sourceText, /forbiddenSecretBundlePattern/u);
  assert.match(sourceText, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(sourceText, /\(\?!\[a-z0-9\]\)/u);
  assert.match(sourceText, /signatureArtifact/u);
  assert.match(sourceText, /generation manifest entry/u);
  assert.match(sourceText, /addGenerationManifestSignatureReportBindingChecks/u);
  assert.match(sourceText, /generation entry detached signature artifact matches signature verification report/u);
  assert.match(sourceText, /generation entry keyId matches signature verification report/u);
  assert.match(sourceText, /maximumEvidenceAgeDays/u);
  assert.match(sourceText, /maximumSignatureReportAgeDays/u);
  assert.match(sourceText, /maximumFutureSkewMs/u);
  assert.match(sourceText, /valid UTC timestamp/u);
  assert.match(sourceText, /is not in the future/u);
  assert.match(sourceText, /is within \$\{maximumAgeLabel\}/u);
  assert.match(sourceText, /production-stop-condition-coverage\.mjs/u);
  assert.match(sourceText, /productionStopConditionCoverage/u);
  assert.match(sourceText, /production-product-requirement-traceability\.mjs/u);
  assert.match(sourceText, /productionProductRequirementTraceability/u);
  assert.match(sourceText, /production stop condition \$\{item\.number\} live evidence is ready/u);
  assert.match(sourceText, /product requirement \$\{item\.id\} live evidence is ready/u);
  assert.match(sourceText, /signer-policy role mapping/u);
  assert.match(sourceText, /per-stop-condition live-evidence readiness/u);
  assert.match(sourceText, /per-product-requirement live-evidence readiness/u);
});

test('production dossier live-evidence readiness passes completed signed evidence', async () => {
  const inputs = await makeCompletedInputs();
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });
  assert.equal(result.kind, 'secure-transmission.production-dossier-live-evidence-readiness.v1');
  assert.equal(result.result, 'pass', result.failed_checks.map((check) => check.name).join('\n'));
  assert.equal(result.live_acceptance_evidence_count, 24);
  assert.equal(result.production_stop_conditions, 10);
  assert.equal(result.production_stop_conditions_ready, 10);
  assert.equal(result.production_stop_conditions_failed, 0);
  assert.equal(result.product_requirements, 8);
  assert.equal(result.product_requirements_ready, 8);
  assert.equal(result.product_requirements_failed, 0);
  const apiFailoverEvidence = result.live_acceptance_evidence.find((item) => item.name === 'threeControlPlaneApiFailoverReport');
  assert.equal(apiFailoverEvidence.semantic_report.kubeadmHaBootstrapGuardPassed, true);
  assert.equal(apiFailoverEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const postgresRestoreEvidence = result.live_acceptance_evidence.find((item) => item.name === 'externalPostgresHaRestoreReport');
  assert.equal(postgresRestoreEvidence.semantic_report.onpremDependenciesCommissioningGuardPassed, true);
  assert.equal(postgresRestoreEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const dcoEvidence = result.live_acceptance_evidence.find((item) => item.name === 'strongSwanIpsecTargetPacketPathReport');
  assert.equal(dcoEvidence.semantic_report.xfrmReady, true);
  assert.equal(dcoEvidence.semantic_report.packetPathEvidenceBundleVerified, true);
  assert.equal(dcoEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const haEvidence = result.live_acceptance_evidence.find((item) => item.name === 'vpnHa300UserFailoverSoakReport');
  assert.equal(haEvidence.semantic_report.concurrentUsers, 300);
  assert.equal(haEvidence.semantic_report.vpnHaTrafficAcceptanceGuardPassed, true);
  assert.equal(haEvidence.semantic_report.evidenceArtifactRecords.length, 5);
  const gatewayFleetEvidence = result.live_acceptance_evidence.find((item) => item.name === 'gatewayFleetLifecycleFailoverReport');
  assert.equal(gatewayFleetEvidence.semantic_report.gatewayFleetLifecycleAcceptanceGuardPassed, true);
  assert.equal(gatewayFleetEvidence.semantic_report.survivingSessionsAfterGatewayLoss, 300);
  assert.equal(gatewayFleetEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const noBypassEvidence = result.live_acceptance_evidence.find((item) => item.name === 'physicalNoBypassMatrixReport');
  assert.equal(noBypassEvidence.semantic_report.physicalNoBypassExternalAccessGuardPassed, true);
  assert.equal(noBypassEvidence.semantic_report.evidenceArtifactRecords.length, 3);
  const idpMfaEvidence = result.live_acceptance_evidence.find((item) => item.name === 'idpMfaClaimAcceptanceReport');
  assert.equal(idpMfaEvidence.semantic_report.productionIdentityPkiAcceptanceGuardPassed, true);
  assert.equal(idpMfaEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const externalHaEvidence = result.live_acceptance_evidence.find((item) => item.name === 'externalHaServicesAcceptanceReport');
  assert.equal(externalHaEvidence.semantic_report.externalHaServicesAcceptanceGuardPassed, true);
  assert.equal(externalHaEvidence.semantic_report.evidenceArtifactRecords.length, 6);
  const backupRestoreEvidence = result.live_acceptance_evidence.find((item) => item.name === 'backupRestoreDrillReport');
  assert.equal(backupRestoreEvidence.semantic_report.operationsResilienceAcceptanceGuardPassed, true);
  assert.equal(backupRestoreEvidence.semantic_report.evidenceArtifactRecords.length, 6);
  const securityAssuranceEvidence = result.live_acceptance_evidence.find((item) => item.name === 'securityAssuranceKeyCeremonyFailureDrillReport');
  assert.equal(securityAssuranceEvidence.semantic_report.securityAssuranceAcceptanceGuardPassed, true);
  assert.equal(securityAssuranceEvidence.semantic_report.evidenceArtifactRecords.length, 6);
  const offlineSupplyChainEvidence = result.live_acceptance_evidence.find((item) => item.name === 'offlineSupplyChainSignatureSbomReport');
  assert.equal(offlineSupplyChainEvidence.semantic_report.offlineSupplyChainAcceptanceGuardPassed, true);
  assert.equal(offlineSupplyChainEvidence.semantic_report.evidenceArtifactRecords.length, 5);
  const adminPostureEvidence = result.live_acceptance_evidence.find((item) => item.name === 'adminJumpHostDevicePostureReport');
  assert.equal(adminPostureEvidence.semantic_report.adminControlPlaneAcceptanceGuardPassed, true);
  assert.equal(adminPostureEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const brokerEdgeEvidence = result.live_acceptance_evidence.find((item) => item.name === 'brokerEdgeMtlsCrlRolloverReport');
  assert.equal(brokerEdgeEvidence.semantic_report.brokerEdgeMtlsCrlAcceptanceGuardPassed, true);
  assert.equal(brokerEdgeEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const loadBalancerEvidence = result.live_acceptance_evidence.find((item) => item.name === 'loadBalancerSourceIpAndSniReport');
  assert.equal(loadBalancerEvidence.semantic_report.externalAccessContractGuardPassed, true);
  assert.equal(loadBalancerEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const linuxGatewayEvidence = result.live_acceptance_evidence.find((item) => item.name === 'linuxGatewayFirewallTargetHostReport');
  assert.equal(linuxGatewayEvidence.semantic_report.linuxDataplaneCommissioningGuardPassed, true);
  assert.equal(linuxGatewayEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const installerEnrollmentEvidence = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientInstallerEnrollmentReport');
  assert.equal(installerEnrollmentEvidence.semantic_report.windowsInstallerEnrollmentAcceptanceGuardPassed, true);
  assert.equal(installerEnrollmentEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const appGuardDnsEvidence = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientAppGuardDnsReport');
  assert.equal(appGuardDnsEvidence.semantic_report.windowsClientAppGuardDnsAcceptanceGuardPassed, true);
  assert.equal(appGuardDnsEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const hardwareBypassEvidence = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientHardwareBypassMatrixReport');
  assert.equal(hardwareBypassEvidence.semantic_report.windowsClientBypassAcceptanceGuardPassed, true);
  assert.equal(hardwareBypassEvidence.semantic_report.evidenceArtifactRecords.length, 5);
  const productionPromotionEvidence = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientProductionPromotionReport');
  assert.equal(productionPromotionEvidence.semantic_report.windowsClientProductionPromotionGuardPassed, true);
  assert.equal(productionPromotionEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const signedInstallerEvidence = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientSignedInstallerReport');
  assert.equal(signedInstallerEvidence.semantic_report.windowsClientReleaseAcceptanceGuardPassed, true);
  assert.equal(signedInstallerEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const siemEvidence = result.live_acceptance_evidence.find((item) => item.name === 'siemWormAuditExportReport');
  assert.equal(siemEvidence.semantic_report.operationsResilienceAcceptanceGuardPassed, true);
  assert.equal(siemEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  const threatModelEvidence = result.live_acceptance_evidence.find((item) => item.name === 'threatModelPenetrationTestReport');
  assert.equal(threatModelEvidence.semantic_report.securityAssuranceAcceptanceGuardPassed, true);
  assert.equal(threatModelEvidence.semantic_report.evidenceArtifactRecords.length, 4);
  assert.equal(result.production_stop_condition_live_evidence_coverage.length, 10);
  assert.equal(result.product_requirement_live_evidence_readiness.length, 8);
  assert.equal(result.production_stop_condition_live_evidence_coverage[5].number, 6);
  assert.equal(result.production_stop_condition_live_evidence_coverage[5].result, 'pass');
  assert.ok(result.production_stop_condition_live_evidence_coverage[5].live_evidence.includes('vpnHa300UserFailoverSoakReport'));
  const highAvailabilityRequirement = result.product_requirement_live_evidence_readiness.find((item) => item.id === 'high-availability-300-users');
  assert.equal(highAvailabilityRequirement.result, 'pass');
  assert.ok(highAvailabilityRequirement.live_evidence.includes('vpnHa300UserFailoverSoakReport'));
  assert.equal(result.failed_check_count, 0);

  const outputPath = join(dirname(inputs.dossierPath), 'readiness.json');
  await writeReadiness(outputPath, result);
  const written = JSON.parse(await readFile(outputPath, 'utf8'));
  assert.equal(written.result, 'pass');
});

test('production dossier live-evidence readiness rejects weak semantic live report content', async () => {
  const inputs = await makeCompletedInputs({
    weakSemanticArtifacts: {
      threeControlPlaneApiFailoverReport: {
        kubeadmHaBootstrapGuardPassed: false,
      },
      externalPostgresHaRestoreReport: {
        onpremDependenciesCommissioningGuardPassed: false,
      },
      strongSwanIpsecTargetPacketPathReport: {
        xfrmReady: false,
        protectedTrafficObservedOnlyThroughTunnel: false,
        packetPathEvidenceBundleVerified: false,
      },
      vpnHa300UserFailoverSoakReport: {
        vpnHaTrafficAcceptanceGuardPassed: false,
        concurrentUsers: 199,
        survivingUsersAfterOneGatewayLoss: 199,
        soakHours: 4,
      },
      gatewayFleetLifecycleFailoverReport: {
        gatewayFleetLifecycleAcceptanceGuardPassed: false,
        gatewayFirewallWorkers: 3,
        failureDomains: 2,
        survivingSessionsAfterGatewayLoss: 199,
      },
      linuxGatewayFirewallTargetHostReport: {
        linuxDataplaneCommissioningGuardPassed: false,
      },
      physicalNoBypassMatrixReport: {
        physicalNoBypassExternalAccessGuardPassed: false,
      },
      idpMfaClaimAcceptanceReport: {
        productionIdentityPkiAcceptanceGuardPassed: false,
      },
      externalHaServicesAcceptanceReport: {
        externalHaServicesAcceptanceGuardPassed: false,
      },
      backupRestoreDrillReport: {
        operationsResilienceAcceptanceGuardPassed: false,
      },
      securityAssuranceKeyCeremonyFailureDrillReport: {
        securityAssuranceAcceptanceGuardPassed: false,
      },
      offlineSupplyChainSignatureSbomReport: {
        offlineSupplyChainAcceptanceGuardPassed: false,
      },
      siemWormAuditExportReport: {
        operationsResilienceAcceptanceGuardPassed: false,
      },
      threatModelPenetrationTestReport: {
        securityAssuranceAcceptanceGuardPassed: false,
      },
      adminJumpHostDevicePostureReport: {
        adminControlPlaneAcceptanceGuardPassed: false,
      },
      loadBalancerSourceIpAndSniReport: {
        externalAccessContractGuardPassed: false,
      },
      brokerEdgeMtlsCrlRolloverReport: {
        brokerEdgeMtlsCrlAcceptanceGuardPassed: false,
      },
      windowsClientInstallerEnrollmentReport: {
        windowsInstallerEnrollmentAcceptanceGuardPassed: false,
      },
      windowsClientAppGuardDnsReport: {
        windowsClientAppGuardDnsAcceptanceGuardPassed: false,
      },
      windowsClientHardwareBypassMatrixReport: {
        windowsClientBypassAcceptanceGuardPassed: false,
      },
      windowsClientProductionPromotionReport: {
        windowsClientProductionPromotionGuardPassed: false,
      },
      windowsClientSignedInstallerReport: {
        windowsClientReleaseAcceptanceGuardPassed: false,
      },
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'strongSwanIpsecTargetPacketPathReport semantic live-evidence artifact records required production booleans',
    ),
  );
  assert.ok(
    names.includes(
      'vpnHa300UserFailoverSoakReport semantic live-evidence artifact records required production thresholds',
    ),
  );
  const apiFailoverRecord = result.live_acceptance_evidence.find((item) => item.name === 'threeControlPlaneApiFailoverReport');
  assert.equal(apiFailoverRecord.result, 'fail');
  assert.ok(
    apiFailoverRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('kubeadmHaBootstrapGuardPassed'),
    ),
  );
  const postgresRestoreRecord = result.live_acceptance_evidence.find((item) => item.name === 'externalPostgresHaRestoreReport');
  assert.equal(postgresRestoreRecord.result, 'fail');
  assert.ok(
    postgresRestoreRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('onpremDependenciesCommissioningGuardPassed'),
    ),
  );
  assert.ok(names.includes('production stop condition 6 live evidence is ready'));
  assert.ok(names.includes('product requirement high-availability-300-users live evidence is ready'));
  const dcoRecord = result.live_acceptance_evidence.find((item) => item.name === 'strongSwanIpsecTargetPacketPathReport');
  assert.equal(dcoRecord.result, 'fail');
  assert.ok(
    dcoRecord.checks.some((item) => item.details?.failedTrueFields?.includes('packetPathEvidenceBundleVerified')),
  );
  const haRecord = result.live_acceptance_evidence.find((item) => item.name === 'vpnHa300UserFailoverSoakReport');
  assert.equal(haRecord.result, 'fail');
  assert.ok(
    haRecord.checks.some((item) => item.details?.failedTrueFields?.includes('vpnHaTrafficAcceptanceGuardPassed')),
  );
  const gatewayFleetRecord = result.live_acceptance_evidence.find((item) => item.name === 'gatewayFleetLifecycleFailoverReport');
  assert.equal(gatewayFleetRecord.result, 'fail');
  assert.ok(
    gatewayFleetRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('gatewayFleetLifecycleAcceptanceGuardPassed'),
    ),
  );
  assert.ok(
    gatewayFleetRecord.checks.some((item) =>
      item.details?.failedMinimumNumbers?.some((detail) => detail.field === 'survivingSessionsAfterGatewayLoss'),
    ),
  );
  const noBypassRecord = result.live_acceptance_evidence.find((item) => item.name === 'physicalNoBypassMatrixReport');
  assert.equal(noBypassRecord.result, 'fail');
  assert.ok(
    noBypassRecord.checks.some((item) => item.details?.failedTrueFields?.includes('physicalNoBypassExternalAccessGuardPassed')),
  );
  const installerEnrollmentRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientInstallerEnrollmentReport');
  assert.equal(installerEnrollmentRecord.result, 'fail');
  assert.ok(
    installerEnrollmentRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('windowsInstallerEnrollmentAcceptanceGuardPassed'),
    ),
  );
  const idpMfaRecord = result.live_acceptance_evidence.find((item) => item.name === 'idpMfaClaimAcceptanceReport');
  assert.equal(idpMfaRecord.result, 'fail');
  assert.ok(
    idpMfaRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('productionIdentityPkiAcceptanceGuardPassed'),
    ),
  );
  const externalHaRecord = result.live_acceptance_evidence.find((item) => item.name === 'externalHaServicesAcceptanceReport');
  assert.equal(externalHaRecord.result, 'fail');
  assert.ok(
    externalHaRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('externalHaServicesAcceptanceGuardPassed'),
    ),
  );
  const backupRestoreRecord = result.live_acceptance_evidence.find((item) => item.name === 'backupRestoreDrillReport');
  assert.equal(backupRestoreRecord.result, 'fail');
  assert.ok(
    backupRestoreRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('operationsResilienceAcceptanceGuardPassed'),
    ),
  );
  const securityAssuranceRecord = result.live_acceptance_evidence.find((item) => item.name === 'securityAssuranceKeyCeremonyFailureDrillReport');
  assert.equal(securityAssuranceRecord.result, 'fail');
  assert.ok(
    securityAssuranceRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('securityAssuranceAcceptanceGuardPassed'),
    ),
  );
  const offlineSupplyChainRecord = result.live_acceptance_evidence.find((item) => item.name === 'offlineSupplyChainSignatureSbomReport');
  assert.equal(offlineSupplyChainRecord.result, 'fail');
  assert.ok(
    offlineSupplyChainRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('offlineSupplyChainAcceptanceGuardPassed'),
    ),
  );
  const siemRecord = result.live_acceptance_evidence.find((item) => item.name === 'siemWormAuditExportReport');
  assert.equal(siemRecord.result, 'fail');
  assert.ok(
    siemRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('operationsResilienceAcceptanceGuardPassed'),
    ),
  );
  const threatModelRecord = result.live_acceptance_evidence.find((item) => item.name === 'threatModelPenetrationTestReport');
  assert.equal(threatModelRecord.result, 'fail');
  assert.ok(
    threatModelRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('securityAssuranceAcceptanceGuardPassed'),
    ),
  );
  const adminPostureRecord = result.live_acceptance_evidence.find((item) => item.name === 'adminJumpHostDevicePostureReport');
  assert.equal(adminPostureRecord.result, 'fail');
  assert.ok(
    adminPostureRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('adminControlPlaneAcceptanceGuardPassed'),
    ),
  );
  const brokerEdgeRecord = result.live_acceptance_evidence.find((item) => item.name === 'brokerEdgeMtlsCrlRolloverReport');
  assert.equal(brokerEdgeRecord.result, 'fail');
  assert.ok(
    brokerEdgeRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('brokerEdgeMtlsCrlAcceptanceGuardPassed'),
    ),
  );
  const loadBalancerRecord = result.live_acceptance_evidence.find((item) => item.name === 'loadBalancerSourceIpAndSniReport');
  assert.equal(loadBalancerRecord.result, 'fail');
  assert.ok(
    loadBalancerRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('externalAccessContractGuardPassed'),
    ),
  );
  const appGuardDnsRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientAppGuardDnsReport');
  assert.equal(appGuardDnsRecord.result, 'fail');
  assert.ok(
    appGuardDnsRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('windowsClientAppGuardDnsAcceptanceGuardPassed'),
    ),
  );
  const hardwareBypassRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientHardwareBypassMatrixReport');
  assert.equal(hardwareBypassRecord.result, 'fail');
  assert.ok(
    hardwareBypassRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('windowsClientBypassAcceptanceGuardPassed'),
    ),
  );
  const productionPromotionRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientProductionPromotionReport');
  assert.equal(productionPromotionRecord.result, 'fail');
  assert.ok(
    productionPromotionRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('windowsClientProductionPromotionGuardPassed'),
    ),
  );
  const signedInstallerRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientSignedInstallerReport');
  assert.equal(signedInstallerRecord.result, 'fail');
  assert.ok(
    signedInstallerRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('windowsClientReleaseAcceptanceGuardPassed'),
    ),
  );
  const linuxGatewayRecord = result.live_acceptance_evidence.find((item) => item.name === 'linuxGatewayFirewallTargetHostReport');
  assert.equal(linuxGatewayRecord.result, 'fail');
  assert.ok(
    linuxGatewayRecord.checks.some((item) =>
      item.details?.failedTrueFields?.includes('linuxDataplaneCommissioningGuardPassed'),
    ),
  );
});

test('production dossier live-evidence readiness rejects forged semantic live report kind', async () => {
  const inputs = await makeCompletedInputs({
    weakSemanticArtifacts: {
      strongSwanIpsecTargetPacketPathReport: {
        kind: 'secure-transmission.windows-client-production-promotion-report.v1',
      },
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'strongSwanIpsecTargetPacketPathReport semantic live-evidence artifact has exact expected secure-transmission kind',
    ),
  );
  const dcoRecord = result.live_acceptance_evidence.find((item) => item.name === 'strongSwanIpsecTargetPacketPathReport');
  assert.equal(dcoRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed kubeadm HA bootstrap guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    kubeadmHaBootstrapGuardResultOverrides: {
      result: 'fail',
      layout_counts: {
        control_planes: 2,
        control_workers: 3,
        gateway_workers: 3,
      },
      observed_zone_counts: {
        gateway_workers: {
          zone_a: 2,
          zone_b: 1,
        },
      },
      checks: [
        {
          name: 'kubeadm HA bootstrap guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'threeControlPlaneApiFailoverReport semantic evidence artifact kubeadmHaBootstrapGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'threeControlPlaneApiFailoverReport semantic evidence artifact kubeadmHaBootstrapGuardResult records all kubeadm HA bootstrap guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'threeControlPlaneApiFailoverReport semantic evidence artifact kubeadmHaBootstrapGuardResult proves kubeadm HA bootstrap topology',
    ),
  );
  const apiFailoverRecord = result.live_acceptance_evidence.find((item) => item.name === 'threeControlPlaneApiFailoverReport');
  assert.equal(apiFailoverRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects kubeadm HA bootstrap guards without named topology checks', async () => {
  const inputs = await makeCompletedInputs({
    kubeadmHaBootstrapGuardResultOverrides: {
      checks: [
        {
          name: 'legacy aggregate kubeadm HA bootstrap fixture',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  for (const requiredName of [
    'cluster template uses external API load-balancer endpoint',
    'worker join cannot create a control plane',
    'gateway/firewall workers retain at least two nodes after the largest single-zone loss',
  ]) {
    const expected = `threeControlPlaneApiFailoverReport semantic evidence artifact kubeadmHaBootstrapGuardResult retains kubeadm HA bootstrap guard check: ${requiredName}`;
    assert.ok(names.includes(expected), `missing failed check ${expected}`);
  }
  assert.ok(
    result.failed_checks.some(
      (check) =>
        check.name.includes('retains kubeadm HA bootstrap guard check: cluster template uses external API load-balancer endpoint') &&
        check.details?.matchingChecks === 0,
    ),
  );
  const apiFailoverRecord = result.live_acceptance_evidence.find((item) => item.name === 'threeControlPlaneApiFailoverReport');
  assert.equal(apiFailoverRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed on-prem dependencies commissioning guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    onpremDependenciesCommissioningGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        site_prerequisites: 7,
        postgres_ha_evidence_requirements: 6,
        ca_revocation_evidence_requirements: 6,
        idp_mfa_evidence_requirements: 6,
        dns_ntp_evidence_requirements: 6,
        offline_registry_evidence_requirements: 5,
        monitoring_audit_evidence_requirements: 5,
        network_no_bypass_evidence_requirements: 6,
        retained_evidence_artifacts: 10,
        unique_retained_evidence_artifacts: 9,
        forbidden_secret_material_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'on-prem dependencies commissioning guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'externalPostgresHaRestoreReport semantic evidence artifact onpremDependenciesCommissioningGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'externalPostgresHaRestoreReport semantic evidence artifact onpremDependenciesCommissioningGuardResult records all on-prem dependencies commissioning guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'externalPostgresHaRestoreReport semantic evidence artifact onpremDependenciesCommissioningGuardResult proves on-prem dependencies commissioning guard summary',
    ),
  );
  const postgresRestoreRecord = result.live_acceptance_evidence.find((item) => item.name === 'externalPostgresHaRestoreReport');
  assert.equal(postgresRestoreRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects on-prem dependency guards without named prerequisite checks', async () => {
  const inputs = await makeCompletedInputs({
    onpremDependenciesCommissioningGuardResultOverrides: {
      checks: [
        {
          name: 'legacy aggregate on-prem dependency fixture',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  for (const requiredName of [
    'PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO/RTO',
    'IdP/MFA evidence covers production IdP, token contract, MFA freshness, admin MFA, mappings, fail-closed, and break-glass',
    'network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints, VIP/backend denies, ACLs, and CNI default deny',
  ]) {
    const expected = `externalPostgresHaRestoreReport semantic evidence artifact onpremDependenciesCommissioningGuardResult retains on-prem dependencies commissioning guard check: ${requiredName}`;
    assert.ok(names.includes(expected), `missing failed check ${expected}`);
  }
  assert.ok(
    result.failed_checks.some(
      (check) =>
        check.name.includes('retains on-prem dependencies commissioning guard check: PostgreSQL HA evidence covers TLS') &&
        check.details?.matchingChecks === 0,
    ),
  );
  const postgresRestoreRecord = result.live_acceptance_evidence.find((item) => item.name === 'externalPostgresHaRestoreReport');
  assert.equal(postgresRestoreRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed external HA services guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    externalHaServicesAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        postgres_requirements: 7,
        identity_pki_requirements: 7,
        dns_ntp_requirements: 5,
        kubernetes_network_requirements: 7,
        registry_monitoring_backup_requirements: 7,
        target_matrix_requirements: 4,
        retained_evidence_artifacts: 14,
        unique_retained_evidence_artifacts: 13,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'external HA services guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'externalHaServicesAcceptanceReport semantic evidence artifact externalHaServicesAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'externalHaServicesAcceptanceReport semantic evidence artifact externalHaServicesAcceptanceGuardResult records all external HA services guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'externalHaServicesAcceptanceReport semantic evidence artifact externalHaServicesAcceptanceGuardResult proves external HA services guard summary',
    ),
  );
  const externalHaRecord = result.live_acceptance_evidence.find((item) => item.name === 'externalHaServicesAcceptanceReport');
  assert.equal(externalHaRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects external HA services guards without named HA checks', async () => {
  const inputs = await makeCompletedInputs({
    externalHaServicesAcceptanceGuardResultOverrides: {
      checks: externalHaServicesAcceptanceChecks.map((check, index) =>
        index === 0
          ? {
              name: 'forged aggregate external HA services check with preserved counters',
              passed: true,
            }
          : check,
      ),
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  const expected =
    'externalHaServicesAcceptanceReport semantic evidence artifact externalHaServicesAcceptanceGuardResult retains external HA services guard check: contract has expected kind';
  assert.ok(names.includes(expected), `missing failed check ${expected}`);
  assert.ok(
    result.failed_checks.some(
      (check) =>
        check.name === expected &&
        check.details?.matchingChecks === 0,
    ),
  );
  const externalHaRecord = result.live_acceptance_evidence.find((item) => item.name === 'externalHaServicesAcceptanceReport');
  assert.equal(externalHaRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed operations resilience guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    operationsResilienceAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        observability_audit_requirements: 7,
        backup_restore_requirements: 7,
        rollback_break_glass_requirements: 7,
        support_incident_requirements: 5,
        retained_evidence_artifacts: 11,
        unique_retained_evidence_artifacts: 10,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'operations resilience guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'backupRestoreDrillReport semantic evidence artifact operationsResilienceAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'backupRestoreDrillReport semantic evidence artifact operationsResilienceAcceptanceGuardResult records all operations resilience guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'backupRestoreDrillReport semantic evidence artifact operationsResilienceAcceptanceGuardResult proves operations resilience guard summary',
    ),
  );
  const backupRestoreRecord = result.live_acceptance_evidence.find((item) => item.name === 'backupRestoreDrillReport');
  assert.equal(backupRestoreRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects operations resilience guards without named recovery checks', async () => {
  const inputs = await makeCompletedInputs({
    operationsResilienceAcceptanceGuardResultOverrides: {
      checks: operationsResilienceAcceptanceChecks.map((check, index) =>
        index === 0
          ? {
              name: 'forged aggregate operations resilience check with preserved counters',
              passed: true,
            }
          : check,
      ),
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  const expected =
    'backupRestoreDrillReport semantic evidence artifact operationsResilienceAcceptanceGuardResult retains operations resilience guard check: contract has expected kind';
  assert.ok(names.includes(expected), `missing failed check ${expected}`);
  assert.ok(
    result.failed_checks.some(
      (check) =>
        check.name === expected &&
        check.details?.matchingChecks === 0,
    ),
  );
  const backupRestoreRecord = result.live_acceptance_evidence.find((item) => item.name === 'backupRestoreDrillReport');
  assert.equal(backupRestoreRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed security assurance guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    securityAssuranceAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        assurance_review_requirements: 7,
        penetration_testing_requirements: 6,
        key_ceremony_secret_requirements: 6,
        failure_rollback_drill_requirements: 7,
        risk_customer_acceptance_requirements: 5,
        retained_evidence_artifacts: 20,
        unique_retained_evidence_artifacts: 19,
        forbidden_secret_material_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'security assurance guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'securityAssuranceKeyCeremonyFailureDrillReport semantic evidence artifact securityAssuranceAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'securityAssuranceKeyCeremonyFailureDrillReport semantic evidence artifact securityAssuranceAcceptanceGuardResult records all security assurance guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'securityAssuranceKeyCeremonyFailureDrillReport semantic evidence artifact securityAssuranceAcceptanceGuardResult proves security assurance guard summary',
    ),
  );
  const securityAssuranceRecord = result.live_acceptance_evidence.find((item) => item.name === 'securityAssuranceKeyCeremonyFailureDrillReport');
  assert.equal(securityAssuranceRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects security assurance guards without named assurance checks', async () => {
  const inputs = await makeCompletedInputs({
    securityAssuranceAcceptanceGuardResultOverrides: {
      checks: securityAssuranceAcceptanceChecks.map((check, index) =>
        index === 0
          ? {
              name: 'forged aggregate security assurance check with preserved counters',
              passed: true,
            }
          : check,
      ),
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  const expected =
    'securityAssuranceKeyCeremonyFailureDrillReport semantic evidence artifact securityAssuranceAcceptanceGuardResult retains security assurance guard check: contract has expected kind';
  assert.ok(names.includes(expected), `missing failed check ${expected}`);
  assert.ok(
    result.failed_checks.some(
      (check) =>
        check.name === expected &&
        check.details?.matchingChecks === 0,
    ),
  );
  const securityAssuranceRecord = result.live_acceptance_evidence.find((item) => item.name === 'securityAssuranceKeyCeremonyFailureDrillReport');
  assert.equal(securityAssuranceRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed offline supply-chain guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    offlineSupplyChainAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        workload_images: 3,
        offline_bundle_evidence_requirements: 11,
        signature_sbom_provenance_requirements: 9,
        node_runtime_baseline_requirements: 7,
        install_runtime_evidence_requirements: 7,
        retained_evidence_artifacts: 16,
        unique_retained_evidence_artifacts: 15,
        forbidden_secret_material_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'offline supply-chain guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'offlineSupplyChainSignatureSbomReport semantic evidence artifact offlineSupplyChainAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'offlineSupplyChainSignatureSbomReport semantic evidence artifact offlineSupplyChainAcceptanceGuardResult records all offline supply-chain guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'offlineSupplyChainSignatureSbomReport semantic evidence artifact offlineSupplyChainAcceptanceGuardResult proves offline supply-chain guard summary',
    ),
  );
  const offlineSupplyChainRecord = result.live_acceptance_evidence.find((item) => item.name === 'offlineSupplyChainSignatureSbomReport');
  assert.equal(offlineSupplyChainRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects offline supply-chain guards without named artifact-integrity checks', async () => {
  const inputs = await makeCompletedInputs({
    offlineSupplyChainAcceptanceGuardResultOverrides: {
      checks: offlineSupplyChainAcceptanceChecks.map((check, index) =>
        index === 0
          ? {
              name: 'forged aggregate offline supply-chain check with preserved counters',
              passed: true,
            }
          : check,
      ),
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  const expected =
    'offlineSupplyChainSignatureSbomReport semantic evidence artifact offlineSupplyChainAcceptanceGuardResult retains offline supply-chain guard check: checked file keys exactly match the offline supply-chain source contract';
  assert.ok(names.includes(expected), `missing failed check ${expected}`);
  assert.ok(
    result.failed_checks.some(
      (check) =>
        check.name === expected &&
        check.details?.matchingChecks === 0,
    ),
  );
  const offlineSupplyChainRecord = result.live_acceptance_evidence.find((item) => item.name === 'offlineSupplyChainSignatureSbomReport');
  assert.equal(offlineSupplyChainRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed Windows client release guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    windowsClientReleaseAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        package_acceptance_requirements: 9,
        identity_certificate_acceptance_requirements: 7,
        network_bypass_acceptance_requirements: 7,
        tunnel_acceptance_requirements: 7,
        retained_evidence_artifacts: 12,
        unique_retained_evidence_artifacts: 11,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'Windows client release guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientSignedInstallerReport semantic evidence artifact windowsClientReleaseAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientSignedInstallerReport semantic evidence artifact windowsClientReleaseAcceptanceGuardResult records all Windows client release guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientSignedInstallerReport semantic evidence artifact windowsClientReleaseAcceptanceGuardResult proves Windows signed-client release guard summary',
    ),
  );
  const signedInstallerRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientSignedInstallerReport');
  assert.equal(signedInstallerRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects Windows release guards without named release-boundary checks', async () => {
  const inputs = await makeCompletedInputs({
    windowsClientReleaseAcceptanceGuardResultOverrides: {
      checks: [
        {
          name: 'complete Windows client release aggregate fixture',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signatureReportPolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  for (const expectedName of [
    'windowsClientSignedInstallerReport semantic evidence artifact windowsClientReleaseAcceptanceGuardResult retains Windows release guard check: package acceptance requires signed install/update/rollback/repair/uninstall and SBOM evidence',
    'windowsClientSignedInstallerReport semantic evidence artifact windowsClientReleaseAcceptanceGuardResult retains Windows release guard check: identity acceptance forbids PFX/password prompts and requires TPM/RA, lifecycle, CRL/OCSP, OIDC/MFA, and broker bridge evidence',
    'windowsClientSignedInstallerReport semantic evidence artifact windowsClientReleaseAcceptanceGuardResult retains Windows release guard check: tunnel acceptance requires reviewed IKEv2/IPsec, exact gateway binding, failover assertion, packet path, XFRM/rekey/reconnect/revocation evidence',
  ]) {
    assert.ok(names.includes(expectedName), `missing failed check ${expectedName}`);
  }
  const signedInstallerRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientSignedInstallerReport');
  assert.ok(
    signedInstallerRecord.checks.some(
      (check) =>
        check.name.includes('retains Windows release guard check: identity acceptance forbids PFX/password prompts') &&
        check.details?.matchingChecks === 0,
    ),
  );
});

test('production dossier live-evidence readiness rejects fake or failed Windows client production-promotion guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    windowsClientProductionPromotionGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        identity_enrollment_requirements: 7,
        tunnel_ipsec_requirements: 7,
        wfp_dns_no_bypass_requirements: 8,
        package_lifecycle_requirements: 7,
        operator_acceptance_requirements: 5,
        retained_evidence_artifacts: 13,
        unique_retained_evidence_artifacts: 12,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'Windows client production-promotion guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientProductionPromotionReport semantic evidence artifact windowsClientProductionPromotionGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientProductionPromotionReport semantic evidence artifact windowsClientProductionPromotionGuardResult records all Windows client production-promotion guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientProductionPromotionReport semantic evidence artifact windowsClientProductionPromotionGuardResult proves Windows client production-promotion guard summary',
    ),
  );
  const productionPromotionRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientProductionPromotionReport');
  assert.equal(productionPromotionRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects Windows production-promotion guards without named no-PFX tunnel boundary checks', async () => {
  const inputs = await makeCompletedInputs({
    windowsClientProductionPromotionGuardResultOverrides: {
      checks: [
        {
          name: 'forged aggregate Windows production-promotion check with preserved counters',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientProductionPromotionReport semantic evidence artifact windowsClientProductionPromotionGuardResult retains Windows client production-promotion guard check: identity and enrollment promotion requires IdP/MFA, signed claims, TPM RA, no PFX/password distribution, non-exportable key, renewal/revocation, and CRL/OCSP denial evidence',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientProductionPromotionReport semantic evidence artifact windowsClientProductionPromotionGuardResult retains Windows client production-promotion guard check: tunnel and IPsec promotion requires approved IKEv2/IPsec, negotiated IKE profile, target packet path, no non-IPsec fallback, gateway binding, rekey, failover, and capacity evidence',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientProductionPromotionReport semantic evidence artifact windowsClientProductionPromotionGuardResult retains Windows client production-promotion guard check: WFP, DNS, and no-bypass promotion requires early boot fail-closed, persistent WFP, exact app permits, DACL readback, retained native-operation fault injection, protected DNS transition, leak denial, tamper denial, and local-admin/driver assessment evidence',
    ),
  );
  const productionPromotionRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientProductionPromotionReport');
  assert.equal(productionPromotionRecord.result, 'fail');
  assert.ok(
    productionPromotionRecord.checks.some(
      (check) =>
        check.name.includes('retains Windows client production-promotion guard check: identity and enrollment promotion requires') &&
        check.details?.matchingChecks === 0,
    ),
  );
});

test('production dossier live-evidence readiness rejects fake or failed Windows client bypass guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    windowsClientBypassAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        target_matrix_requirements: 5,
        wfp_network_bypass_requirements: 11,
        identity_certificate_tunnel_requirements: 5,
        installer_operations_requirements: 5,
        retained_evidence_artifacts: 18,
        unique_retained_evidence_artifacts: 17,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'Windows client bypass guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientHardwareBypassMatrixReport semantic evidence artifact windowsClientBypassAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientHardwareBypassMatrixReport semantic evidence artifact windowsClientBypassAcceptanceGuardResult records all Windows client bypass guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientHardwareBypassMatrixReport semantic evidence artifact windowsClientBypassAcceptanceGuardResult proves Windows hardware/WFP bypass guard summary',
    ),
  );
  const hardwareBypassRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientHardwareBypassMatrixReport');
  assert.equal(hardwareBypassRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects Windows bypass guards without named no-bypass checks', async () => {
  const inputs = await makeCompletedInputs({
    windowsClientBypassAcceptanceGuardResultOverrides: {
      checks: [
        {
          name: 'complete Windows client bypass guard aggregate fixture',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  for (const expectedName of [
    'windowsClientHardwareBypassMatrixReport semantic evidence artifact windowsClientBypassAcceptanceGuardResult retains Windows bypass guard check: WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition, encrypted DNS/QUIC, sleep, process kill, local admin, hostile driver, and failover',
    'windowsClientHardwareBypassMatrixReport semantic evidence artifact windowsClientBypassAcceptanceGuardResult retains Windows bypass guard check: identity, certificate, and tunnel matrix forbids PFX/password enrollment and requires TPM, MFA, IKEv2/IPsec binding, revocation, and protected DNS evidence',
    'windowsClientHardwareBypassMatrixReport semantic evidence artifact windowsClientBypassAcceptanceGuardResult retains Windows bypass guard check: status page keeps Windows target hardware bypass evidence as a production blocker',
  ]) {
    assert.ok(names.includes(expectedName), `missing failed check ${expectedName}`);
  }
  const hardwareBypassRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientHardwareBypassMatrixReport');
  assert.ok(
    hardwareBypassRecord.checks.some(
      (check) =>
        check.name.includes('retains Windows bypass guard check: WFP and network bypass matrix covers early boot') &&
        check.details?.matchingChecks === 0,
    ),
  );
});

test('production dossier live-evidence readiness rejects fake or failed Windows app-guard/DNS guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    windowsClientAppGuardDnsAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        final_executable_inventory_requirements: 7,
        wfp_ale_application_guard_requirements: 7,
        user_scope_session_requirements: 7,
        protected_dns_transition_requirements: 7,
        dns_abuse_negative_matrix_requirements: 7,
        retained_evidence_artifacts: 16,
        unique_retained_evidence_artifacts: 15,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'Windows app-guard/DNS guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientAppGuardDnsReport semantic evidence artifact windowsClientAppGuardDnsAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientAppGuardDnsReport semantic evidence artifact windowsClientAppGuardDnsAcceptanceGuardResult records all Windows app-guard/DNS guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientAppGuardDnsReport semantic evidence artifact windowsClientAppGuardDnsAcceptanceGuardResult proves Windows app-guard/DNS guard summary',
    ),
  );
  const appGuardDnsRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientAppGuardDnsReport');
  assert.equal(appGuardDnsRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects Windows app-guard/DNS guards without named no-bypass checks', async () => {
  const inputs = await makeCompletedInputs({
    windowsClientAppGuardDnsAcceptanceGuardResultOverrides: {
      checks: [
        {
          name: 'forged aggregate Windows app-guard/DNS check with preserved counters',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientAppGuardDnsReport semantic evidence artifact windowsClientAppGuardDnsAcceptanceGuardResult retains Windows app-guard/DNS guard check: WFP ALE application guard requires ALE_AUTH_CONNECT v4/v6, exact native application IDs, fingerprints, endpoint-bound permits, all-process block, shape readback, DACL repair/readback, and rollback rejection',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientAppGuardDnsReport semantic evidence artifact windowsClientAppGuardDnsAcceptanceGuardResult retains Windows app-guard/DNS guard check: protected DNS transition requires exact signed bootstrap resolvers, only port 53, tunnel/gateway proof before protected DNS, bootstrap permit removal, signed protected resolver IPs, commissioned interface alias, rollback, and fail-closed disable behavior',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientAppGuardDnsReport semantic evidence artifact windowsClientAppGuardDnsAcceptanceGuardResult retains Windows app-guard/DNS guard check: runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy, uses commissioned protected DNS, validates DNS interface/server inputs, and leaves WFP active on cleanup failure',
    ),
  );
  const appGuardDnsRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientAppGuardDnsReport');
  assert.equal(appGuardDnsRecord.result, 'fail');
  assert.ok(
    appGuardDnsRecord.checks.some(
      (check) =>
        check.name.includes('retains Windows app-guard/DNS guard check: WFP ALE application guard requires ALE_AUTH_CONNECT') &&
        check.details?.matchingChecks === 0,
    ),
  );
});

test('production dossier live-evidence readiness rejects fake or failed Linux dataplane commissioning guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    linuxDataplaneCommissioningGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        self_checks: 7,
        required_self_checks: 8,
        systemd_evidence_requirements: 7,
        firewall_kernel_evidence_requirements: 8,
        tunnel_gateway_evidence_requirements: 7,
        ha_no_bypass_evidence_requirements: 8,
        package_evidence_requirements: 7,
        retained_evidence_artifacts: 8,
        unique_retained_evidence_artifacts: 7,
        forbidden_secret_material_evidence_artifacts: 1,
      },
      checks: [
        {
          name: 'Linux dataplane commissioning guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'linuxGatewayFirewallTargetHostReport semantic evidence artifact linuxDataplaneCommissioningGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'linuxGatewayFirewallTargetHostReport semantic evidence artifact linuxDataplaneCommissioningGuardResult records all Linux dataplane commissioning guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'linuxGatewayFirewallTargetHostReport semantic evidence artifact linuxDataplaneCommissioningGuardResult proves Linux gateway/firewall dataplane guard summary',
    ),
  );
  const linuxGatewayRecord = result.live_acceptance_evidence.find((item) => item.name === 'linuxGatewayFirewallTargetHostReport');
  assert.equal(linuxGatewayRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects Linux dataplane guards without named gateway/firewall checks', async () => {
  const inputs = await makeCompletedInputs({
    linuxDataplaneCommissioningGuardResultOverrides: {
      checks: linuxDataplaneCommissioningChecks.map((check) =>
        check.name === 'firewall unit starts before strongSwan and gateway agent'
          ? {
              name: 'forged aggregate Linux dataplane commissioning check with preserved counters',
              passed: true,
            }
          : check,
      ),
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const expected =
    'linuxGatewayFirewallTargetHostReport semantic evidence artifact linuxDataplaneCommissioningGuardResult retains Linux dataplane commissioning guard check: firewall unit starts before strongSwan and gateway agent';
  assert.ok(result.failed_checks.map((check) => check.name).includes(expected), `missing failed check ${expected}`);
  assert.ok(
    result.failed_checks.some(
      (check) =>
        check.name === expected &&
        check.details?.matchingChecks === 0,
    ),
  );
  const linuxGatewayRecord = result.live_acceptance_evidence.find((item) => item.name === 'linuxGatewayFirewallTargetHostReport');
  assert.equal(linuxGatewayRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed broker edge mTLS/CRL guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    brokerEdgeMtlsCrlAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        sni_load_balancer_requirements: 7,
        nginx_mtls_requirements: 8,
        revocation_rollover_requirements: 7,
        retained_evidence_artifacts: 16,
        unique_retained_evidence_artifacts: 15,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'broker edge mTLS/CRL guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'brokerEdgeMtlsCrlRolloverReport semantic evidence artifact brokerEdgeMtlsCrlAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'brokerEdgeMtlsCrlRolloverReport semantic evidence artifact brokerEdgeMtlsCrlAcceptanceGuardResult records all broker edge mTLS/CRL guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'brokerEdgeMtlsCrlRolloverReport semantic evidence artifact brokerEdgeMtlsCrlAcceptanceGuardResult proves broker edge mTLS/CRL rollover guard summary',
    ),
  );
  const brokerEdgeRecord = result.live_acceptance_evidence.find((item) => item.name === 'brokerEdgeMtlsCrlRolloverReport');
  assert.equal(brokerEdgeRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects broker edge mTLS/CRL guards without named SNI revocation checks', async () => {
  const inputs = await makeCompletedInputs({
    brokerEdgeMtlsCrlAcceptanceGuardResultOverrides: {
      checks: [
        {
          name: 'forged aggregate broker edge mTLS/CRL check with preserved counters',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'brokerEdgeMtlsCrlRolloverReport semantic evidence artifact brokerEdgeMtlsCrlAcceptanceGuardResult retains broker edge mTLS/CRL guard check: SNI/load-balancer acceptance requires dedicated broker SNI, L4 TLS pass-through, source IP preservation, SNI rejection, and two Ready replicas',
    ),
  );
  assert.ok(
    names.includes(
      'brokerEdgeMtlsCrlRolloverReport semantic evidence artifact brokerEdgeMtlsCrlAcceptanceGuardResult retains broker edge mTLS/CRL guard check: NGINX mTLS acceptance requires client CA/CRL, broker-only verification, disabled session resumption, recomputed forwarded leaf, exact proxy CIDRs, and hostile-header rejection',
    ),
  );
  assert.ok(
    names.includes(
      'brokerEdgeMtlsCrlRolloverReport semantic evidence artifact brokerEdgeMtlsCrlAcceptanceGuardResult retains broker edge mTLS/CRL guard check: revocation rollout acceptance requires current/no/revoked/expired certificate tests, CRL digest rollout, maxUnavailable=0, CRL freshness alerting, and fail-closed behavior',
    ),
  );
  assert.ok(
    names.includes(
      'brokerEdgeMtlsCrlRolloverReport semantic evidence artifact brokerEdgeMtlsCrlAcceptanceGuardResult retains broker edge mTLS/CRL guard check: tunnel broker routes require the verified mTLS peer thumbprint for assertions and gateway operations',
    ),
  );
  assert.ok(
    result.failed_checks.some(
      (check) =>
        check.name.includes('retains broker edge mTLS/CRL guard check: SNI/load-balancer acceptance requires') &&
        check.details?.matchingChecks === 0,
    ),
  );
  const brokerEdgeRecord = result.live_acceptance_evidence.find((item) => item.name === 'brokerEdgeMtlsCrlRolloverReport');
  assert.equal(brokerEdgeRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed gateway fleet lifecycle guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    gatewayFleetLifecycleAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        fleet_topology_requirements: 4,
        admin_lifecycle_requirements: 7,
        readiness_lease_capacity_requirements: 7,
        heartbeat_interval_maximum_seconds: 6,
        lease_maximum_seconds: 6,
        failover_policy_requirements: 6,
        retained_evidence_artifacts: 14,
        unique_retained_evidence_artifacts: 13,
        forbidden_secret_material_evidence_artifacts: 1,
      },
      checks: [
        {
          name: 'gateway fleet lifecycle guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'gatewayFleetLifecycleFailoverReport semantic evidence artifact gatewayFleetLifecycleAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'gatewayFleetLifecycleFailoverReport semantic evidence artifact gatewayFleetLifecycleAcceptanceGuardResult records all gateway fleet lifecycle guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'gatewayFleetLifecycleFailoverReport semantic evidence artifact gatewayFleetLifecycleAcceptanceGuardResult proves gateway fleet lifecycle HA guard summary',
    ),
  );
  const gatewayFleetRecord = result.live_acceptance_evidence.find((item) => item.name === 'gatewayFleetLifecycleFailoverReport');
  assert.equal(gatewayFleetRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects gateway fleet lifecycle guards without named lifecycle checks', async () => {
  const inputs = await makeCompletedInputs({
    gatewayFleetLifecycleAcceptanceGuardResultOverrides: {
      checks: [
        {
          name: 'forged aggregate gateway fleet lifecycle check with preserved counters',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'gatewayFleetLifecycleFailoverReport semantic evidence artifact gatewayFleetLifecycleAcceptanceGuardResult retains gateway fleet lifecycle guard check: admin lifecycle requires disabled-by-default gateways, activate/drain/disable, MFA admin, audit, optimistic conflict, and disabled redemption rejection',
    ),
  );
  assert.ok(
    names.includes(
      'gatewayFleetLifecycleFailoverReport semantic evidence artifact gatewayFleetLifecycleAcceptanceGuardResult retains gateway fleet lifecycle guard check: readiness, lease, capacity, and ACK requirements have positive finite heartbeat/lease bounds and fail closed',
    ),
  );
  assert.ok(
    names.includes(
      'gatewayFleetLifecycleFailoverReport semantic evidence artifact gatewayFleetLifecycleAcceptanceGuardResult retains gateway fleet lifecycle guard check: failover policy requires fresh gateway assertions, no arbitrary selection, token revocation, endpoint withdrawal, 300 surviving sessions, no bypass, and audit export',
    ),
  );
  const gatewayFleetRecord = result.live_acceptance_evidence.find((item) => item.name === 'gatewayFleetLifecycleFailoverReport');
  assert.equal(gatewayFleetRecord.result, 'fail');
  assert.ok(
    gatewayFleetRecord.checks.some(
      (check) =>
        check.name.includes('retains gateway fleet lifecycle guard check: admin lifecycle requires disabled-by-default gateways') &&
        check.details?.matchingChecks === 0,
    ),
  );
});

test('production dossier live-evidence readiness rejects fake or failed admin control-plane guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    adminControlPlaneAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        administrator_access_requirements: 11,
        commissioned_admin_source_cidrs: 0,
        commissioned_admin_jump_hosts: 0,
        commissioned_administrator_devices: 1,
        kubernetes_ingress_requirements: 9,
        administrator_device_requirements: 7,
        retained_evidence_artifacts: 16,
        unique_retained_evidence_artifacts: 15,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'admin control-plane guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'adminJumpHostDevicePostureReport semantic evidence artifact adminControlPlaneAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'adminJumpHostDevicePostureReport semantic evidence artifact adminControlPlaneAcceptanceGuardResult records all admin control-plane guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'adminJumpHostDevicePostureReport semantic evidence artifact adminControlPlaneAcceptanceGuardResult proves administrator device/control-plane guard summary',
    ),
  );
  const adminPostureRecord = result.live_acceptance_evidence.find((item) => item.name === 'adminJumpHostDevicePostureReport');
  assert.equal(adminPostureRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects admin control-plane guards without named admin-device boundary checks', async () => {
  const inputs = await makeCompletedInputs({
    adminControlPlaneAcceptanceGuardResultOverrides: {
      checks: [
        {
          name: 'forged aggregate admin control-plane check with preserved counters',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'adminJumpHostDevicePostureReport semantic evidence artifact adminControlPlaneAcceptanceGuardResult retains admin control-plane guard check: administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence',
    ),
  );
  assert.ok(
    names.includes(
      'adminJumpHostDevicePostureReport semantic evidence artifact adminControlPlaneAcceptanceGuardResult retains admin control-plane guard check: contract records exact commissioned admin portal source CIDRs that are canonical, unique, and narrow',
    ),
  );
  assert.ok(
    names.includes(
      'adminJumpHostDevicePostureReport semantic evidence artifact adminControlPlaneAcceptanceGuardResult retains admin control-plane guard check: contract records exact commissioned admin jump hosts and administrator devices',
    ),
  );
  assert.ok(
    names.includes(
      'adminJumpHostDevicePostureReport semantic evidence artifact adminControlPlaneAcceptanceGuardResult retains admin control-plane guard check: server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass',
    ),
  );
  assert.ok(
    result.failed_checks.some(
      (check) =>
        check.name.includes('retains admin control-plane guard check: administrator access acceptance requires') &&
        check.details?.matchingChecks === 0,
    ),
  );
  const adminPostureRecord = result.live_acceptance_evidence.find((item) => item.name === 'adminJumpHostDevicePostureReport');
  assert.equal(adminPostureRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects fake or failed production identity/PKI guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    productionIdentityPkiAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        identity_mfa_requirements: 11,
        device_certificate_requirements: 13,
        admin_user_access_requirements: 9,
        pki_revocation_monitoring_requirements: 7,
        retained_evidence_artifacts: 18,
        unique_retained_evidence_artifacts: 17,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'production identity/PKI guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'idpMfaClaimAcceptanceReport semantic evidence artifact productionIdentityPkiAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'idpMfaClaimAcceptanceReport semantic evidence artifact productionIdentityPkiAcceptanceGuardResult records all production identity/PKI guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'idpMfaClaimAcceptanceReport semantic evidence artifact productionIdentityPkiAcceptanceGuardResult proves MFA admin/user/device access guard summary',
    ),
  );
  const idpMfaRecord = result.live_acceptance_evidence.find((item) => item.name === 'idpMfaClaimAcceptanceReport');
  assert.equal(idpMfaRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects production identity/PKI guards without named MFA no-PFX RA checks', async () => {
  const inputs = await makeCompletedInputs({
    productionIdentityPkiAcceptanceGuardResultOverrides: {
      checks: [
        {
          name: 'forged aggregate production identity and PKI check with preserved counters',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'idpMfaClaimAcceptanceReport semantic evidence artifact productionIdentityPkiAcceptanceGuardResult retains production identity/PKI guard check: identity/MFA acceptance requires production IdP, OIDC claims, MFA freshness, admin session, and session invalidation evidence',
    ),
  );
  assert.ok(
    names.includes(
      'idpMfaClaimAcceptanceReport semantic evidence artifact productionIdentityPkiAcceptanceGuardResult retains production identity/PKI guard check: device certificate acceptance requires no-PFX CSR lifecycle, RA attestation, mTLS renewal/revocation, CRL, and revocation evidence',
    ),
  );
  assert.ok(
    names.includes(
      'idpMfaClaimAcceptanceReport semantic evidence artifact productionIdentityPkiAcceptanceGuardResult retains production identity/PKI guard check: certificate renewal requires RA-attested rotated CSR keys before CA issuance',
    ),
  );
  assert.ok(
    names.includes(
      'idpMfaClaimAcceptanceReport semantic evidence artifact productionIdentityPkiAcceptanceGuardResult retains production identity/PKI guard check: RA attestation binds device id, CSR SHA-256, and public-key SPKI SHA-256',
    ),
  );
  assert.ok(
    names.includes(
      'idpMfaClaimAcceptanceReport semantic evidence artifact productionIdentityPkiAcceptanceGuardResult retains production identity/PKI guard check: device tunnel credential mutation requires current MFA administrator evidence before audited write',
    ),
  );
  assert.ok(
    names.includes(
      'idpMfaClaimAcceptanceReport semantic evidence artifact productionIdentityPkiAcceptanceGuardResult retains production identity/PKI guard check: admin tunnel session termination requires current MFA administrator evidence before audited revocation',
    ),
  );
  const idpMfaRecord = result.live_acceptance_evidence.find((item) => item.name === 'idpMfaClaimAcceptanceReport');
  assert.equal(idpMfaRecord.result, 'fail');
  assert.ok(
    idpMfaRecord.checks.some(
      (check) =>
        check.name.includes('retains production identity/PKI guard check: identity/MFA acceptance requires') &&
        check.details?.matchingChecks === 0,
    ),
  );
});

test('production dossier live-evidence readiness rejects fake or failed Windows installer enrollment guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    windowsInstallerEnrollmentAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        installer_trust_anchor_requirements: 7,
        tpm_enrollment_requirements: 7,
        certificate_lifecycle_requirements: 7,
        package_lifecycle_requirements: 7,
        target_matrix_requirements: 5,
        retained_evidence_artifacts: 14,
        unique_retained_evidence_artifacts: 13,
        forbidden_secret_bundle_retained_artifacts: 1,
      },
      checks: [
        {
          name: 'Windows installer/enrollment guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientInstallerEnrollmentReport semantic evidence artifact windowsInstallerEnrollmentAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientInstallerEnrollmentReport semantic evidence artifact windowsInstallerEnrollmentAcceptanceGuardResult records all Windows installer/enrollment guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientInstallerEnrollmentReport semantic evidence artifact windowsInstallerEnrollmentAcceptanceGuardResult proves no-PFX TPM installer/enrollment guard summary',
    ),
  );
  const installerEnrollmentRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientInstallerEnrollmentReport');
  assert.equal(installerEnrollmentRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects Windows installer enrollment guards without named no-PFX/TPM checks', async () => {
  const inputs = await makeCompletedInputs({
    windowsInstallerEnrollmentAcceptanceGuardResultOverrides: {
      checks: [
        {
          name: 'forged aggregate Windows installer/enrollment check with preserved counters',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientInstallerEnrollmentReport semantic evidence artifact windowsInstallerEnrollmentAcceptanceGuardResult retains Windows installer/enrollment guard check: installer trust-anchor requirements forbid PFX/password bundles and require prompt-free public trust anchors, ACL evidence, manifest validation, and audit',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientInstallerEnrollmentReport semantic evidence artifact windowsInstallerEnrollmentAcceptanceGuardResult retains Windows installer/enrollment guard check: core enrollment API permits only non-exportable TPM-backed public CSR/attestation enrollment and cleans temporary keys on failed enrollment',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientInstallerEnrollmentReport semantic evidence artifact windowsInstallerEnrollmentAcceptanceGuardResult retains Windows installer/enrollment guard check: certificate lifecycle client sends only public CSR/attestation material and accepts revocation only as HTTP 204',
    ),
  );
  const installerEnrollmentRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientInstallerEnrollmentReport');
  assert.equal(installerEnrollmentRecord.result, 'fail');
  assert.ok(
    installerEnrollmentRecord.checks.some(
      (check) =>
        check.name.includes('retains Windows installer/enrollment guard check: installer trust-anchor requirements forbid PFX/password bundles') &&
        check.details?.matchingChecks === 0,
    ),
  );
});

test('production dossier live-evidence readiness rejects fake or failed external-access no-bypass guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    externalAccessContractGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        gateway_endpoints: 3,
        gateway_zones: 2,
        denied_direct_network_classes: 6,
        direct_denial_matrix_entries: 12,
        retained_no_bypass_artifacts: 10,
        unique_direct_denial_matrix_entries: 12,
        unique_retained_no_bypass_artifacts: 9,
        forbidden_secret_material_evidence_artifacts: 1,
        portal_broker_mode: 'terminated-tls',
        gateway_advertisement_mode: 'shared-udp-vip',
      },
      checks: [
        {
          name: 'external-access guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'physicalNoBypassMatrixReport semantic evidence artifact externalAccessContractGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'physicalNoBypassMatrixReport semantic evidence artifact externalAccessContractGuardResult records all external-access guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'physicalNoBypassMatrixReport semantic evidence artifact externalAccessContractGuardResult proves no-bypass external-access guard summary',
    ),
  );
  const noBypassRecord = result.live_acceptance_evidence.find((item) => item.name === 'physicalNoBypassMatrixReport');
  assert.equal(noBypassRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects external-access guards without named no-bypass checks', async () => {
  const inputs = await makeCompletedInputs({
    externalAccessContractGuardResultOverrides: {
      checks: [
        {
          name: 'forged aggregate external-access no-bypass check with preserved counters',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'physicalNoBypassMatrixReport semantic evidence artifact externalAccessContractGuardResult retains external-access no-bypass guard check: protected application VIPs route only behind gateway/firewall',
    ),
  );
  assert.ok(
    names.includes(
      'physicalNoBypassMatrixReport semantic evidence artifact externalAccessContractGuardResult retains external-access no-bypass guard check: direct access is denied from all non-tunnel and infrastructure network classes',
    ),
  );
  assert.ok(
    names.includes(
      'physicalNoBypassMatrixReport semantic evidence artifact externalAccessContractGuardResult retains external-access no-bypass guard check: product charter requires protected applications only through tunnel/firewall and forbids routed or firewall-allowed direct paths',
    ),
  );
  const noBypassRecord = result.live_acceptance_evidence.find((item) => item.name === 'physicalNoBypassMatrixReport');
  assert.equal(noBypassRecord.result, 'fail');
  assert.ok(
    noBypassRecord.checks.some(
      (check) =>
        check.name.includes('retains external-access no-bypass guard check: protected application VIPs route only behind gateway/firewall') &&
        check.details?.matchingChecks === 0,
    ),
  );
});

test('production dossier live-evidence readiness rejects fake or failed VPN HA traffic guard artifacts', async () => {
  const inputs = await makeCompletedInputs({
    vpnHaTrafficAcceptanceGuardResultOverrides: {
      result: 'fail',
      contract_summary: {
        gateway_firewall_workers: 4,
        failure_domains: 3,
        sessions_per_gateway_worker_limit: 75,
        computed_capacity_before_failure: 300,
        computed_capacity_after_failure: 225,
        required_sessions_before_failure: 300,
        failed_gateway_workers: 1,
        required_sessions_after_failure: 300,
        acceptance_evidence_requirements: 12,
        retained_evidence_artifacts: 15,
        unique_retained_evidence_artifacts: 14,
        forbidden_secret_material_evidence_artifacts: 1,
      },
      checks: [
        {
          name: 'VPN HA traffic guard failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'vpnHa300UserFailoverSoakReport semantic evidence artifact vpnHaTrafficAcceptanceGuardResult reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'vpnHa300UserFailoverSoakReport semantic evidence artifact vpnHaTrafficAcceptanceGuardResult records all VPN HA traffic guard checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'vpnHa300UserFailoverSoakReport semantic evidence artifact vpnHaTrafficAcceptanceGuardResult proves 300-session N+1 HA traffic guard summary',
    ),
  );
  const haRecord = result.live_acceptance_evidence.find((item) => item.name === 'vpnHa300UserFailoverSoakReport');
  assert.equal(haRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects VPN HA traffic guards without named capacity and failover checks', async () => {
  const inputs = await makeCompletedInputs({
    vpnHaTrafficAcceptanceGuardResultOverrides: {
      checks: [
        {
          name: 'forged aggregate VPN HA traffic check with preserved counters',
          passed: true,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'vpnHa300UserFailoverSoakReport semantic evidence artifact vpnHaTrafficAcceptanceGuardResult retains VPN HA traffic guard check: topology requires 300 sessions before and after one gateway loss',
    ),
  );
  assert.ok(
    names.includes(
      'vpnHa300UserFailoverSoakReport semantic evidence artifact vpnHaTrafficAcceptanceGuardResult retains VPN HA traffic guard check: topology capacity math proves configured per-gateway session limits can carry the required pre-failure and post-failure loads',
    ),
  );
  assert.ok(
    names.includes(
      'vpnHa300UserFailoverSoakReport semantic evidence artifact vpnHaTrafficAcceptanceGuardResult retains VPN HA traffic guard check: workload profile requires rekey, reconnect storm, policy removal, and revocation under load',
    ),
  );
  const haRecord = result.live_acceptance_evidence.find((item) => item.name === 'vpnHa300UserFailoverSoakReport');
  assert.equal(haRecord.result, 'fail');
  assert.ok(
    haRecord.checks.some(
      (check) =>
        check.name.includes('retains VPN HA traffic guard check: topology requires 300 sessions before and after one gateway loss') &&
        check.details?.matchingChecks === 0,
    ),
  );
});

test('production dossier live-evidence readiness rejects fake or failed target packet-path bundle verification artifacts', async () => {
  const inputs = await makeCompletedInputs({
    targetPacketPathBundleVerificationOverrides: {
      result: 'fail',
      contract: {
        retainedEvidenceArtifacts: 22,
      },
      bundle: {
        expectedArtifactCount: 22,
      },
      artifactHashes: [],
      checks: [
        {
          name: 'packet path verifier failed in fixture',
          passed: false,
        },
      ],
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'strongSwanIpsecTargetPacketPathReport semantic evidence artifact targetPacketPathBundleVerification reports pass',
    ),
  );
  assert.ok(
    names.includes(
      'strongSwanIpsecTargetPacketPathReport semantic evidence artifact targetPacketPathBundleVerification records all packet-path verifier checks passing',
    ),
  );
  assert.ok(
    names.includes(
      'strongSwanIpsecTargetPacketPathReport semantic evidence artifact targetPacketPathBundleVerification hash-binds the complete packet-path artifact set',
    ),
  );
  const dcoRecord = result.live_acceptance_evidence.find((item) => item.name === 'strongSwanIpsecTargetPacketPathReport');
  assert.equal(dcoRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects missing or non-production semantic evidence artifact references', async () => {
  const inputs = await makeCompletedInputs({
    weakSemanticArtifacts: {
      strongSwanIpsecTargetPacketPathReport: {
        evidenceArtifacts: {
          strongSwanIpsecVersionReport: 'semantic-evidence/strongSwanIpsecTargetPacketPathReport/missing-dco-version-report.json',
          tunnelOnlyPacketCapture: 'test-evidence/packet-capture-tunnel-only-report.json',
        },
      },
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'strongSwanIpsecTargetPacketPathReport semantic live-evidence artifact retains required evidence artifacts',
    ),
  );
  assert.ok(
    names.includes(
      'strongSwanIpsecTargetPacketPathReport semantic evidence artifact tunnelOnlyPacketCapture path does not look static/demo/proof-pack/test',
    ),
  );
  assert.ok(names.includes('production stop condition 3 live evidence is ready'));
  const dcoRecord = result.live_acceptance_evidence.find((item) => item.name === 'strongSwanIpsecTargetPacketPathReport');
  assert.equal(dcoRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects unbound or hash-mismatched semantic evidence artifacts', async () => {
  const inputs = await makeCompletedInputs({
    missingSemanticArtifactHash: true,
    mismatchedSemanticArtifactHash: true,
    extraSemanticArtifactHash: true,
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'strongSwanIpsecTargetPacketPathReport semantic evidence artifact tunnelOnlyPacketCapture has SHA-256 binding',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientProductionPromotionReport semantic evidence artifact noPfxNoPasswordEvidence SHA-256 matches dossier',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientAppGuardDnsReport semantic live-evidence artifact evidenceArtifactSha256 keys exactly match evidenceArtifacts keys',
    ),
  );
  assert.ok(names.includes('production stop condition 1 live evidence is ready'));
  assert.ok(names.includes('production stop condition 3 live evidence is ready'));
  const dcoRecord = result.live_acceptance_evidence.find((item) => item.name === 'strongSwanIpsecTargetPacketPathReport');
  assert.equal(dcoRecord.result, 'fail');
  const promotionRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientProductionPromotionReport');
  assert.equal(promotionRecord.result, 'fail');
  const appGuardRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientAppGuardDnsReport');
  assert.equal(appGuardRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects extra hash-bound semantic evidence artifact references', async () => {
  const inputs = await makeCompletedInputs({
    weakSemanticArtifacts: {
      windowsClientAppGuardDnsReport: {
        evidenceArtifacts: {
          unapprovedExtraRuntimeCapture: 'semantic-evidence/windowsClientAppGuardDnsReport/unapproved-extra-runtime-capture.json',
        },
      },
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientAppGuardDnsReport semantic live-evidence artifact evidenceArtifacts keys exactly match required evidence artifacts',
    ),
  );
  const appGuardRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientAppGuardDnsReport');
  assert.equal(appGuardRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects duplicate or self-referential semantic evidence artifacts', async () => {
  const inputs = await makeCompletedInputs({
    weakSemanticArtifacts: {
      windowsClientInstallerEnrollmentReport: {
        evidenceArtifacts: {
          csrEnrollmentEvidence: 'semantic-evidence/windowsClientInstallerEnrollmentReport/reused-enrollment-evidence.json',
          tpmKeyEvidence: 'semantic-evidence/windowsClientInstallerEnrollmentReport/reused-enrollment-evidence.json',
        },
      },
      windowsClientProductionPromotionReport: {
        evidenceArtifacts: {
          windowsOwnerApproval: 'live/windowsClientProductionPromotionReport.json',
        },
      },
    },
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientInstallerEnrollmentReport semantic live-evidence artifact retained evidence artifact paths are unique',
    ),
  );
  assert.ok(
    names.includes(
      'windowsClientProductionPromotionReport semantic evidence artifact windowsOwnerApproval is not the live report artifact itself',
    ),
  );
  assert.ok(names.includes('production stop condition 1 live evidence is ready'));
  const installerRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientInstallerEnrollmentReport');
  assert.equal(installerRecord.result, 'fail');
  const promotionRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientProductionPromotionReport');
  assert.equal(promotionRecord.result, 'fail');
});

test('production dossier live-evidence readiness reports shared-contract live evidence key drift', async () => {
  const inputs = await makeCompletedInputs({
    deleteLiveAcceptanceEvidence: true,
    extraLiveAcceptanceEvidence: true,
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const contractCheck = result.failed_checks.find(
    (check) => check.name === 'live acceptance evidence keys exactly match the shared production dossier contract',
  );
  assert.ok(contractCheck);
  assert.deepEqual(contractCheck.details.missing, ['windowsClientProductionPromotionReport']);
  assert.deepEqual(contractCheck.details.unknown, ['unapprovedLiveReport']);
});

test('production dossier live-evidence readiness reports shared-contract signer mapping drift', async () => {
  const inputs = await makeCompletedInputs({
    deleteSignerPolicyLiveEvidenceMapping: true,
    extraSignerPolicyLiveEvidenceMapping: true,
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'fail');
  const contractCheck = result.failed_checks.find(
    (check) => check.name === 'signer policy live evidence mapping keys exactly match the shared production dossier contract',
  );
  assert.ok(contractCheck);
  assert.deepEqual(contractCheck.details.missing, ['windowsClientProductionPromotionReport']);
  assert.deepEqual(contractCheck.details.unknown, ['unapprovedLiveReport']);
});

test('production dossier live-evidence readiness reports all missing and malformed readiness items', async () => {
  const inputs = await makeCompletedInputs({
    missingLiveArtifact: true,
    missingGenerationEntry: true,
    staticDemoLiveArtifactName: true,
    duplicateLiveEvidenceId: true,
    duplicateSignatureReportPath: true,
    staticDemoSignatureReportPath: true,
    staticDemoDetachedSignaturePath: true,
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });
  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(names.includes('vpnHa300UserFailoverSoakReport live evidence artifact exists'));
  assert.ok(names.includes('windowsClientProductionPromotionReport has signature-report generation manifest entry'));
  assert.ok(names.includes('windowsClientProductionPromotionReport live artifact name does not look static/demo/proof-pack/test'));
  assert.ok(names.includes('windowsClientAppGuardDnsReport signature verification report path does not look static/demo/proof-pack/test'));
  assert.ok(names.includes('windowsClientTpmWfpBypassReport detached signature artifact path does not look static/demo/proof-pack/test'));
  assert.ok(names.includes('production stop condition 6 live evidence is ready'));
  assert.ok(names.includes('product requirement high-availability-300-users live evidence is ready'));
  assert.ok(names.includes('live evidence IDs are unique'));
  assert.ok(names.includes('signature verification report paths are unique'));
  const stopCondition6 = result.production_stop_condition_live_evidence_coverage.find((item) => item.number === 6);
  assert.equal(stopCondition6.result, 'fail');
  assert.ok(stopCondition6.failing_live_evidence.includes('vpnHa300UserFailoverSoakReport'));
  const highAvailabilityRequirement = result.product_requirement_live_evidence_readiness.find((item) => item.id === 'high-availability-300-users');
  assert.equal(highAvailabilityRequirement.result, 'fail');
  assert.ok(highAvailabilityRequirement.failing_live_evidence.includes('vpnHa300UserFailoverSoakReport'));
  assert.equal(result.production_stop_conditions, 10);
  assert.ok(result.production_stop_conditions_failed >= 1);
  assert.equal(result.product_requirements, 8);
  assert.ok(result.product_requirements_failed >= 1);
  assert.ok(result.failed_check_count >= 7);
});

test('production dossier live-evidence readiness rejects generation manifest/signature-report drift', async () => {
  const inputs = await makeCompletedInputs({
    mismatchedGenerationSignatureArtifact: true,
    mismatchedGenerationKeyId: true,
    mismatchedSignatureReportArtifactPath: true,
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });
  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(
    names.includes(
      'windowsClientProductionPromotionReport generation entry detached signature artifact matches signature verification report',
    ),
  );
  assert.ok(names.includes('windowsClientProductionPromotionReport generation entry keyId matches signature verification report'));
  assert.ok(names.includes('windowsClientProductionPromotionReport signature verification report artifact path matches dossier'));
});

test('production dossier live-evidence readiness rejects signature reports from another site', async () => {
  const inputs = await makeCompletedInputs({
    mismatchedSignatureReportSite: true,
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });
  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(names.includes('windowsClientProductionPromotionReport signature verification report matches dossier site'));
  const promotionRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientProductionPromotionReport');
  assert.equal(promotionRecord.result, 'fail');
});

test('production dossier live-evidence readiness rejects signature report key IDs not accepted for signer', async () => {
  const inputs = await makeCompletedInputs({
    unacceptedSignatureReportKeyId: true,
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });
  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(names.includes('windowsClientProductionPromotionReport signature verification report keyId is accepted for signer'));
  const promotionRecord = result.live_acceptance_evidence.find((item) => item.name === 'windowsClientProductionPromotionReport');
  assert.equal(promotionRecord.result, 'fail');
  assert.ok(!names.includes('windowsClientProductionPromotionReport generation entry keyId matches signature verification report'));
});

test('production dossier live-evidence readiness rejects static/demo or secret-like artifact paths reported by signature reports', async () => {
  const inputs = await makeCompletedInputs({
    staticDemoReportedArtifactPath: true,
    secretLikeReportedArtifactPath: true,
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });
  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(names.includes('windowsClientAppGuardDnsReport signature verification report artifact path matches dossier'));
  assert.ok(names.includes('windowsClientAppGuardDnsReport signature verification report artifact path does not look static/demo/proof-pack/test'));
  assert.ok(names.includes('windowsClientTpmWfpBypassReport signature verification report artifact path matches dossier'));
  assert.ok(names.includes('windowsClientTpmWfpBypassReport signature verification report artifact path does not imply secret material'));
});

test('production dossier live-evidence readiness rejects stale, future, and invalid evidence timestamps', async () => {
  const inputs = await makeCompletedInputs({
    staleAcceptedAt: true,
    futureAcceptedAt: true,
    invalidAcceptedAt: true,
    staleSignatureReport: true,
  });
  const result = await buildProductionDossierLiveEvidenceReadiness({
    dossierPath: inputs.dossierPath,
    artifactRoot: inputs.artifactRoot,
    signerPolicyPath: inputs.signerPolicyPath,
    signatureReportPolicyPath: inputs.signaturePolicyPath,
    generationManifestPath: inputs.generationManifestPath,
    requireNoSentinels: true,
  });
  assert.equal(result.result, 'fail');
  const names = result.failed_checks.map((check) => check.name);
  assert.ok(names.includes('strongSwanIpsecTargetPacketPathReport acceptedAtUtc is a valid UTC timestamp'));
  assert.ok(names.includes('linuxGatewayFirewallTargetHostReport acceptedAtUtc is not in the future'));
  assert.ok(names.includes('vpnHa300UserFailoverSoakReport acceptedAtUtc is within maximumEvidenceAgeDays'));
  assert.ok(names.includes('windowsClientAppGuardDnsReport signature verification report verifiedAtUtc is within maximumSignatureReportAgeDays'));
  assert.ok(names.includes('production stop condition 6 live evidence is ready'));
  const stopCondition6 = result.production_stop_condition_live_evidence_coverage.find((item) => item.number === 6);
  assert.equal(stopCondition6.result, 'fail');
  assert.ok(stopCondition6.failing_live_evidence.includes('vpnHa300UserFailoverSoakReport'));
});

test('production dossier live-evidence readiness CLI writes report and exits nonzero on incomplete evidence', async () => {
  const inputs = await makeCompletedInputs({ missingLiveArtifact: true });
  const scriptPath = fileURLToPath(new URL('../assurance/write-production-dossier-live-evidence-readiness.mjs', import.meta.url));
  const outputPath = join(dirname(inputs.dossierPath), 'readiness-cli.json');
  await assert.rejects(
    async () => execFileAsync('node', [
      scriptPath,
      '--dossier',
      inputs.dossierPath,
      '--artifact-root',
      inputs.artifactRoot,
      '--signer-policy',
      inputs.signerPolicyPath,
      '--signature-report-policy',
      inputs.signaturePolicyPath,
      '--generation-manifest',
      inputs.generationManifestPath,
      '--output',
      outputPath,
      '--require-no-sentinels',
    ]),
    (error) => {
      assert.match(error.stdout, /"result":"fail"/u);
      return true;
    },
  );
  const written = JSON.parse(await readFile(outputPath, 'utf8'));
  assert.equal(written.result, 'fail');
});
