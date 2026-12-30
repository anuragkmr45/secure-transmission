import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import nodeTest from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-production-dossier-verification-suite.ps1', import.meta.url));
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
const latestProofPackPath = fileURLToPath(
  new URL('../../deploy/runtime/tunnel/evidence/local-proof-pack-20260727T071220Z', import.meta.url),
);
const optionalPreflightTestName = 'production dossier verification suite summarizes optional production preflight evidence';
const optionalPreflightManifestPath = join(latestProofPackPath, 'demo-evidence-manifest', 'manifest.json');
const optionalPreflightFixtureAvailable = existsSync(optionalPreflightManifestPath);

function test(name, fn) {
  if (!optionalPreflightFixtureAvailable && name === optionalPreflightTestName) {
    return nodeTest(name, {
      skip: 'retained proof-pack manifest fixture is archived outside the cleaned repository; run against the evidence store for live verification',
    }, () => {});
  }
  return nodeTest(name, fn);
}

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

function semanticEvidenceArtifacts(name) {
  return Object.fromEntries(
    semanticEvidenceArtifactNames(name).map((field) => [
      field,
      `semantic-evidence/${name}/${field}.json`,
    ]),
  );
}

function semanticLiveArtifact(name, siteId, evidenceArtifactSha256 = {}) {
  const base = {
    kind: `secure-transmission.${name.replaceAll(/([a-z])([A-Z])/gu, '$1-$2').toLowerCase()}.v1`,
    result: 'pass',
    siteId,
    evidenceName: name,
    fixtureMarker: 'artifact-ok',
    evidenceArtifacts: semanticEvidenceArtifacts(name),
    evidenceArtifactSha256,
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
      ikev2Only: true,
      xfrmReady: true,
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
  return `${JSON.stringify({ ...base, ...(fieldsByName[name] ?? {}) }, null, 2)}\n`;
}

function semanticEvidenceArtifactContent(reportName, artifactName, artifactPath) {
  const passingChecks = [{ name: 'fixture guard passed', passed: true }];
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
    'status page records no Windows MSI is approved for deployment',
    'status page keeps Windows client production boundaries explicit',
    'installer manifest source enforces signed update, rollback fail-closed, and signed elevated uninstall evidence',
  ].map((name) => ({ name, passed: true }));
  const productionIdentityPkiChecks = [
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
  const adminControlPlaneChecks = [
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
  const brokerEdgeMtlsCrlChecks = [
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
  const externalAccessNoBypassChecks = [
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
  const vpnHaTrafficChecks = [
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
  const gatewayFleetLifecycleChecks = [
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
  const windowsClientProductionPromotionChecks = [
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
  const generic = {
    kind: 'secure-transmission.semantic-evidence-artifact.v1',
    result: 'pass',
    reportName,
    artifactName,
    artifactPath,
  };
  const guardResults = {
    kubeadmHaBootstrapGuardResult: {
      kind: 'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1',
      result: 'pass',
      checks: kubeadmHaBootstrapChecks,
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
    },
    onpremDependenciesCommissioningGuardResult: {
      kind: 'secure-transmission.onprem-dependencies-commissioning-guard-result.v1',
      result: 'pass',
      checks: onpremDependenciesCommissioningChecks,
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
    },
    externalHaServicesAcceptanceGuardResult: {
      kind: 'secure-transmission.external-ha-services-acceptance-guard-result.v1',
      result: 'pass',
      checks: externalHaServicesAcceptanceChecks,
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
    },
    productionIdentityPkiAcceptanceGuardResult: {
      kind: 'secure-transmission.production-identity-pki-acceptance-guard-result.v1',
      result: 'pass',
      checks: productionIdentityPkiChecks,
      contract_summary: {
        identity_mfa_requirements: 12,
        device_certificate_requirements: 14,
        admin_user_access_requirements: 10,
        pki_revocation_monitoring_requirements: 8,
        retained_evidence_artifacts: 18,
        unique_retained_evidence_artifacts: 18,
        forbidden_secret_bundle_retained_artifacts: 0,
      },
    },
    brokerEdgeMtlsCrlAcceptanceGuardResult: {
      kind: 'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1',
      result: 'pass',
      checks: brokerEdgeMtlsCrlChecks,
      contract_summary: {
        sni_load_balancer_requirements: 8,
        nginx_mtls_requirements: 9,
        revocation_rollover_requirements: 8,
        retained_evidence_artifacts: 16,
        unique_retained_evidence_artifacts: 16,
        forbidden_secret_bundle_retained_artifacts: 0,
      },
    },
    adminControlPlaneAcceptanceGuardResult: {
      kind: 'secure-transmission.admin-control-plane-acceptance-guard-result.v1',
      result: 'pass',
      checks: adminControlPlaneChecks,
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
    },
    externalAccessContractGuardResult: {
      kind: 'secure-transmission.external-access-contract-guard-result.v1',
      result: 'pass',
      checks: externalAccessNoBypassChecks,
      contract_summary: {
        gateway_endpoints: 4,
        gateway_zones: 3,
        denied_direct_network_classes: 7,
        direct_denial_matrix_entries: 14,
        unique_direct_denial_matrix_entries: 14,
        retained_no_bypass_artifacts: 10,
        unique_retained_no_bypass_artifacts: 10,
        forbidden_secret_material_evidence_artifacts: 0,
        portal_broker_mode: 'l4-tcp-tls-passthrough',
        gateway_advertisement_mode: 'per-gateway-endpoints',
      },
    },
    linuxDataplaneCommissioningGuardResult: {
      kind: 'secure-transmission.linux-dataplane-commissioning-guard-result.v1',
      result: 'pass',
      checks: linuxDataplaneCommissioningChecks,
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
    },
    targetPacketPathBundleVerification: {
      kind: 'secure-transmission.target-packet-path-evidence-bundle-verification.v1',
      result: 'pass',
      checks: passingChecks,
      contract: { retainedEvidenceArtifacts: 23 },
      bundle: { expectedArtifactCount: 23 },
      artifactHashes: Array.from({ length: 23 }, (_, index) => ({ path: `packet-path-artifact-${index}.json`, sha256: digest(`packet-path-${index}`) })),
    },
    vpnHaTrafficAcceptanceGuardResult: {
      kind: 'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1',
      result: 'pass',
      checks: vpnHaTrafficChecks,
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
    },
    gatewayFleetLifecycleAcceptanceGuardResult: {
      kind: 'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1',
      result: 'pass',
      checks: gatewayFleetLifecycleChecks,
      contract_summary: {
        fleet_topology_requirements: 5,
        admin_lifecycle_requirements: 8,
        readiness_lease_capacity_requirements: 8,
        heartbeat_interval_maximum_seconds: 5,
        lease_maximum_seconds: 15,
        failover_policy_requirements: 7,
        retained_evidence_artifacts: 14,
        unique_retained_evidence_artifacts: 14,
        forbidden_secret_material_evidence_artifacts: 0,
      },
    },
    windowsClientReleaseAcceptanceGuardResult: {
      kind: 'secure-transmission.windows-client-release-acceptance-guard-result.v1',
      result: 'pass',
      checks: windowsClientReleaseChecks,
      contract_summary: {
        package_acceptance_requirements: 10,
        identity_certificate_acceptance_requirements: 8,
        network_bypass_acceptance_requirements: 8,
        tunnel_acceptance_requirements: 8,
        retained_evidence_artifacts: 12,
        unique_retained_evidence_artifacts: 12,
        forbidden_secret_bundle_retained_artifacts: 0,
      },
    },
    windowsInstallerEnrollmentAcceptanceGuardResult: {
      kind: 'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1',
      result: 'pass',
      checks: windowsClientInstallerEnrollmentChecks,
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
    },
    windowsClientAppGuardDnsAcceptanceGuardResult: {
      kind: 'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1',
      result: 'pass',
      checks: windowsClientAppGuardDnsChecks,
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
    },
    windowsClientBypassAcceptanceGuardResult: {
      kind: 'secure-transmission.windows-client-bypass-acceptance-guard-result.v1',
      result: 'pass',
      checks: windowsClientBypassChecks,
      contract_summary: {
        target_matrix_requirements: 6,
        wfp_network_bypass_requirements: 12,
        identity_certificate_tunnel_requirements: 6,
        installer_operations_requirements: 6,
        retained_evidence_artifacts: 18,
        unique_retained_evidence_artifacts: 18,
        forbidden_secret_bundle_retained_artifacts: 0,
      },
    },
    windowsClientProductionPromotionGuardResult: {
      kind: 'secure-transmission.windows-client-production-promotion-guard-result.v1',
      result: 'pass',
      checks: windowsClientProductionPromotionChecks,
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
    },
    operationsResilienceAcceptanceGuardResult: {
      kind: 'secure-transmission.operations-resilience-acceptance-guard-result.v1',
      result: 'pass',
      checks: operationsResilienceAcceptanceChecks,
      contract_summary: {
        observability_audit_requirements: 8,
        backup_restore_requirements: 8,
        rollback_break_glass_requirements: 8,
        support_incident_requirements: 6,
        retained_evidence_artifacts: 11,
        unique_retained_evidence_artifacts: 11,
        forbidden_secret_bundle_retained_artifacts: 0,
      },
    },
    securityAssuranceAcceptanceGuardResult: {
      kind: 'secure-transmission.security-assurance-acceptance-guard-result.v1',
      result: 'pass',
      checks: securityAssuranceAcceptanceChecks,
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
    },
    offlineSupplyChainAcceptanceGuardResult: {
      kind: 'secure-transmission.offline-supply-chain-acceptance-guard-result.v1',
      result: 'pass',
      checks: offlineSupplyChainAcceptanceChecks,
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
    },
  };

  return `${JSON.stringify(guardResults[artifactName] ?? generic, null, 2)}\n`;
}

async function writeArtifact(root, relativePath, content) {
  const fullPath = join(root, relativePath);
  await mkdir(join(fullPath, '..'), { recursive: true });
  await writeFile(fullPath, content);
  return digest(content);
}

async function writeFakeVerifier(root) {
  const verifier = join(root, 'fake-verifier.mjs');
  await writeFile(
    verifier,
    `import { readFileSync } from 'node:fs';
const [artifact, signature, keyId] = process.argv.slice(2);
if (!artifact || !signature || !keyId) process.exit(10);
if (!readFileSync(artifact, 'utf8').includes('artifact-ok')) process.exit(11);
if (!readFileSync(signature, 'utf8').includes(keyId)) process.exit(12);
process.stdout.write('verified');
`,
  );
  return verifier;
}

async function makeCompletedInputs(options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'st-dossier-suite-'));
  const artifactRoot = join(root, 'artifacts');
  await mkdir(artifactRoot, { recursive: true });
  const dossier = JSON.parse(await readFile(dossierExamplePath, 'utf8'));
  const signerPolicy = JSON.parse(await readFile(signerPolicyExamplePath, 'utf8'));
  const signaturePolicy = JSON.parse(await readFile(signaturePolicyExamplePath, 'utf8'));
  const generation = JSON.parse(await readFile(generationExamplePath, 'utf8'));
  const verifier = await writeFakeVerifier(root);
  const now = new Date().toISOString();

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
  signerPolicy.maximumEvidenceAgeDays = 45;
  signaturePolicy.siteId = dossier.site.siteId;
  signaturePolicy.maximumSignatureReportAgeDays = 7;
  signaturePolicy.acceptedVerificationTools = ['node-test-verifier'];
  signaturePolicy.acceptedSignerKeyIds = {};
  generation.siteId = dossier.site.siteId;
  generation.verifierDefaults = {
    verificationTool: 'node-test-verifier',
    verifierPath: process.execPath,
    verifierArgumentsJson: JSON.stringify([verifier, '{artifact}', '{signature}', '{keyId}']),
    verifierTimeoutSeconds: 60,
  };

  for (const role of Object.keys(signerPolicy.ownerPrincipalsByRole)) {
    const principal = principalForRole(role);
    signerPolicy.ownerPrincipalsByRole[role] = [principal];
    signaturePolicy.acceptedSignerKeyIds[principal] = [keyIdForPrincipal(principal)];
  }

  for (const key of Object.keys(dossier.staticGuardEvidenceRequired)) {
    const path = `static/${key}.json`;
    dossier.staticGuardEvidenceRequired[key] = path;
    const payload =
      key === 'localProofPackSummary'
        ? { kind: 'secure-transmission.local-proof-pack.v1', result: 'success' }
        : key === 'demoEvidenceManifest'
          ? { kind: 'secure-transmission.demo-evidence-manifest.v1', artifacts: [] }
          : { kind: `secure-transmission.${key}.evidence.v1`, result: 'pass', checks: [{ name: 'fixture guard passed', passed: true }] };
    await writeArtifact(artifactRoot, path, `${JSON.stringify(payload, null, 2)}\n`);
  }

  for (const [name, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired)) {
    const roles = signerPolicy.liveEvidenceSignerRoles[name];
    assert.ok(roles, `missing mapping for ${name}`);
    const signedBy = principalForRole(roles[0]);
    const keyId = keyIdForPrincipal(signedBy);
    const artifact = `live/${name}.json`;
    const signatureArtifact = `detached-signatures/${name}.sig`;
    const reportArtifact = `signature-reports/${name}.json`;
    const semanticArtifactSha256 = {};
    for (const [artifactName, artifactPath] of Object.entries(semanticEvidenceArtifacts(name))) {
      semanticArtifactSha256[artifactName] = await writeArtifact(
        artifactRoot,
        artifactPath,
        semanticEvidenceArtifactContent(name, artifactName, artifactPath),
      );
    }
    const artifactSha256 = await writeArtifact(
      artifactRoot,
      artifact,
      semanticLiveArtifact(name, dossier.site.siteId, semanticArtifactSha256),
    );
    await writeArtifact(artifactRoot, signatureArtifact, `detached signature ${keyId}`);
    evidence.id = `signed-report-${name}`;
    evidence.artifact = artifact;
    evidence.sha256 = artifactSha256;
    evidence.signature = reportArtifact;
    evidence.signedBy = signedBy;
    evidence.acceptedAtUtc = now;
    evidence.result = 'pass';
    generation.reports[name] = {
      signatureArtifact,
      keyId,
    };
  }

  for (const artifact of dossier.retainedProductionDossierArtifacts) {
    await writeArtifact(artifactRoot, artifact, `retained ${artifact}`);
  }
  await writeArtifact(artifactRoot, 'production-acceptance-dossier.json', 'retained dossier placeholder');

  if (options.corruptGeneration) {
    delete generation.reports.vpnHa300UserFailoverSoakReport;
  }

  const dossierPath = join(root, 'production-acceptance-dossier.site.json');
  const signerPolicyPath = join(root, 'production-dossier-signer-policy.site.json');
  const signaturePolicyPath = join(root, 'production-dossier-signature-report-policy.site.json');
  const generationManifestPath = join(root, 'production-dossier-signature-report-generation.site.json');
  const outputDirectory = join(root, 'suite-output');
  await writeFile(dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  await writeFile(signerPolicyPath, `${JSON.stringify(signerPolicy, null, 2)}\n`);
  await writeFile(signaturePolicyPath, `${JSON.stringify(signaturePolicy, null, 2)}\n`);
  await writeFile(generationManifestPath, `${JSON.stringify(generation, null, 2)}\n`);
  return { artifactRoot, dossierPath, signerPolicyPath, signaturePolicyPath, generationManifestPath, outputDirectory };
}

async function runSignatureReportGeneration(inputs, outputPath = join(inputs.outputDirectory, '..', 'pre-generated-signature-reports.json')) {
  const { stdout } = await execFileAsync('powershell.exe', [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    fileURLToPath(new URL('../assurance/write-production-dossier-signature-report-set.ps1', import.meta.url)),
    '-DossierPath',
    inputs.dossierPath,
    '-GenerationManifestPath',
    inputs.generationManifestPath,
    '-ArtifactRoot',
    inputs.artifactRoot,
    '-OutputPath',
    outputPath,
  ]);
  return JSON.parse(stdout);
}

async function runSuite(inputs, extra = [], options = {}) {
  const includeGeneration = options.includeGeneration ?? true;
  const artifactRoot = options.artifactRoot ?? inputs.artifactRoot;
  const args = [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    scriptPath,
    '-DossierPath',
    inputs.dossierPath,
    '-ArtifactRoot',
    artifactRoot,
    '-SignerPolicyPath',
    inputs.signerPolicyPath,
    '-SignatureReportPolicyPath',
    inputs.signaturePolicyPath,
  ];
  if (includeGeneration) {
    args.push('-SignatureReportGenerationManifestPath', inputs.generationManifestPath);
  }
  args.push('-OutputDirectory', inputs.outputDirectory, ...extra);
  const { stdout } = await execFileAsync('powershell.exe', [
    ...args,
  ]);
  return JSON.parse(stdout);
}

test('production dossier verification suite orchestrates generation, custody, signer, and signature gates', async () => {
  const inputs = await makeCompletedInputs();
  const result = await runSuite(inputs);
  assert.equal(result.kind, 'secure-transmission.production-dossier-verification-suite.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.step_count, 7);
  assert.ok(result.production_acceptance_dossier_guard_check_count >= 60);
  assert.equal(result.production_acceptance_dossier_guard_production_stop_conditions, 10);
  assert.equal(result.production_acceptance_dossier_guard_unmapped_stop_conditions, 0);
  assert.equal(result.production_acceptance_dossier_guard_duplicate_stop_condition_numbers, 0);
  assert.equal(result.production_acceptance_dossier_guard_stop_condition_live_evidence_links, 36);
  assert.equal(result.production_acceptance_dossier_guard_stop_condition_static_guard_links, 31);
  assert.equal(result.production_acceptance_dossier_guard_stop_condition_invariant_links, 19);
  assert.equal(result.production_acceptance_dossier_guard_stop_condition_retained_artifact_links, 26);
  assert.ok(result.production_acceptance_dossier_guard_retained_artifacts >= 51);
  assert.equal(result.live_evidence_readiness_live_acceptance_evidence_count, 24);
  assert.equal(result.live_evidence_readiness_production_stop_conditions, 10);
  assert.equal(result.live_evidence_readiness_production_stop_conditions_ready, 10);
  assert.equal(result.live_evidence_readiness_production_stop_conditions_failed, 0);
  assert.equal(result.live_evidence_readiness_product_requirements, 8);
  assert.equal(result.live_evidence_readiness_product_requirements_ready, 8);
  assert.equal(result.live_evidence_readiness_product_requirements_failed, 0);
  assert.equal(result.production_promotion_preflight_check_count, null);
  assert.equal(result.production_promotion_preflight_synthetic_negative_cases, null);
  assert.deepEqual(
    result.steps.map((step) => step.name),
    [
      'production_acceptance_dossier_guard',
      'static_guard_evidence',
      'signature_report_generation',
      'live_evidence_readiness',
      'artifact_custody',
      'signer_policy',
      'signature_reports',
    ],
  );
  assert.ok(result.steps.every((step) => step.result === 'pass'));

  const summary = JSON.parse((await readFile(join(inputs.outputDirectory, 'summary.json'), 'utf8')).replace(/^\uFEFF/u, ''));
  assert.equal(summary.step_count, 7);
  assert.ok(summary.production_acceptance_dossier_guard_check_count >= 60);
  assert.equal(summary.production_acceptance_dossier_guard_production_stop_conditions, 10);
  assert.equal(summary.production_acceptance_dossier_guard_unmapped_stop_conditions, 0);
  assert.equal(summary.live_evidence_readiness_production_stop_conditions_ready, 10);
  assert.equal(summary.live_evidence_readiness_product_requirements_ready, 8);
});

test('production dossier verification suite can assemble a pre-signed artifact root before verification', async () => {
  const inputs = await makeCompletedInputs();
  const generation = await runSignatureReportGeneration(inputs);
  assert.equal(generation.result, 'pass');
  const assembledArtifactRoot = join(inputs.outputDirectory, '..', 'assembled-artifacts');
  const result = await runSuite(
    inputs,
    ['-ArtifactSourceDirectory', inputs.artifactRoot],
    { includeGeneration: false, artifactRoot: assembledArtifactRoot },
  );

  assert.equal(result.result, 'pass');
  assert.equal(result.artifact_set_assembly_requested, true);
  assert.equal(result.step_count, 7);
  assert.deepEqual(
    result.steps.map((step) => step.name),
    [
      'production_acceptance_dossier_guard',
      'artifact_set_assembly',
      'static_guard_evidence',
      'live_evidence_readiness',
      'artifact_custody',
      'signer_policy',
      'signature_reports',
    ],
  );
  assert.equal(result.artifact_root, assembledArtifactRoot);
  assert.ok(result.artifact_set_assembly.path.endsWith('artifact-set-assembly.json'));
  assert.ok(result.artifact_set_assembly_custody.path.endsWith('artifact-set-assembly-custody.json'));
  assert.deepEqual(result.artifact_source_directories, [inputs.artifactRoot]);
});

test('production dossier verification suite rejects artifact assembly combined with signature report generation', async () => {
  const inputs = await makeCompletedInputs();
  await assert.rejects(
    runSuite(inputs, ['-ArtifactSourceDirectory', inputs.artifactRoot]),
    /ArtifactSourceDirectory assembly requires pre-generated signature reports/u,
  );
});

test(optionalPreflightTestName, async () => {
  const inputs = await makeCompletedInputs();
  const manifestPath = optionalPreflightManifestPath;
  const manifestSource = await readFile(manifestPath, 'utf8');
  const manifestSha256 = digest(manifestSource);
  const siteValuesPath = join(inputs.outputDirectory, '..', 'site-values.yaml');
  const externalAccessContractPath = join(inputs.outputDirectory, '..', 'external-access-commissioning.site.json');
  const offlineLockPath = join(inputs.outputDirectory, '..', 'artifacts.lock.tsv');
  const siteWorkbookPath = join(inputs.outputDirectory, '..', 'site-workbook.site.json');
  const dossier = JSON.parse(await readFile(inputs.dossierPath, 'utf8'));
  dossier.site.acceptanceEvidenceManifestSha256 = manifestSha256;
  dossier.releaseCandidate.demoEvidenceManifestSha256 = manifestSha256;
  const imageDigests = {
    api: `sha256:${'1'.repeat(64)}`,
    web: `sha256:${'2'.repeat(64)}`,
    firewall: `sha256:${'3'.repeat(64)}`,
    gateway: `sha256:${'4'.repeat(64)}`,
  };
  const imageReferences = {
    api: `registry.internal.example/secure-transmission/api@${imageDigests.api}`,
    web: `registry.internal.example/secure-transmission/web@${imageDigests.web}`,
    firewall: `registry.internal.example/secure-transmission/firewall@${imageDigests.firewall}`,
    gateway: `registry.internal.example/secure-transmission/gateway@${imageDigests.gateway}`,
  };
  await writeFile(inputs.dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  await writeFile(
    siteValuesPath,
    `deploymentStage: production
acceptanceEvidenceId: ${dossier.site.acceptanceEvidenceId}
acceptanceEvidenceManifestSha256: ${manifestSha256}
images:
  api: ${imageReferences.api}
  web: ${imageReferences.web}
  firewall: ${imageReferences.firewall}
  gateway: ${imageReferences.gateway}
sitePrerequisites:
  externalApiLoadBalancerReady: true
  cniNetworkPolicyEnforcementValidated: true
  postgresHAReady: true
  caHAReady: true
  idpMfaHAReady: true
  dnsNtpHAReady: true
  offlineRegistryReady: true
  noBypassRoutingValidated: true
public:
  adminPortalAllowedCidrs:
    - 192.0.2.0/24
tunnelBroker:
  gatewayIds:
    - vpn-gw-a
    - vpn-gw-b
    - vpn-gw-c
    - vpn-gw-d
  gatewayPools:
    - vpn-gw-a=10.250.0.0/24
    - vpn-gw-b=10.250.1.0/24
    - vpn-gw-c=10.250.2.0/24
    - vpn-gw-d=10.250.3.0/24
  gatewayEndpoints:
    - vpn-gw-a=ikev2://10.10.10.11:500
    - vpn-gw-b=ikev2://10.10.10.12:500
    - vpn-gw-c=ikev2://10.10.10.13:500
    - vpn-gw-d=ikev2://10.10.10.14:500
capacity:
  acceptanceConcurrentSessions: 300
  minimumGatewayNodes: 4
  sessionsPerGatewayNode: 100
  maxConcurrentAuthorizationsPerGateway: 100
  requireNPlusOne: true
dataPlane:
  kubernetesManaged: false
  nodeResidentSystemdFirewallInstalled: true
`,
  );
  await writeFile(
    externalAccessContractPath,
    `${JSON.stringify({
      kind: 'secure-transmission.external-access-commissioning.v1',
      portalBrokerLoadBalancer: {
        mode: 'l4-tcp-tls-passthrough',
        preserveSni: true,
        tlsTermination: false,
        reencryptTls: false,
        rejectsUnapprovedSourceCidrs: true,
        allowedSourceCidrs: ['192.0.2.0/24'],
      },
      protectedApplicationNoBypass: {
        applicationVipRouting: 'behind-gateway-firewall-only',
        backendAllowedSource: 'protected-gateway-firewall-path-only',
        requiresBackendFirewallDefaultDrop: true,
        requiresBackendHostFirewallDefaultDrop: true,
        requiresLoadBalancerSourceIpPreservation: true,
        requiresPhysicalOrUpstreamAclEvidence: true,
        requiresNegativeConnectionTests: true,
      },
    }, null, 2)}\n`,
  );
  await writeFile(
    offlineLockPath,
    [
      ['image', 'secure-transmission-api', 'images/secure-transmission-api.oci.tar', 'a'.repeat(64), imageReferences.api, imageDigests.api],
      ['image', 'secure-transmission-web', 'images/secure-transmission-web.oci.tar', 'b'.repeat(64), imageReferences.web, imageDigests.web],
      ['image', 'secure-transmission-firewall', 'images/secure-transmission-firewall.oci.tar', 'c'.repeat(64), imageReferences.firewall, imageDigests.firewall],
      ['image', 'secure-transmission-gateway', 'images/secure-transmission-gateway.oci.tar', 'd'.repeat(64), imageReferences.gateway, imageDigests.gateway],
    ].map((row) => row.join('\t')).join('\n') + '\n',
  );
  await writeFile(
    siteWorkbookPath,
    `${JSON.stringify({
      schema_version: 1,
      site: {
        id: 'suite-onprem-site',
        environment: 'production',
        maintenance_window: 'Sun 02:00-04:00Z',
        air_gap_import_process: 'offline-media-chain-proof',
      },
      network: {
        management_cidrs: ['192.0.2.0/24'],
      },
      availability: {
        mode: 'external_failure_domains',
        failure_domains: ['zone-a', 'zone-b', 'zone-c'],
      },
      database: {
        mode: 'external_ha_postgresql',
        tls_mode: 'verify-full',
        tls_server_name: 'postgres-ha.internal.example',
      },
      trust_services: {
        vpn_gateway: {
          sessions_per_instance: 100,
          instances: [
            { id: 'vpn-gw-a', endpoint: 'ikev2://10.10.10.11:500', failure_domain: 'zone-a' },
            { id: 'vpn-gw-b', endpoint: 'ikev2://10.10.10.12:500', failure_domain: 'zone-b' },
            { id: 'vpn-gw-c', endpoint: 'ikev2://10.10.10.13:500', failure_domain: 'zone-c' },
            { id: 'vpn-gw-d', endpoint: 'ikev2://10.10.10.14:500', failure_domain: 'zone-a' },
          ],
        },
      },
      integrations: {
        firewall: {
          instances: [
            { id: 'fw-a', paired_gateway_id: 'vpn-gw-a', endpoint: 'fw-a.example.test', failure_domain: 'zone-a' },
            { id: 'fw-b', paired_gateway_id: 'vpn-gw-b', endpoint: 'fw-b.example.test', failure_domain: 'zone-b' },
            { id: 'fw-c', paired_gateway_id: 'vpn-gw-c', endpoint: 'fw-c.example.test', failure_domain: 'zone-c' },
            { id: 'fw-d', paired_gateway_id: 'vpn-gw-d', endpoint: 'fw-d.example.test', failure_domain: 'zone-a' },
          ],
        },
      },
    }, null, 2)}\n`,
  );

  const result = await runSuite(inputs, ['-SiteValuesPath', siteValuesPath, '-ExternalAccessContractPath', externalAccessContractPath, '-OfflineLockPath', offlineLockPath, '-EvidenceManifestPath', manifestPath, '-SiteWorkbookPath', siteWorkbookPath]);
  assert.equal(result.result, 'pass');
  assert.equal(result.production_promotion_preflight_requested, true);
  assert.equal(result.step_count, 8);
  assert.equal(result.live_evidence_readiness_production_stop_conditions_ready, 10);
  assert.equal(result.live_evidence_readiness_product_requirements_ready, 8);
  assert.ok(result.production_promotion_preflight_check_count >= 31);
  assert.ok(result.production_promotion_preflight_synthetic_negative_cases >= 10);
  assert.ok(result.steps.some((step) => step.name === 'production_promotion_preflight'));
  assert.equal(result.evidence_manifest.path, manifestPath);
  assert.equal(result.external_access_contract.path, externalAccessContractPath);
  assert.equal(result.offline_lock.path, offlineLockPath);
  assert.equal(result.site_workbook.path, siteWorkbookPath);
});

test('production dossier verification suite rejects failed proof-pack directory evidence manifest inputs', async () => {
  const inputs = await makeCompletedInputs();
  const proofPackDirectory = join(inputs.outputDirectory, '..', 'failed-local-proof-pack-fixture');
  const embeddedManifestDirectory = join(proofPackDirectory, 'demo-evidence-manifest');
  await mkdir(embeddedManifestDirectory, { recursive: true });
  await writeFile(
    join(embeddedManifestDirectory, 'manifest.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.demo-evidence-manifest.v1',
      generated_at_utc: '2026-07-24T00:00:00Z',
      artifact_count: 40,
      proof_boundary: 'failed suite fixture manifest',
    }, null, 2)}\n`,
  );
  await writeFile(
    join(proofPackDirectory, 'summary.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.local-proof-pack.v1',
      result: 'failed',
    }, null, 2)}\n`,
  );

  await assert.rejects(
    runSuite(inputs, [
      '-SiteValuesPath',
      inputs.dossierPath,
      '-ExternalAccessContractPath',
      inputs.dossierPath,
      '-OfflineLockPath',
      inputs.dossierPath,
      '-EvidenceManifestPath',
      proofPackDirectory,
    ]),
    /summary\.json did not report success/u,
  );
});

test('production dossier verification suite rejects weak successful proof-pack directory summaries', async () => {
  const inputs = await makeCompletedInputs();
  const proofPackDirectory = join(inputs.outputDirectory, '..', 'weak-local-proof-pack-fixture');
  const embeddedManifestDirectory = join(proofPackDirectory, 'demo-evidence-manifest');
  await mkdir(embeddedManifestDirectory, { recursive: true });
  const manifestSource = `${JSON.stringify({
    kind: 'secure-transmission.demo-evidence-manifest.v1',
    generated_at_utc: '2026-07-24T00:00:00Z',
    artifact_count: 40,
    proof_boundary: 'weak suite fixture manifest',
  }, null, 2)}\n`;
  const manifestPath = join(embeddedManifestDirectory, 'manifest.json');
  await writeFile(manifestPath, manifestSource);
  await writeFile(
    join(proofPackDirectory, 'summary.json'),
    `${JSON.stringify({
      kind: 'secure-transmission.local-proof-pack.v1',
      result: 'success',
      manifest: {
        path: manifestPath,
        sha256: digest(manifestSource),
      },
      artifact_count: 40,
    }, null, 2)}\n`,
  );

  await assert.rejects(
    runSuite(inputs, [
      '-SiteValuesPath',
      inputs.dossierPath,
      '-ExternalAccessContractPath',
      inputs.dossierPath,
      '-OfflineLockPath',
      inputs.dossierPath,
      '-EvidenceManifestPath',
      proofPackDirectory,
      '-SiteWorkbookPath',
      inputs.dossierPath,
    ]),
    /Local proof-pack summary retained too few\s+artifacts for a full Helm-render IPsec proof pack/u,
  );
});

test('production dossier verification suite rejects partial preflight inputs', async () => {
  const inputs = await makeCompletedInputs();
  await assert.rejects(runSuite(inputs, ['-SiteValuesPath', inputs.dossierPath]), /SiteValuesPath, ExternalAccessContractPath, OfflineLockPath, EvidenceManifestPath, and SiteWorkbookPath/u);
});

test('production dossier verification suite surfaces batch signature generation failures', async () => {
  const inputs = await makeCompletedInputs({ corruptGeneration: true });
  await assert.rejects(runSuite(inputs), /signature report set writer failed|missing live evidence 'vpnHa300UserFailoverSoakReport'/u);
});

test('production dossier verification suite source locks orchestrated gates', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.production-dossier-verification-suite\.v1/u);
  assert.match(source, /ArtifactSourceDirectory/u);
  assert.match(source, /artifact_set_assembly_requested/u);
  assert.match(source, /assemble-production-dossier-artifact-set\.mjs/u);
  assert.match(source, /artifact_set_assembly/u);
  assert.match(source, /artifact-set-assembly-custody/u);
  assert.match(source, /ArtifactSourceDirectory assembly requires pre-generated signature reports/u);
  assert.match(source, /Production dossier artifact-set assembly copied artifact count mismatch/u);
  assert.match(source, /run-production-acceptance-dossier-guard\.mjs/u);
  assert.match(source, /production_acceptance_dossier_guard/u);
  assert.match(source, /production_acceptance_dossier_guard_check_count/u);
  assert.match(source, /production_acceptance_dossier_guard_production_stop_conditions/u);
  assert.match(source, /production_acceptance_dossier_guard_unmapped_stop_conditions/u);
  assert.match(source, /production_acceptance_dossier_guard_duplicate_stop_condition_numbers/u);
  assert.match(source, /production_acceptance_dossier_guard_stop_condition_live_evidence_links/u);
  assert.match(source, /production_acceptance_dossier_guard_stop_condition_static_guard_links/u);
  assert.match(source, /production_acceptance_dossier_guard_stop_condition_invariant_links/u);
  assert.match(source, /production_acceptance_dossier_guard_stop_condition_retained_artifact_links/u);
  assert.match(source, /Production acceptance dossier guard retained fewer than 60 checks/u);
  assert.match(source, /Production acceptance dossier guard retained fewer than ten production stop conditions/u);
  assert.match(source, /Production acceptance dossier guard retained unmapped production stop conditions/u);
  assert.match(source, /Production acceptance dossier guard retained duplicate production stop-condition numbers/u);
  assert.match(source, /Production acceptance dossier guard retained too few stop-condition live-evidence links/u);
  assert.match(source, /Production acceptance dossier guard did not retain the stop-condition coverage source check/u);
  assert.match(source, /verify-production-dossier-static-guard-evidence\.ps1/u);
  assert.match(source, /write-production-dossier-live-evidence-readiness\.mjs/u);
  assert.match(source, /live_evidence_readiness/u);
  assert.match(source, /production-dossier-live-evidence-readiness\.json/u);
  assert.match(source, /Production dossier live-evidence readiness did not pass/u);
  assert.match(source, /live_evidence_readiness_production_stop_conditions_ready/u);
  assert.match(source, /live_evidence_readiness_product_requirements_ready/u);
  assert.match(source, /Production dossier live-evidence readiness did not mark all eight product requirements ready/u);
  assert.match(source, /live-evidence readiness with ten production stop-condition counters and eight product-requirement readiness counters/u);
  assert.match(source, /write-production-dossier-signature-report-set\.ps1/u);
  assert.match(source, /verify-production-dossier-artifact-custody\.ps1/u);
  assert.match(source, /verify-production-dossier-signer-policy\.ps1/u);
  assert.match(source, /verify-production-dossier-signature-reports\.ps1/u);
  assert.match(source, /run-production-promotion-preflight-guard\.mjs/u);
  assert.match(source, /ExternalAccessContractPath/u);
  assert.match(source, /--external-access-contract/u);
  assert.match(source, /OfflineLockPath/u);
  assert.match(source, /--offline-lock/u);
  assert.match(source, /offline_lock/u);
  assert.match(source, /SiteWorkbookPath/u);
  assert.match(source, /--site-workbook/u);
  assert.match(source, /site_workbook/u);
  assert.match(source, /Resolve-EvidenceManifestPath/u);
  assert.match(source, /demo-evidence-manifest\\manifest\.json/u);
  assert.match(source, /Proof-pack directory requires summary\.json with result: success/u);
  assert.match(source, /secure-transmission\.local-proof-pack\.v1/u);
  assert.match(source, /summary\.json did not report success/u);
  assert.match(source, /verify-local-proof-pack-summary\.ps1/u);
  assert.match(source, /local proof-pack summary verifier/u);
  assert.match(source, /Proof-pack directory summary verification did not pass before using embedded evidence manifest/u);
  assert.match(source, /Proof-pack directory summary verification retained too few artifacts before using embedded evidence manifest/u);
  assert.match(source, /Proof-pack directory summary verification lacked Kubernetes HA render evidence/u);
  assert.match(source, /Proof-pack directory summary verification lacked Kubernetes production guard evidence/u);
  assert.match(source, /Proof-pack directory summary verification lacked production acceptance dossier guard stop-condition evidence/u);
  assert.match(source, /Proof-pack directory summary verification did not retain all ten production stop conditions/u);
  assert.match(source, /Proof-pack directory summary verification retained unmapped production stop conditions/u);
  assert.match(source, /production_promotion_preflight_check_count/u);
  assert.match(source, /Production promotion preflight retained fewer than 31 checks/u);
  assert.match(source, /Production promotion preflight retained fewer than 10 synthetic negative cases/u);
  assert.match(source, /SiteValuesPath, ExternalAccessContractPath, OfflineLockPath, EvidenceManifestPath, and SiteWorkbookPath must be supplied together/u);
});
