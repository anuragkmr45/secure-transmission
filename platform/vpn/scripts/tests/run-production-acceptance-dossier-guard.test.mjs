import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtemp } from 'node:fs/promises';
import { test } from 'node:test';
import { spawn } from 'node:child_process';
import {
  requiredApprovals,
  requiredInvariants,
  requiredLiveEvidence,
  requiredRetainedProductionDossierArtifacts,
  requiredStaticGuardEvidence,
} from '../assurance/production-dossier-contract.mjs';

const scriptPath = fileURLToPath(new URL('../assurance/run-production-acceptance-dossier-guard.mjs', import.meta.url));
const contractSourcePath = fileURLToPath(new URL('../assurance/production-dossier-contract.mjs', import.meta.url));
const contractPath = fileURLToPath(new URL('../../deploy/kubernetes/commissioning/production-acceptance-dossier.example.json', import.meta.url));

test('production acceptance dossier guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-dossier-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await new Promise((resolve) => {
    const child = spawn(process.execPath, [scriptPath, evidencePath], {
      cwd: fileURLToPath(new URL('../..', import.meta.url)),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.production-acceptance-dossier-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.ok(evidence.contract_summary.owner_approvals >= 8);
  assert.ok(evidence.contract_summary.static_guard_evidence_requirements >= 26);
  assert.ok(evidence.contract_summary.live_acceptance_evidence_requirements >= 24);
  assert.ok(evidence.contract_summary.production_invariants >= 13);
  assert.equal(evidence.contract_summary.production_stop_conditions, 10);
  assert.equal(evidence.contract_summary.unmapped_production_stop_conditions, 0);
  assert.equal(evidence.contract_summary.duplicate_production_stop_condition_numbers, 0);
  assert.equal(evidence.contract_summary.product_requirements, 8);
  assert.ok(evidence.contract_summary.product_requirement_static_guard_links >= 35);
  assert.ok(evidence.contract_summary.product_requirement_live_evidence_links >= 30);
  assert.ok(evidence.contract_summary.product_requirement_invariant_links >= 18);
  assert.ok(evidence.contract_summary.product_requirement_retained_artifact_links >= 25);
  assert.ok(evidence.contract_summary.stop_condition_live_evidence_links >= 36);
  assert.ok(evidence.contract_summary.stop_condition_static_guard_links >= 30);
  assert.ok(evidence.contract_summary.stop_condition_retained_artifact_links >= 26);
  assert.ok(evidence.contract_summary.retained_dossier_artifacts >= 52);
  assert.equal(
    evidence.contract_summary.unique_retained_dossier_artifacts,
    evidence.contract_summary.retained_dossier_artifacts,
  );
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_dossier_artifacts, 0);
  assert.equal(evidence.production_stop_condition_coverage.length, 10);
  assert.ok(evidence.production_stop_condition_coverage.every((item) => item.liveEvidence.length > 0));
  assert.equal(evidence.product_requirement_traceability.length, 8);
  assert.ok(evidence.product_requirement_traceability.every((item) => item.staticGuardEvidence.length > 0));
  assert.ok(evidence.product_requirement_traceability.every((item) => item.liveEvidence.length > 0));
  assert.ok(evidence.product_requirement_traceability.every((item) => item.retainedArtifacts.length > 0));
  assert.deepEqual(
    evidence.product_requirement_traceability.map((item) => item.id),
    [
      'admin-controlled-devices-users-applications',
      'no-direct-protected-application-access',
      'no-pfx-passwordless-tpm-enrollment',
      'mfa-user-identity-session-binding',
      'secure-encrypted-tunnel-key-rotation',
      'high-availability-300-users',
      'onprem-kubernetes-ha-and-external-services',
      'offline-production-promotion-custody',
    ],
  );
  assert.ok(evidence.checks.length >= 43);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('production dossier shared contract matches the example dossier keys', async () => {
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));

  assert.deepEqual(Object.keys(contract.staticGuardEvidenceRequired).sort(), [...requiredStaticGuardEvidence].sort());
  assert.deepEqual(Object.keys(contract.liveAcceptanceEvidenceRequired).sort(), [...requiredLiveEvidence].sort());
  assert.deepEqual(Object.keys(contract.signedApprovalsRequired).sort(), [...requiredApprovals].sort());
  assert.deepEqual(Object.keys(contract.productionPromotionInvariantsRequired).sort(), [...requiredInvariants].sort());
  assert.deepEqual(contract.retainedProductionDossierArtifacts.sort(), [...requiredRetainedProductionDossierArtifacts].sort());
  assert.equal(requiredStaticGuardEvidence.length, 26);
  assert.equal(requiredLiveEvidence.length, 24);
  assert.equal(requiredApprovals.length, 8);
  assert.equal(requiredInvariants.length, 13);
  assert.equal(requiredRetainedProductionDossierArtifacts.length, 52);
});

test('production acceptance dossier guard source locks production-promotion invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  const contractSource = await readFile(contractSourcePath, 'utf8');
  assert.match(source, /secure-transmission\.production-acceptance-dossier-guard-result\.v1/u);
  assert.match(source, /production-dossier-contract\.mjs/u);
  assert.match(source, /production-product-requirement-traceability\.mjs/u);
  assert.match(source, /productionProductRequirementTraceability/u);
  assert.match(source, /requiredStaticGuardEvidence/u);
  assert.match(source, /requiredLiveEvidence/u);
  assert.match(source, /requiredApprovals/u);
  assert.match(source, /requiredInvariants/u);
  assert.match(source, /requiredRetainedProductionDossierArtifacts/u);
  assert.match(source, /exactStringSet/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /owner approval keys exactly match the shared production dossier contract/u);
  assert.match(source, /static guard evidence keys exactly match the shared production dossier contract/u);
  assert.match(source, /live acceptance evidence keys exactly match the shared production dossier contract/u);
  assert.match(source, /production promotion invariant keys exactly match the shared production dossier contract/u);
  assert.match(source, /retained dossier artifacts exactly match the shared production dossier contract with no unknown custody entries/u);
  assert.match(source, /shared production dossier contract source owns static guard, live evidence, approval, invariant, and retained-artifact key lists/u);
  assert.match(contractSource, /localProofPackSummary/u);
  assert.match(contractSource, /strongSwanIpsecTargetPacketPathReport/u);
  assert.match(contractSource, /vpnHa300UserFailoverSoakReport/u);
  assert.match(contractSource, /physicalNoBypassMatrixReport/u);
  assert.match(contractSource, /windowsClientProductionPromotionReport/u);
  assert.match(contractSource, /externalHaServicesAcceptanceReport/u);
  assert.match(contractSource, /offlineSupplyChainSignatureSbomReport/u);
  assert.match(contractSource, /threatModelPenetrationTestReport/u);
  assert.match(contractSource, /helmAcceptanceEvidenceManifestSha256MatchesDossier/u);
  assert.match(contractSource, /rollbackAndBreakGlassRunbooksApproved/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /acceptanceEvidenceId/u);
  assert.match(source, /acceptanceEvidenceManifestSha256/u);
  assert.match(contractSource, /helmAcceptanceEvidenceManifestSha256MatchesDossier/u);
  assert.match(source, /productionStopConditionCoverage/u);
  assert.match(source, /production-stop-condition-coverage\.mjs/u);
  assert.match(source, /status page retains exactly ten numbered production stop conditions/u);
  assert.match(source, /production stop-condition coverage maps exactly the ten status blockers/u);
  assert.match(source, /every production stop condition is linked to at least one live evidence record/u);
  assert.match(source, /production stop-condition retained artifacts are present in the dossier/u);
  assert.match(source, /production_stop_condition_coverage/u);
  assert.match(source, /unmapped_production_stop_conditions/u);
  assert.match(source, /duplicate_production_stop_condition_numbers/u);
  assert.match(source, /stop_condition_live_evidence_links/u);
  assert.match(source, /productRequirementTraceability/u);
  assert.match(source, /product requirement traceability matches the shared production product requirement contract/u);
  assert.match(source, /admin-controlled-devices-users-applications/u);
  assert.match(source, /no-direct-protected-application-access/u);
  assert.match(source, /no-pfx-passwordless-tpm-enrollment/u);
  assert.match(source, /mfa-user-identity-session-binding/u);
  assert.match(source, /secure-encrypted-tunnel-key-rotation/u);
  assert.match(source, /high-availability-300-users/u);
  assert.match(source, /onprem-kubernetes-ha-and-external-services/u);
  assert.match(source, /offline-production-promotion-custody/u);
  assert.match(source, /product requirement traceability maps admin\/device\/user\/application control, no-direct-access, no-PFX enrollment, MFA, encrypted tunnel rotation, 300-user HA, on-prem HA, and offline custody promises/u);
  assert.match(source, /product requirement traceability references only known stop conditions, static guards, live evidence, approvals, invariants, and retained artifacts/u);
  assert.match(source, /placeholder_manifest_hash_exit/u);
  assert.match(source, /artifact-count drift rejection/u);
  assert.match(source, /Get-ManifestArtifactRecordCount/u);
  assert.match(source, /Manifest artifact_count/u);
  assert.match(source, /independently verified artifact count/u);
  assert.match(source, /artifactCustodyVerifier/u);
  assert.match(source, /productionDossierArtifactSetAssembler/u);
  assert.match(source, /assemble-production-dossier-artifact-set\.mjs/u);
  assert.match(source, /production-dossier-artifact-set-assembly/u);
  assert.match(source, /exact shared static\/live\/retained contract/u);
  assert.match(source, /production-dossier-contract\.mjs/u);
  assert.match(source, /requiredStaticGuardEvidence/u);
  assert.match(source, /requiredLiveEvidence/u);
  assert.match(source, /requiredRetainedProductionDossierArtifacts/u);
  assert.match(source, /assertExactProductionDossierArtifactContract/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /list must exactly match the shared production dossier contract/u);
  assert.match(source, /duplicate source matches for required production dossier artifact/u);
  assert.match(source, /forbiddenSecretBundlePattern/u);
  assert.match(source, /--allow-non-production-source-directories/u);
  assert.match(source, /commissioned production artifact staging directories/u);
  assert.match(source, /local-proof-pack-\\\[\\\^\\\/\\\]\\\+/u);
  assert.match(source, /must not reference the live report artifact itself/u);
  assert.match(source, /productionDossierLiveEvidenceReadiness/u);
  assert.match(source, /write-production-dossier-live-evidence-readiness\.mjs/u);
  assert.match(source, /production-dossier-live-evidence-readiness/u);
  assert.match(source, /exact shared live-evidence contract drift/u);
  assert.match(source, /semantic critical live-report checks with distinct non-self-referential retained evidence artifacts/u);
  assert.match(source, /semanticLiveEvidenceRequirements/u);
  assert.match(source, /semantic live-evidence artifact records required production booleans/u);
  assert.match(source, /semantic live-evidence artifact records required production thresholds/u);
  assert.match(source, /requiredEvidenceArtifacts/u);
  assert.match(source, /inspectSemanticEvidenceArtifactRefs/u);
  assert.match(source, /semantic live-evidence artifact has evidenceArtifacts map/u);
  assert.match(source, /semantic live-evidence artifact retained evidence artifact paths are unique/u);
  assert.match(source, /is not the live report artifact itself/u);
  assert.match(source, /semantic live-evidence artifact retains required evidence artifacts/u);
  assert.match(source, /parsed admin control-plane, identity\/PKI, broker-edge mTLS\/CRL, gateway fleet lifecycle, Linux dataplane, packet-path, HA, no-bypass, and Windows enrollment guard bindings/u);
  assert.match(source, /adminJumpHostDevicePostureReport/u);
  assert.match(source, /adminControlPlaneAcceptanceGuardPassed/u);
  assert.match(source, /adminControlPlaneAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.admin-control-plane-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves administrator device\\\/control-plane guard summary/u);
  assert.match(source, /idpMfaClaimAcceptanceReport/u);
  assert.match(source, /productionIdentityPkiAcceptanceGuardPassed/u);
  assert.match(source, /productionIdentityPkiAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.production-identity-pki-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves MFA admin\\\/user\\\/device access guard summary/u);
  assert.match(source, /brokerEdgeMtlsCrlRolloverReport/u);
  assert.match(source, /brokerEdgeMtlsCrlAcceptanceGuardPassed/u);
  assert.match(source, /brokerEdgeMtlsCrlAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.broker-edge-mtls-crl-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves broker edge mTLS\\\/CRL rollover guard summary/u);
  assert.match(source, /gatewayFleetLifecycleFailoverReport/u);
  assert.match(source, /gatewayFleetLifecycleAcceptanceGuardPassed/u);
  assert.match(source, /gatewayFleetLifecycleAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.gateway-fleet-lifecycle-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves gateway fleet lifecycle HA guard summary/u);
  assert.match(source, /linuxGatewayFirewallTargetHostReport/u);
  assert.match(source, /linuxDataplaneCommissioningGuardPassed/u);
  assert.match(source, /linuxDataplaneCommissioningGuardResult/u);
  assert.match(source, /secure-transmission\\\.linux-dataplane-commissioning-guard-result\\\.v1/u);
  assert.match(source, /proves Linux gateway\\\/firewall dataplane guard summary/u);
  assert.match(source, /source-locks parsed Windows app-guard\/DNS guard binding/u);
  assert.match(source, /windowsClientAppGuardDnsReport/u);
  assert.match(source, /windowsClientAppGuardDnsAcceptanceGuardPassed/u);
  assert.match(source, /windowsClientAppGuardDnsAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.windows-client-app-guard-dns-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves Windows app-guard\\\/DNS guard summary/u);
  assert.match(source, /source-locks parsed Windows hardware\/WFP bypass guard binding/u);
  assert.match(source, /windowsClientHardwareBypassMatrixReport/u);
  assert.match(source, /windowsClientBypassAcceptanceGuardPassed/u);
  assert.match(source, /windowsClientBypassAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.windows-client-bypass-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves Windows hardware\\\/WFP bypass guard summary/u);
  assert.match(source, /source-locks parsed Windows client production-promotion guard binding/u);
  assert.match(source, /windowsClientProductionPromotionReport/u);
  assert.match(source, /windowsClientProductionPromotionGuardPassed/u);
  assert.match(source, /windowsClientProductionPromotionGuardResult/u);
  assert.match(source, /secure-transmission\\\.windows-client-production-promotion-guard-result\\\.v1/u);
  assert.match(source, /proves Windows client production-promotion guard summary/u);
  assert.match(source, /source-locks parsed Windows signed-client release guard binding/u);
  assert.match(source, /windowsClientSignedInstallerReport/u);
  assert.match(source, /windowsClientReleaseAcceptanceGuardPassed/u);
  assert.match(source, /windowsClientReleaseAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.windows-client-release-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves Windows signed-client release guard summary/u);
  assert.match(source, /source-locks parsed external HA services guard binding/u);
  assert.match(source, /externalHaServicesAcceptanceReport/u);
  assert.match(source, /externalHaServicesAcceptanceGuardPassed/u);
  assert.match(source, /externalHaServicesAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.external-ha-services-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves external HA services guard summary/u);
  assert.match(source, /source-locks parsed kubeadm HA bootstrap guard binding/u);
  assert.match(source, /threeControlPlaneApiFailoverReport/u);
  assert.match(source, /kubeadmHaBootstrapGuardPassed/u);
  assert.match(source, /kubeadmHaBootstrapGuardResult/u);
  assert.match(source, /secure-transmission\\\.kubeadm-ha-bootstrap-guard-result\\\.v1/u);
  assert.match(source, /proves kubeadm HA bootstrap topology/u);
  assert.match(source, /source-locks parsed on-prem dependencies commissioning guard binding/u);
  assert.match(source, /externalPostgresHaRestoreReport/u);
  assert.match(source, /onpremDependenciesCommissioningGuardPassed/u);
  assert.match(source, /onpremDependenciesCommissioningGuardResult/u);
  assert.match(source, /secure-transmission\\\.onprem-dependencies-commissioning-guard-result\\\.v1/u);
  assert.match(source, /proves on-prem dependencies commissioning guard summary/u);
  assert.match(source, /source-locks parsed load-balancer external-access guard binding/u);
  assert.match(source, /loadBalancerSourceIpAndSniReport/u);
  assert.match(source, /externalAccessContractGuardPassed/u);
  assert.match(source, /source-locks parsed SIEM operations resilience guard binding/u);
  assert.match(source, /siemWormAuditExportReport/u);
  assert.match(source, /auditChainAnchored/u);
  assert.match(source, /source-locks parsed threat-model security assurance guard binding/u);
  assert.match(source, /threatModelPenetrationTestReport/u);
  assert.match(source, /penetrationRetestAccepted/u);
  assert.match(source, /source-locks parsed operations resilience guard binding/u);
  assert.match(source, /backupRestoreDrillReport/u);
  assert.match(source, /operationsResilienceAcceptanceGuardPassed/u);
  assert.match(source, /operationsResilienceAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.operations-resilience-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves operations resilience guard summary/u);
  assert.match(source, /source-locks parsed security assurance guard binding/u);
  assert.match(source, /securityAssuranceKeyCeremonyFailureDrillReport/u);
  assert.match(source, /securityAssuranceAcceptanceGuardPassed/u);
  assert.match(source, /securityAssuranceAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.security-assurance-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves security assurance guard summary/u);
  assert.match(source, /source-locks parsed offline supply-chain guard binding/u);
  assert.match(source, /offlineSupplyChainSignatureSbomReport/u);
  assert.match(source, /offlineSupplyChainAcceptanceGuardPassed/u);
  assert.match(source, /offlineSupplyChainAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.offline-supply-chain-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves offline supply-chain guard summary/u);
  assert.match(source, /artifact-set assembler source-locks mandatory JSON live reports with non-empty semantic evidenceArtifacts/u);
  assert.match(source, /must parse as JSON before semantic evidenceArtifacts discovery/u);
  assert.match(source, /artifact custody verifier source-locks every live evidence artifact as JSON with mandatory non-empty semantic evidenceArtifacts/u);
  assert.match(source, /must retain evidenceArtifacts/u);
  assert.match(source, /strongSwanIpsecTargetPacketPathReport/u);
  assert.match(source, /targetPacketPathBundleVerification/u);
  assert.match(source, /secure-transmission\\\.target-packet-path-evidence-bundle-verification\\\.v1/u);
  assert.match(source, /hash-binds the complete packet-path artifact set/u);
  assert.match(source, /vpnHa300UserFailoverSoakReport/u);
  assert.match(source, /vpnHaTrafficAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.vpn-ha-traffic-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves 300-session N\\\+1 HA traffic guard summary/u);
  assert.match(source, /externalAccessContractGuardResult/u);
  assert.match(source, /secure-transmission\\\.external-access-contract-guard-result\\\.v1/u);
  assert.match(source, /proves no-bypass external-access guard summary/u);
  assert.match(source, /windowsClientProductionPromotionReport/u);
  assert.match(source, /noPfxNoPasswordProduction/u);
  assert.match(source, /windowsInstallerEnrollmentAcceptanceGuardPassed/u);
  assert.match(source, /windowsInstallerEnrollmentAcceptanceGuardResult/u);
  assert.match(source, /secure-transmission\\\.windows-client-installer-enrollment-acceptance-guard-result\\\.v1/u);
  assert.match(source, /proves no-PFX TPM installer\\\/enrollment guard summary/u);
  assert.match(source, /parsed admin control-plane, identity\/PKI, broker-edge mTLS\/CRL, gateway fleet lifecycle, Linux dataplane, packet-path, HA, no-bypass, and Windows enrollment guard bindings/u);
  assert.match(source, /addGenerationManifestSignatureReportBindingChecks/u);
  assert.match(source, /generation entry detached signature artifact matches signature verification report/u);
  assert.match(source, /generation entry keyId matches signature verification report/u);
  assert.match(source, /boundary-aware secret material/u);
  assert.match(source, /requiredLiveEvidence/u);
  assert.match(source, /exactSharedLiveEvidenceContractCheck/u);
  assert.match(source, /keys exactly match the shared production dossier contract/u);
  assert.match(source, /signer policy live evidence mapping/u);
  assert.match(source, /missing live artifacts, signature reports, reported live-artifact path binding, detached signatures, signer mappings/u);
  assert.match(source, /signature verification report artifact path matches dossier/u);
  assert.match(source, /signature verification report artifact path does not imply secret material/u);
  assert.match(source, /signature verification report artifact path does not look static\\\/demo\\\/proof-pack\\\/test/u);
  assert.match(source, /bounded freshness, duplicate paths, boundary-aware secret material, static\/demo signature material, and stop-condition live-evidence readiness/u);
  assert.match(source, /maximumSignatureReportAgeDays/u);
  assert.match(source, /maximumFutureSkewMs/u);
  assert.match(source, /valid UTC timestamp/u);
  assert.match(source, /is not in the future/u);
  assert.match(source, /live evidence IDs are unique/u);
  assert.match(source, /live evidence artifact paths are unique/u);
  assert.match(source, /signature verification report paths are unique/u);
  assert.match(source, /signature verification report path does not look static\\\/demo\\\/proof-pack\\\/test/u);
  assert.match(source, /detached signature artifact path does not look static\\\/demo\\\/proof-pack\\\/test/u);
  assert.match(source, /productionStopConditionCoverage/u);
  assert.match(source, /production_stop_conditions_ready/u);
  assert.match(source, /per-stop-condition live-evidence readiness/u);
  assert.match(source, /Read-only production dossier live-evidence readiness checklist/u);
  assert.match(source, /verify-production-dossier-artifact-custody\.ps1/u);
  assert.match(source, /production-dossier-artifact-custody/u);
  assert.match(source, /exact shared dossier contract/u);
  assert.match(source, /expectedStaticGuardEvidence/u);
  assert.match(source, /expectedLiveAcceptanceEvidence/u);
  assert.match(source, /expectedRetainedProductionDossierArtifacts/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /Assert-ExactStringArray/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /list must exactly match the shared production dossier contract/u);
  assert.match(source, /escapes ArtifactRoot/u);
  assert.match(source, /duplicate live evidence id/u);
  assert.match(source, /duplicate live evidence artifact path/u);
  assert.match(source, /duplicate live evidence signature reference/u);
  assert.match(source, /separated from static\/demo\/proof-pack\/test evidence/u);
  assert.match(source, /retains semantic live-report evidenceArtifacts/u);
  assert.match(source, /free of boundary-aware secret-bundle live, semantic, signature, and retained artifact names/u);
  assert.match(source, /Test-RetainedDossierArtifactSecretBundleName/u);
  assert.match(source, /Test-LiveEvidenceArtifactLooksStaticOrDemo/u);
  assert.match(source, /evidenceArtifacts/u);
  assert.match(source, /semantic evidence artifact/u);
  assert.match(source, /semantic_evidence_artifact_count/u);
  assert.match(source, /unique_semantic_evidence_artifact_path_count/u);
  assert.match(source, /non-self-referential/u);
  assert.match(source, /forbidden_static_or_demo_semantic_evidence_artifact_count/u);
  assert.match(source, /forbidden_secret_bundle_semantic_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_live_evidence_artifact_count/u);
  assert.match(source, /forbidden_secret_bundle_live_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_live_evidence_signature_reference_count/u);
  assert.match(source, /forbidden_secret_bundle_retained_dossier_artifact_name_count/u);
  assert.match(source, /staticGuardEvidenceVerifier/u);
  assert.match(source, /verify-production-dossier-static-guard-evidence\.ps1/u);
  assert.match(source, /production-dossier-static-guard-evidence/u);
  assert.match(source, /exact shared static-guard contract/u);
  assert.match(source, /expectedStaticGuardEvidence/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /does not report pass or success/u);
  assert.match(source, /uniquely retained, free of boundary-aware secret-bundle artifact names/u);
  assert.match(source, /Test-StaticGuardEvidenceSecretBundleName/u);
  assert.match(source, /duplicate_static_guard_evidence_artifact_path_count/u);
  assert.match(source, /forbidden_secret_bundle_static_guard_evidence_artifact_name_count/u);
  assert.match(source, /signerPolicyVerifier/u);
  assert.match(source, /production-dossier-signer-policy\.example\.json/u);
  assert.match(source, /verify-production-dossier-signer-policy\.ps1/u);
  assert.match(source, /production-dossier-signer-policy/u);
  assert.match(source, /maximumEvidenceAgeDays/u);
  assert.match(source, /contains duplicate principal/u);
  assert.match(source, /assigned to multiple owner roles/u);
  assert.match(source, /exact shared live-evidence contract/u);
  assert.match(source, /expectedLiveAcceptanceEvidence/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /signer policy live evidence mapping/u);
  assert.match(source, /unique ids\/artifacts\/signatures, JSON report artifact names/u);
  assert.match(source, /duplicate live evidence id/u);
  assert.match(source, /duplicate_live_evidence_artifact_name_count/u);
  assert.match(source, /unique_live_evidence_signature_references/u);
  assert.match(source, /Assert-LiveEvidenceArtifactNameIsJsonReport/u);
  assert.match(source, /must be a JSON report retaining evidenceArtifacts/u);
  assert.match(source, /no boundary-aware secret-bundle artifact\/signature names/u);
  assert.match(source, /no static\/demo\/proof-pack\/test live artifacts/u);
  assert.match(source, /Test-SignerPolicyEvidenceSecretBundleName/u);
  assert.match(source, /Test-SignerPolicyEvidenceLooksStaticOrDemo/u);
  assert.match(source, /forbidden_static_or_demo_live_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_live_evidence_signature_reference_count/u);
  assert.match(source, /productionDossierVerificationSuite/u);
  assert.match(source, /run-production-dossier-verification-suite\.ps1/u);
  assert.match(source, /productionDossierVerificationSuiteProof/u);
  assert.match(source, /run-production-dossier-verification-suite-proof\.mjs/u);
  assert.match(source, /production-dossier-verification-suite/u);
  assert.match(source, /stop-condition counters, and product-requirement readiness counters/u);
  assert.match(source, /production_acceptance_dossier_guard_check_count/u);
  assert.match(source, /production_acceptance_dossier_guard_production_stop_conditions/u);
  assert.match(source, /production_acceptance_dossier_guard_unmapped_stop_conditions/u);
  assert.match(source, /production_acceptance_dossier_guard_stop_condition_live_evidence_links/u);
  assert.match(source, /live_evidence_readiness_product_requirements_ready/u);
  assert.match(source, /Production dossier live-evidence readiness did not mark all eight product requirements ready/u);
  assert.match(source, /eight product-requirement readiness counters/u);
  assert.match(source, /Production acceptance dossier guard retained fewer than 60 checks/u);
  assert.match(source, /Production acceptance dossier guard retained fewer than ten production stop conditions/u);
  assert.match(source, /Production acceptance dossier guard retained unmapped production stop conditions/u);
  assert.match(source, /Production acceptance dossier guard did not retain the stop-condition coverage source check/u);
  assert.match(source, /Proof-pack directory summary verification lacked production acceptance dossier guard stop-condition evidence/u);
  assert.match(source, /production_promotion_preflight_check_count/u);
  assert.match(source, /Production promotion preflight retained fewer than 31 checks/u);
  assert.match(source, /Production promotion preflight retained fewer than 10 synthetic negative cases/u);
  assert.match(source, /production_promotion_preflight_synthetic_negative_cases/u);
  assert.match(source, /production dossier verification-suite proof source-locks the executable suite, 23 proof checks, production-shaped semantic fixtures, stop-condition counters, product-requirement readiness counters, firewall reserved-state summary-verifier custody, and HA CONNECT admission-cap summary-verifier custody/u);
  assert.match(source, /localProofPackSummaryVerifier/u);
  assert.match(source, /suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check/u);
  assert.match(source, /firewall reserved state rejects unbound retained policy material before acknowledgement/u);
  assert.match(source, /suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check/u);
  assert.match(source, /Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit/u);
  assert.match(source, /semanticSuiteFixtureRequiredStrings/u);
  assert.match(source, /suite fixture source-locks production-shaped semantic live evidence for all production dossier reports/u);
  assert.match(source, /semanticEvidenceArtifactContent/u);
  assert.match(source, /linuxDataplaneCommissioningGuardResult/u);
  assert.match(source, /linux-dataplane-commissioning-guard-result/u);
  assert.match(source, /live-evidence product-requirement readiness counters/u);
  assert.match(source, /Resolve-EvidenceManifestPath/u);
  assert.match(source, /proof-pack summary verification/u);
  assert.match(source, /Proof-pack directory requires summary\\\.json with result: success/u);
  assert.match(source, /secure-transmission\\\.local-proof-pack\\\.v1/u);
  assert.match(source, /summary\\\.json did not report success/u);
  assert.match(source, /ExternalAccessContractPath/u);
  assert.match(source, /--external-access-contract/u);
  assert.match(source, /OfflineLockPath/u);
  assert.match(source, /--offline-lock/u);
  assert.match(source, /demo-evidence-manifest\\\\manifest\\\.json/u);
  assert.match(source, /evidence_manifest/u);
  assert.match(source, /offline_lock/u);
  assert.match(source, /productionPromotionPreflightGuard/u);
  assert.match(source, /run-production-promotion-preflight-guard\.mjs/u);
  assert.match(source, /resolveManifestPath/u);
  assert.match(source, /demo-evidence-manifest\.\*manifest\\\.json/u);
  assert.match(source, /supplied manifest has the expected evidence kind/u);
  assert.match(source, /supplied manifest records at least forty retained artifact hashes/u);
  assert.match(source, /synthetic preflight rejects manifest artifact_count drift/u);
  assert.match(source, /completed external-access source CIDRs are canonical, unique, and match Helm site values/u);
  assert.match(source, /completed external-access source CIDRs do not include all-sources wildcards/u);
  assert.match(source, /completed external-access, Helm, and workbook admin CIDRs are narrow usable unicast ranges/u);
  assert.match(source, /function isUsableUnicastAdminSourceCidr/u);
  assert.match(source, /gateway admission caps/u);
  assert.match(source, /maxConcurrentAuthorizationsPerGateway/u);
  assert.match(source, /capacity\\\\\\\.maxConcurrentAuthorizationsPerGateway must not exceed capacity\\\\\\\.sessionsPerGatewayNode/u);
  assert.match(source, /synthetic preflight rejects external-access\\\/site-values admin CIDR drift/u);
  assert.match(source, /synthetic preflight rejects special-use admin CIDRs even when site values, workbook, and external-access agree/u);
  assert.match(source, /production site image references match offline lock runtime references and canonical digests/u);
  assert.match(source, /synthetic preflight rejects site-values\\\/offline-lock image drift/u);
  assert.match(source, /synthetic_negative_cases: 10/u);
  assert.match(source, /site-workbook binding/u);
  assert.match(source, /site-workbook\\\/Helm gateway drift/u);
  assert.match(source, /site workbook VPN gateway fleet matches Helm gateway IDs and endpoints/u);
  assert.match(source, /synthetic preflight rejects incomplete on-prem prerequisites/u);
  assert.match(source, /synthetic preflight rejects insufficient 300-session/u);
  assert.match(source, /gateway capacity/u);
  assert.match(source, /production_promotion_preflight_guard\\\.check_count -ge 31/u);
  assert.match(source, /source_requirements -ge 21/u);
  assert.match(source, /synthetic_binding_checks -ge 28/u);
  assert.match(source, /synthetic_negative_cases -ge 10/u);
  assert.match(source, /signatureReportPolicyExample/u);
  assert.match(source, /signatureReportGenerationExample/u);
  assert.match(source, /production-dossier-signature-report-generation\.example\.json/u);
  assert.match(source, /signatureReportSetWriter/u);
  assert.match(source, /write-production-dossier-signature-report-set\.ps1/u);
  assert.match(source, /exact shared live-evidence contract/u);
  assert.match(source, /expectedLiveAcceptanceEvidence/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /signature report generation manifest live evidence/u);
  assert.match(source, /signature report writer returned evidenceName mismatch/u);
  assert.match(source, /signature report writer returned keyId mismatch/u);
  assert.match(source, /signature report writer returned signatureArtifact mismatch/u);
  assert.match(source, /JSON semantic live reports/u);
  assert.match(source, /Assert-LiveEvidenceReportHasSemanticArtifacts/u);
  assert.match(source, /must be a JSON report retaining evidenceArtifacts/u);
  assert.match(source, /evidenceArtifacts must retain at least one semantic artifact/u);
  assert.match(source, /boundary-aware no secret-bundle artifact\/report\/verifier inputs/u);
  assert.match(source, /no static\/demo\/proof-pack\/test live, detached-signature, report-output, verifier-path, or verifier-argument material before writing reports/u);
  assert.match(source, /pendingReports/u);
  assert.match(source, /duplicate signature report output path/u);
  assert.match(source, /unique_signature_report_output_paths/u);
  assert.match(source, /forbidden_secret_bundle_signature_report_output_name_count/u);
  assert.match(source, /forbidden_static_or_demo_detached_signature_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_signature_report_output_name_count/u);
  assert.match(source, /forbidden_static_or_demo_verifier_input_count/u);
  assert.match(source, /forbidden_secret_bundle_verifier_input_count/u);
  assert.match(source, /Assert-NotStaticOrDemoVerifierInput/u);
  assert.match(source, /retained production verifier input/u);
  assert.match(source, /Test-SignatureReportSetSecretBundleName/u);
  assert.match(source, /Test-SignatureReportSetArtifactLooksStaticOrDemo/u);
  assert.match(source, /production-dossier-signature-report-policy\.example\.json/u);
  assert.match(source, /signatureReportWriter/u);
  assert.match(source, /write-production-dossier-signature-report\.ps1/u);
  assert.match(source, /VerifierArgumentsJson/u);
  assert.match(source, /without boundary-aware secret-bundle artifact\/report\/verifier paths or arguments/u);
  assert.match(source, /without static\/demo\/proof-pack\/test live ArtifactPath, SignatureArtifactPath, OutputPath, VerifierPath, or VerifierArgumentsJson input/u);
  assert.match(source, /Test-SignatureReportArtifactSecretBundleName/u);
  assert.match(source, /Assert-NotSecretBundleArtifactName/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /Assert-NotStaticOrDemoArtifactName/u);
  assert.match(source, /Assert-NotStaticOrDemoLiveArtifactName/u);
  assert.match(source, /Assert-VerifierInvocationDoesNotReferenceSecretBundleMaterial/u);
  assert.match(source, /Assert-VerifierArgumentsBindRequiredEvidence/u);
  assert.match(source, /VerifierArgumentsJson must include \\\{\\\$requiredToken\\\}/u);
  assert.match(source, /unsupported token/u);
  assert.match(source, /VerifierArgumentsJson argument/u);
  assert.match(source, /retained production verifier input/u);
  assert.match(source, /verify-production-dossier-signature-reports\.ps1/u);
  assert.match(source, /production-dossier-signature-reports/u);
  assert.match(source, /acceptedVerificationTools/u);
  assert.match(source, /acceptedSignerKeyIds/u);
  assert.match(source, /exact shared live-evidence contract/u);
  assert.match(source, /expectedLiveAcceptanceEvidence/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /maximumSignatureReportAgeDays/u);
  assert.match(source, /JSON semantic live reports/u);
  assert.match(source, /Assert-LiveEvidenceReportHasSemanticArtifacts/u);
  assert.match(source, /must be a JSON report retaining evidenceArtifacts/u);
  assert.match(source, /evidenceArtifacts must retain at least one semantic artifact/u);
  assert.match(source, /contains duplicate key ID/u);
  assert.match(source, /assigned to multiple principals/u);
  assert.match(source, /unique accepted signer keys, unique live IDs\/artifact\/report\/signature paths/u);
  assert.match(source, /unique_live_evidence_id_count/u);
  assert.match(source, /unique_live_evidence_artifact_path_count/u);
  assert.match(source, /unique_signature_report_path_count/u);
  assert.match(source, /unique_detached_signature_artifact_path_count/u);
  assert.match(source, /live evidence id .* is reused/u);
  assert.match(source, /live evidence artifact path is reused/u);
  assert.match(source, /signature verification report path is reused/u);
  assert.match(source, /detached signature artifact path is reused/u);
  assert.match(source, /no boundary-aware secret-bundle artifact\/report\/verifier inputs/u);
  assert.match(source, /no static\/demo\/proof-pack\/test live\/report\/signature\/verifier material/u);
  assert.match(source, /Test-SignatureReportArtifactLooksStaticOrDemo/u);
  assert.match(source, /forbidden_static_or_demo_signature_report_reference_count/u);
  assert.match(source, /forbidden_static_or_demo_reported_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_detached_signature_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_verifier_input_count/u);
  assert.match(source, /forbidden_secret_bundle_live_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_signature_report_reference_count/u);
  assert.match(source, /forbidden_secret_bundle_reported_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_detached_signature_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_verifier_input_count/u);
  assert.match(source, /Assert-NotStaticOrDemoVerifierInput/u);
  assert.match(source, /retained production verifier input/u);
  assert.match(source, /PENDING_ACCEPTANCE/u);
  assert.match(contractSource, /nodeResidentSystemdFirewallOnly/u);
  assert.match(contractSource, /protectedApplicationsHaveNoDirectBypass/u);
  assert.match(contractSource, /vpnHa300UserFailoverSoakReport/u);
  assert.match(contractSource, /entropyKeyRotationAcceptanceGuard/u);
  assert.match(contractSource, /securityAssuranceAcceptanceGuard/u);
  assert.match(contractSource, /securityAssuranceKeyCeremonyFailureDrillReport/u);
  assert.match(contractSource, /operationsResilienceAcceptanceGuard/u);
  assert.match(contractSource, /externalHaServicesAcceptanceGuard/u);
  assert.match(contractSource, /externalHaServicesAcceptanceReport/u);
  assert.match(contractSource, /targetPacketPathAcceptanceGuard/u);
  assert.match(contractSource, /targetPacketPathEvidenceBundleVerification/u);
  assert.match(source, /verify-target-packet-path-evidence-bundle\.mjs/u);
  assert.match(contractSource, /target-packet-path-evidence-bundle-verification\.json/u);
  assert.match(source, /bundle contains every retained packet-path evidence artifact/u);
  assert.match(source, /requires strongSwan IKEv2, Linux XFRM readiness, and the stxfrm0 packet path/u);
  assert.match(source, /requires Linux hostname, kernel, OS\\\/interface\\\/route hashes, hash-bound host command evidence, and no failed inventory commands/u);
  assert.match(source, /requiredLinuxHostInventoryCommands/u);
  assert.match(source, /windows-target-host-inventory/u);
  assert.match(source, /windows-network-wfp-dns-report/u);
  assert.match(source, /windows-certificate-executable-report/u);
  assert.match(source, /requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission\\.VpnClient services, hash-bound host command evidence, and no failed inventory commands/u);
  assert.match(source, /requires firewall, gateway-agent, and strongSwan units active and enabled for boot-persistent target evidence/u);
  assert.match(source, /requires every named Windows client self-check to pass with hash-bound redacted command evidence and no failed self-check list/u);
  assert.match(source, /requiredWindowsSelfChecks/u);
  assert.match(source, /hasRedactedCommandHashEvidence/u);
  assert.match(source, /hasPassedRedactedCommandEvidenceMap/u);
  assert.match(source, /requiredWindowsHostInventoryCommands/u);
  assert.match(source, /requiredWindowsNetworkCommands/u);
  assert.match(source, /requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence/u);
  assert.match(source, /requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service\\\/UI\\\/IKEv2 transport\\\/protected-DNS hash-bound executable command evidence/u);
  assert.match(source, /requires commissioned Windows IKEv2\\\/IPsec driver with recorded version, UDP 500\\\/4500-only binding, and gateway-profile binding/u);
  assert.match(source, /wfpFilterAndDnsTransitionReport records required WFP\\\/protected-DNS no-bypass behavior/u);
  assert.match(source, /monitoringAuditCorrelationReport records required packet\\\/policy\\\/audit correlation behavior/u);
  assert.match(source, /packetCaptureTunnelOnlyReport is a non-empty zstd archive/u);
  assert.match(source, /signedNetworkSecurityAcceptance is a PDF acceptance artifact/u);
  assert.match(source, /directVipBackendDenialMatrix has required CSV headers/u);
  assert.match(source, /directVipBackendDenialMatrix denies client LAN and admin network direct VIP/u);
  assert.match(source, /directVipBackendDenialMatrix records no authorized direct bypass exceptions/u);
  assert.match(source, /entitlementUserDeviceDenialReport records required deny\\\/termination behavior/u);
  assert.match(source, /rekeyUnderLoadReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /gatewayRestartReconnectReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /firewallRestartFailClosedReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /ipsecXfrmFailureWithdrawalReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /nodeLossFailoverReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /policyRemovalEstablishedFlowReport records required deny\\\/termination behavior/u);
  assert.match(source, /certificateRevocationFlowTerminationReport records required deny\\\/termination behavior/u);
  assert.match(source, /clientCrashSleepResumeNoBypassReport records required resilience\\\/no-bypass behavior/u);
  assert.match(source, /performanceLatencyLossThroughputReport covers at least 300 concurrent users, two protected apps, and sixty minutes/u);
  assert.match(source, /performanceLatencyLossThroughputReport measurements stay within stated thresholds/u);
  assert.match(contractSource, /brokerEdgeMtlsCrlAcceptanceGuard/u);
  assert.match(contractSource, /brokerEdgeMtlsCrlRolloverReport/u);
  assert.match(contractSource, /windowsClientBypassAcceptanceGuard/u);
  assert.match(contractSource, /windowsClientProductionPromotionGuard/u);
  assert.match(contractSource, /windowsClientProductionPromotionReport/u);
  assert.match(contractSource, /productionPromotionPreflightGuard/u);
  assert.match(contractSource, /windowsClientInstallerEnrollmentAcceptanceGuard/u);
  assert.match(contractSource, /windowsClientAppGuardDnsAcceptanceGuard/u);
  assert.match(contractSource, /windowsClientHardwareBypassMatrixReport/u);
  assert.match(contractSource, /windowsClientInstallerEnrollmentReport/u);
  assert.match(contractSource, /windowsClientAppGuardDnsReport/u);
  assert.match(contractSource, /gatewayFleetLifecycleAcceptanceGuard/u);
  assert.match(contractSource, /gatewayFleetLifecycleFailoverReport/u);
  assert.match(source, /requireEvidenceRecords/u);
  assert.match(source, /isSha256OrPlaceholder/u);
  assert.match(contractSource, /signed-msi-and-driver-evidence/u);
  assert.match(contractSource, /windows-client-hardware-bypass-evidence/u);
  assert.match(contractSource, /windows-client-production-promotion-evidence/u);
  assert.match(contractSource, /windows-client-installer-enrollment-evidence/u);
  assert.match(contractSource, /windows-client-app-guard-dns-evidence/u);
  assert.match(contractSource, /production-promotion-preflight-guard/u);
  assert.match(contractSource, /broker-edge-mtls-crl-evidence/u);
  assert.match(contractSource, /external-ha-services-evidence/u);
  assert.match(contractSource, /operations-resilience-drill-evidence/u);
  assert.match(contractSource, /target-packet-path-acceptance/u);
  assert.match(contractSource, /gateway-fleet-lifecycle-evidence/u);
  assert.match(contractSource, /kubeadm-ha-bootstrap\.site\.json/u);
  assert.match(contractSource, /onprem-dependencies-commissioning\.site\.json/u);
  assert.match(contractSource, /production-identity-pki-acceptance\.site\.json/u);
  assert.match(contractSource, /vpn-ha-traffic-acceptance\.site\.json/u);
  assert.match(contractSource, /kubernetes-dataplane-acceptance\.site\.json/u);
  assert.match(contractSource, /windows-client-target-commissioning\.site\.json/u);
  assert.match(contractSource, /production-dossier-signer-policy\.site\.json/u);
  assert.match(contractSource, /production-dossier-signature-report-policy\.site\.json/u);
  assert.match(contractSource, /production-dossier-signature-report-generation\.site\.json/u);
  assert.match(contractSource, /production-dossier-signature-reports\.tar\.zst/u);
  assert.match(contractSource, /production-dossier-artifact-custody-report\.json/u);
  assert.match(contractSource, /production-dossier-static-guard-evidence-report\.json/u);
  assert.match(source, /unique_retained_dossier_artifacts/u);
  assert.match(source, /forbidden_secret_bundle_retained_dossier_artifacts/u);
  assert.match(source, /retained production dossier artifact names are unique/u);
  assert.match(source, /PFX, PKCS#12, private keys, client bundles, password bundles, secret bundles, raw keys, raw seeds, raw secrets, or exported keys/u);
});

test('production acceptance dossier guard can validate completed site dossier with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-dossier-site-'));
  const siteContractPath = join(directory, 'production-acceptance-dossier.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  let sentinelIndex = 1000;
  const replaceSentinels = (value) => {
    if (typeof value === 'string') {
      if (value === 'CHANGE_ME_SHA256' || value.endsWith('_SHA256')) {
        return 'a'.repeat(64);
      }
      if (value === 'CHANGE_ME_YYYY-MM-DDTHH:MM:SSZ') {
        return '2026-07-24T00:00:00Z';
      }
      if (value.startsWith('CHANGE_ME')) {
        sentinelIndex += 1;
        return `ACCEPTED-${sentinelIndex}`;
      }
      return value;
    }
    if (Array.isArray(value)) {
      return value.map((item) => replaceSentinels(item));
    }
    if (typeof value === 'object' && value !== null) {
      return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, replaceSentinels(item)]));
    }
    return value;
  };
  await writeFile(siteContractPath, `${JSON.stringify(replaceSentinels(example), null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.checked_files.contract, siteContractPath);
});

test('production acceptance dossier guard rejects duplicate and secret-like retained dossier artifact names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-dossier-bad-artifacts-'));
  const siteContractPath = join(directory, 'production-acceptance-dossier.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.retainedProductionDossierArtifacts[1] = example.retainedProductionDossierArtifacts[0];
  example.retainedProductionDossierArtifacts[example.retainedProductionDossierArtifacts.length - 1] =
    'production-client-bundle-private-key-export.pfx';
  await writeFile(siteContractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', siteContractPath, '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.contract_summary.unique_retained_dossier_artifacts < evidence.contract_summary.retained_dossier_artifacts);
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_dossier_artifacts, 1);
});

test('production acceptance dossier guard rejects unknown extra contract keys and retained artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-dossier-extra-contract-'));
  const siteContractPath = join(directory, 'production-acceptance-dossier.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.signedApprovalsRequired.unapprovedOwnerSigned = true;
  example.staticGuardEvidenceRequired.unexpectedStaticGuard = 'unexpected-static-guard.json';
  example.liveAcceptanceEvidenceRequired.unexpectedLiveEvidenceReport = {
    id: 'unexpected-live-evidence',
    artifact: 'unexpected-live-evidence.tar.zst',
    sha256: 'a'.repeat(64),
    signature: 'unexpected-live-evidence.sig',
    signedBy: 'unexpected-owner',
    acceptedAtUtc: '2026-07-24T00:00:00Z',
    result: 'pass',
  };
  example.productionPromotionInvariantsRequired.unexpectedInvariant = true;
  example.retainedProductionDossierArtifacts.push('unexpected-retained-artifact.json');
  await writeFile(siteContractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', siteContractPath, '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');
  const failedNames = evidence.checks.filter((check) => !check.passed).map((check) => check.name);
  assert.ok(failedNames.includes('owner approval keys exactly match the shared production dossier contract'));
  assert.ok(failedNames.includes('static guard evidence keys exactly match the shared production dossier contract'));
  assert.ok(failedNames.includes('live acceptance evidence keys exactly match the shared production dossier contract'));
  assert.ok(failedNames.includes('production promotion invariant keys exactly match the shared production dossier contract'));
  assert.ok(failedNames.includes('retained dossier artifacts exactly match the shared production dossier contract with no unknown custody entries'));
});
