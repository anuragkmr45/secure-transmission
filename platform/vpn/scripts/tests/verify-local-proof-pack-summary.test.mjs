import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import nodeTest from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/verify-local-proof-pack-summary.ps1', import.meta.url));
const latestSummaryPath = fileURLToPath(
  new URL('../../deploy/runtime/tunnel/evidence/local-proof-pack-20260727T071220Z/summary.json', import.meta.url),
);
const source = await readFile(scriptPath, 'utf8');
const retainedProofPackFixtureAvailable = existsSync(latestSummaryPath);
const sourceLockTestName = 'local proof-pack summary verifier source locks post-manifest site preflight requirements';

function test(name, fn) {
  if (!retainedProofPackFixtureAvailable && name !== sourceLockTestName) {
    return nodeTest(name, {
      skip: 'retained local proof-pack fixture is archived outside the cleaned repository; run against the evidence store for live verification',
    }, () => {});
  }
  return nodeTest(name, fn);
}

function parseJsonAllowBom(text) {
  return JSON.parse(text.replace(/^\uFEFF/u, ''));
}

test(sourceLockTestName, () => {
  assert.match(source, /secure-transmission\.local-proof-pack-summary\.verified\.v1/u);
  assert.match(source, /No successful local proof-pack summary\.json/u);
  assert.match(source, /Pick the newest successful proof-pack summary by default/u);
  assert.match(source, /summary\.result -eq 'success'/u);
  assert.match(source, /Resolve-ProofPackLocalPath/u);
  assert.match(source, /hash-binding the embedded file/u);
  assert.match(source, /workstation-specific path/u);
  assert.match(source, /requiredLocalProofPackSteps/u);
  assert.match(source, /Local proof-pack summary did not retain the exact required step orchestration/u);
  assert.match(source, /refreshed_demo_acceptance/u);
  assert.match(source, /demo-acceptance/u);
  assert.match(source, /require_prompt_free_demo_root/u);
  assert.match(source, /prompt-free demo root requirement flag/u);
  assert.match(source, /required prompt-free demo root readiness but retained an unready client bundle/u);
  assert.match(source, /integrity_manifest_verified_all_bundles/u);
  assert.match(source, /integrity-verified demo client bundles/u);
  assert.match(source, /required_demo_tcp_reachability_present_all_bundles/u);
  assert.match(source, /prompt_free_demo_root_ready_all_bundles/u);
  assert.match(source, /ready_for_browser_demo_all_bundles/u);
  assert.match(source, /TCP 8443\/9443 reachability for demo client bundles/u);
  assert.match(source, /prompt-free demo root trust readiness status for demo client bundles/u);
  assert.match(source, /browser-demo readiness for demo client bundles/u);
  assert.match(source, /production_enrollment_guard_rejected_all_bundles/u);
  assert.match(source, /production-enrollment guard rejection for demo PFX bundles/u);
  assert.match(source, /tunnel_login_proof_requested/u);
  assert.match(source, /Local proof-pack manifest tunnel-login proof did not retain demo-login identity source/u);
  assert.match(source, /production-promotion-site-preflight-guard/u);
  assert.match(source, /proof_pack_steps/u);
  assert.match(source, /windows_client_commissioning_guard/u);
  assert.match(source, /51-check exact production commissioning policy/u);
  assert.match(source, /checked file keys exactly match the Windows client commissioning source contract/u);
  assert.match(source, /WFP evidence keys exactly match the Windows no-bypass evidence contract/u);
  assert.match(source, /secure-transmission\.windows-client-commissioning-guard-result\.v1/u);
  assert.match(source, /service configuration rejects unsafe executable inventory paths before runtime digest or WFP application-ID use/u);
  assert.match(source, /executable inventory path-safety policy check/u);
  assert.match(source, /windows_client_dotnet_acceptance/u);
  assert.match(source, /secure-transmission\.windows-client-dotnet-acceptance-result\.v1/u);
  assert.match(source, /pinned SDK version/u);
  assert.match(source, /Release test TRX retained and all tests pass/u);
  assert.match(source, /all-tests-pass TRX policy check/u);
  assert.match(source, /production_promotion_site_preflight_guard/u);
  assert.doesNotMatch(source, /openvpn_management_profile_guard/u);
  assert.match(source, /gateway_production_config_guard/u);
  assert.match(source, /Gateway production config guard summary retained too few rejection checks/u);
  assert.match(source, /Gateway production config guard summary retained too few source checks/u);
  assert.match(source, /firewall_ack_signature_algorithm/u);
  assert.match(source, /FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED/u);
  assert.match(source, /FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED/u);
  assert.match(source, /max_concurrent_authorizations/u);
  assert.match(source, /GATEWAY_ADMISSION_OVERCOMMITTED/u);
  assert.match(source, /overcommitted concurrent authorizations/u);
  assert.match(source, /gateway state regression rejects off-pool and replayed local session bindings before runtime trust/u);
  assert.match(source, /gateway durable state write queue recovers after a failed persistence attempt/u);
  assert.match(source, /gateway strongSwan control terminates IKE SAs through swanctl without a shell/u);
  assert.match(source, /gateway service-token emergency revocation terminates active sessions immediately/u);
  assert.match(source, /gateway service-token revocation withdraws runtime readiness immediately/u);
  assert.match(source, /gateway runtime admission reserves in-flight authorizations against maximum session capacity/u);
  assert.match(source, /gateway configuration caps concurrent authorizations at runtime maximum sessions/u);
  assert.match(source, /gateway broker URL and TLS server name are bound to one canonical host/u);
  assert.match(source, /gateway assertion admission requires current runtime service-token binding/u);
  assert.match(source, /gateway assertion redemption requires runtime token-bound readiness/u);
  assert.match(source, /gateway session heartbeat renewal requires current runtime lease and firewall generation/u);
  assert.match(source, /three-second policy freshness ceiling/u);
  assert.match(source, /ACK_KEYRING_REUSES_BROKER_SECRET_PATH/u);
  assert.match(source, /BROKER_SERVER_NAME_MISMATCH/u);
  assert.match(source, /firewall_production_config_guard/u);
  assert.match(source, /acknowledgement_signature_algorithm/u);
  assert.match(source, /ACK_SIGNED_ENVELOPE_V2_REQUIRED/u);
  assert.match(source, /Firewall production config guard summary retained too few rejection checks/u);
  assert.match(source, /Firewall production config guard summary retained too few source checks/u);
  assert.match(source, /firewall lock regression rejects malformed live-PID locks before trusting ownership/u);
  assert.match(source, /firewall acknowledgement publisher queue recovers after failed publication/u);
  assert.match(source, /firewall conntrack cleanup drops re-authorized tuples from stale retry state/u);
  assert.match(source, /firewall reserved state rejects unbound retained policy material before acknowledgement/u);
  assert.match(source, /one-second watchdog ceiling/u);
  assert.match(source, /IPV6_TUPLES_NOT_COMMISSIONED/u);
  assert.match(source, /systemd_dac_guard/u);
  assert.match(source, /firewall unit enforces fail-closed baseline before watch/u);
  assert.match(source, /linux_dataplane_commissioning_guard/u);
  assert.match(source, /Linux dataplane commissioning guard summary retained too few HA\/no-bypass requirements/u);
  assert.match(source, /firewall operations require 300-tunnel N-1 workload and soak evidence/u);
  assert.match(source, /kubernetes_dataplane_acceptance_guard/u);
  assert.match(source, /Kubernetes dataplane acceptance guard summary did not retain production rejection/u);
  assert.match(source, /production guard rejects Kubernetes-managed data plane in production/u);
  assert.match(source, /server_gateway_policy_materialization/u);
  assert.match(source, /Server gateway policy materialization summary retained too few expected firewall tuples/u);
  assert.match(source, /artifact verifier enforces exact firewall-rule to backend-pool tuples/u);
  assert.match(source, /gateway policy route reads and signs current policy epoch/u);
  assert.match(source, /gateway readiness requires positive signed policy epoch/u);
  assert.match(source, /PostgreSQL policy materialization requires runtime-lease-bound gateway readiness/u);
  assert.match(source, /policy cache deadline includes gateway runtime lease freshness/u);
  assert.match(source, /PostgreSQL runtime test proves stale runtime lease drops policy material before heartbeat renewal/u);
  assert.match(source, /revalidation tests cap cache deadline at runtime lease and reject stale runtime state/u);
  assert.match(source, /max_concurrent_authorizations_per_gateway/u);
  assert.match(source, /Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit/u);
  assert.match(source, /gateway_revocation_latency/u);
  assert.match(source, /Gateway revocation latency summary retained too few target sessions/u);
  assert.match(source, /Gateway revocation latency did not kill every revoked session/u);
  assert.match(source, /firewall_tuple_removal/u);
  assert.match(source, /Firewall tuple removal summary retained too-loose threshold/u);
  assert.match(source, /Firewall tuple removal did not delete conntrack for every revoked tuple/u);
  assert.match(source, /revoke_to_firewall_policy/u);
  assert.match(source, /Revoke-to-firewall policy summary did not retain stale replay rejection/u);
  assert.match(source, /Revoke-to-firewall policy epoch did not advance/u);
  assert.match(source, /gateway_ack_rotation/u);
  assert.match(source, /Gateway ACK rotation summary did not retain fail-closed admission denial/u);
  assert.match(source, /Gateway ACK rotation summary did not retain misbound acknowledgement reader rejection/u);
  assert.match(source, /FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH/u);
  assert.match(source, /runtime heartbeat publishes signed policy epoch/u);
  assert.match(source, /firewall_gateway_ack_rotation/u);
  assert.match(source, /Firewall\/gateway ACK rotation summary did not retain retired old-key rejection/u);
  assert.match(source, /INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT/u);
  assert.match(source, /kubeadm_ha_bootstrap_guard/u);
  assert.match(source, /Kubeadm HA bootstrap guard summary retained too few gateway\/firewall workers/u);
  assert.match(source, /gateway\/firewall workers retain at least two nodes after the largest single-zone loss/u);
  assert.match(source, /onprem_dependencies_commissioning_guard/u);
  assert.match(source, /On-prem dependencies guard summary retained too few site prerequisites/u);
  assert.match(source, /chart helper fails render on any unmet prerequisite/u);
  assert.match(source, /external_ha_services_acceptance_guard/u);
  assert.match(source, /External HA services guard summary retained too few Kubernetes\/network requirements/u);
  assert.match(source, /site values keeps production prerequisites false until evidence is attached/u);
  assert.match(source, /operations_resilience_acceptance_guard/u);
  assert.match(source, /Operations resilience guard summary retained too few backup\/restore requirements/u);
  assert.match(source, /production dossier requires operations resilience static guard and existing live SIEM\/backup\/security drill reports/u);
  assert.match(source, /entropy_key_rotation_acceptance_guard/u);
  assert.match(source, /Entropy\/key-rotation guard summary retained too few rotation\/rekey requirements/u);
  assert.match(source, /ACK rotation gates prove overlap and retired-key rejection/u);
  assert.match(source, /security_assurance_acceptance_guard/u);
  assert.match(source, /Security assurance guard summary retained too few key-ceremony\/secret requirements/u);
  assert.match(source, /status page keeps final assurance stop condition explicit/u);
  assert.match(source, /offline_supply_chain_acceptance_guard/u);
  assert.match(source, /Offline supply-chain guard summary retained too few signature\/SBOM\/provenance requirements/u);
  assert.match(source, /version pins forbid stable\/latest substitution and require new reviewed lock manifest for patches/u);
  assert.match(source, /onprem_site_workbook_guard/u);
  assert.match(source, /production_acceptance_dossier_guard/u);
  assert.match(source, /Production acceptance dossier guard summary did not retain all ten stop conditions/u);
  assert.match(source, /production stop-condition coverage maps exactly the ten status blockers/u);
  assert.match(source, /product_requirements/u);
  assert.match(source, /product_requirement_static_guard_links/u);
  assert.match(source, /product requirement traceability maps admin\/device\/user\/application control/u);
  assert.match(source, /product requirement traceability references only known stop conditions/u);
  assert.match(source, /stop_condition_live_evidence_links/u);
  assert.match(source, /stop_condition_static_guard_links/u);
  assert.match(source, /stop_condition_invariant_links/u);
  assert.match(source, /stop_condition_retained_artifact_links/u);
  assert.match(source, /external_failure_domains/u);
  assert.match(source, /external_ha_postgresql/u);
  assert.match(source, /verify-full/u);
  assert.match(source, /N\+1 300-session surviving capacity/u);
  assert.match(source, /production_dossier_verification_suite_proof/u);
  assert.match(source, /secure-transmission\.production-dossier-verification-suite-proof\.v1/u);
  assert.match(source, /requiredProductionDossierVerificationSuiteProofCheckedFiles/u);
  assert.match(source, /localProofPackSummaryVerifier/u);
  assert.match(source, /staticGuardEvidenceVerifier/u);
  assert.match(source, /artifactCustodyVerifier/u);
  assert.match(source, /signatureReportsVerifier/u);
  assert.match(source, /suite invokes hardened exact-contract dossier verifiers and retains their source locks/u);
  assert.match(source, /suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check/u);
  assert.match(source, /firewall reserved-state summary-verifier source-lock check/u);
  assert.match(source, /suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check/u);
  assert.match(source, /HA CONNECT admission-cap summary-verifier source-lock check/u);
  assert.match(source, /Production dossier verification-suite proof retained failing source checks/u);
  assert.match(source, /production_dossier_live_evidence_readiness/u);
  assert.match(source, /Local proof-pack manifest lacks production dossier live-evidence readiness source retention/u);
  assert.match(source, /product_requirement_live_evidence_readiness/u);
  assert.match(source, /product_requirements_ready/u);
  assert.match(source, /semantic live-evidence artifact has evidenceArtifactSha256 map/u);
  assert.match(source, /semantic evidence artifact \$\{evidenceArtifactName\} has SHA-256 binding/u);
  assert.match(source, /not itself completed live on-prem evidence/u);
  assert.match(source, /target_packet_path_acceptance_guard/u);
  assert.match(source, /Target packet-path acceptance guard summary did not retain 300 concurrent-user target evidence/u);
  assert.match(source, /traffic matrix proves protected apps are reachable only through tunnel and direct VIP\/backend paths are denied/u);
  assert.match(source, /target packet-path evidence bundle verifier requires exact retained artifacts/u);
  assert.match(source, /vpn_ha_traffic_acceptance_guard/u);
  assert.match(source, /VPN HA traffic acceptance guard summary did not retain 300 sessions after one gateway failure/u);
  assert.match(source, /topology requires 300 sessions before and after one gateway loss/u);
  assert.match(source, /Kubernetes runbook requires 300 sessions, loss of one gateway, and 24-72 hour soak before production/u);
  assert.match(source, /gateway_fleet_lifecycle_acceptance_guard/u);
  assert.match(source, /Gateway fleet lifecycle acceptance guard summary retained too few failover policy requirements/u);
  assert.match(source, /failover policy requires fresh gateway assertions, no arbitrary selection, token revocation, endpoint withdrawal, 300 surviving sessions, no bypass, and audit export/u);
  assert.match(source, /server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state/u);
  assert.match(source, /admin_control_plane_acceptance_guard/u);
  assert.match(source, /Admin control-plane acceptance guard summary retained no commissioned admin jump hosts/u);
  assert.match(source, /Admin control-plane acceptance guard summary retained too few checks/u);
  assert.match(source, /commissioned_admin_source_cidr_values/u);
  assert.match(source, /commissioned_admin_jump_host_ids/u);
  assert.match(source, /commissioned_administrator_device_ids/u);
  assert.match(source, /Admin control-plane acceptance guard commissioned administrator-device IDs/u);
  assert.match(source, /\$Label value mismatch/u);
  assert.match(source, /contract top-level keys exactly match the admin control-plane contract/u);
  assert.match(source, /site acceptance keys exactly match the admin control-plane contract/u);
  assert.match(source, /administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence/u);
  assert.match(source, /server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass/u);
  assert.match(source, /external_access_contract_guard/u);
  assert.match(source, /External access contract guard summary retained too few direct-denial matrix entries/u);
  assert.match(source, /direct access is denied from all non-tunnel and infrastructure network classes/u);
  assert.match(source, /product charter requires protected applications only through tunnel\/firewall and forbids routed or firewall-allowed direct paths/u);
  assert.match(source, /production_identity_pki_acceptance_guard/u);
  assert.match(source, /Production identity\/PKI acceptance guard summary retained too few device certificate requirements/u);
  assert.match(source, /device certificate acceptance requires no-PFX CSR lifecycle, RA attestation, mTLS renewal\/revocation, CRL, and revocation evidence/u);
  assert.match(source, /certificate schemas\/source reject lifecycle PFX\/private-key material and accept CSR\/attestation only/u);
  assert.match(source, /root README says production distributes no PFX and uses TPM-generated non-exportable keys plus OIDC MFA/u);
  assert.match(source, /broker_edge_mtls_crl_acceptance_guard/u);
  assert.match(source, /Broker edge mTLS\/CRL acceptance guard summary retained too few revocation rollover requirements/u);
  assert.match(source, /NGINX mTLS acceptance requires client CA\/CRL, broker-only verification, disabled session resumption, recomputed forwarded leaf, exact proxy CIDRs, and hostile-header rejection/u);
  assert.match(source, /revocation rollout acceptance requires current\/no\/revoked\/expired certificate tests, CRL digest rollout, maxUnavailable=0, CRL freshness alerting, and fail-closed behavior/u);
  assert.match(source, /windows_client_installer_enrollment_acceptance_guard/u);
  assert.match(source, /Windows client installer\/enrollment guard summary retained too few TPM enrollment requirements/u);
  assert.match(source, /TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key, public CSR, RA attestation, cleanup, exact selector, and no prompt evidence/u);
  assert.match(source, /Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested/u);
  assert.match(source, /windows_client_bypass_acceptance_guard/u);
  assert.match(source, /Windows client bypass guard summary retained too few WFP\/network bypass requirements/u);
  assert.match(source, /WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition, encrypted DNS\/QUIC, sleep, process kill, local admin, hostile driver, and failover/u);
  assert.match(source, /identity, certificate, and tunnel matrix forbids PFX\/password enrollment and requires TPM, MFA, IKEv2\/IPsec binding, revocation, and protected DNS evidence/u);
  assert.match(source, /windows_client_release_acceptance_guard/u);
  assert.match(source, /Windows client release guard summary retained too few identity\/certificate requirements/u);
  assert.match(source, /identity acceptance forbids PFX\/password prompts and requires TPM\/RA, lifecycle, CRL\/OCSP, OIDC\/MFA, and broker bridge evidence/u);
  assert.match(source, /client README states no PFX importer or bundle password exists/u);
  assert.match(source, /windows_client_app_guard_dns_acceptance_guard/u);
  assert.match(source, /Windows client app-guard\/DNS guard summary retained too few protected DNS transition requirements/u);
  assert.match(source, /WFP ALE application guard requires ALE_AUTH_CONNECT v4\/v6, exact native application IDs, fingerprints, endpoint-bound permits, all-process block, shape readback, DACL repair\/readback, and rollback rejection/u);
  assert.match(source, /DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH\/DoT\/DoQ\/QUIC, resolver failover, IPv4\/IPv6 DNS leaks, route\/adapter tamper, executable swap, and local-admin bypass attempts/u);
  assert.match(source, /windows_client_production_promotion_guard/u);
  assert.match(source, /Windows client production promotion guard summary retained too few WFP\/DNS\/no-bypass requirements/u);
  assert.match(source, /forbidden_certificate_import_api_hits/u);
  assert.match(source, /forbidden certificate-import API hits/u);
  assert.match(source, /forbidden PFX\/PKCS#12 certificate import APIs/u);
  assert.match(source, /tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup/u);
  assert.match(source, /tunnel coordinator tests assert inactive WFP health stops before tunnel startup/u);
  assert.match(source, /WFP, DNS, and no-bypass promotion requires early boot fail-closed, persistent WFP, exact app permits, DACL readback, retained native-operation fault injection, protected DNS transition, leak denial, tamper denial, and local-admin\/driver assessment evidence/u);
  assert.match(source, /target_packet_path_evidence_bundle_verification/u);
  assert.match(source, /boot-persistent target evidence/u);
  assert.match(source, /running automatic BFE and SecureTransmission\.VpnClient services/u);
  assert.match(source, /Target packet-path evidence bundle verification retained too few checks/u);
  assert.match(source, /contract top-level keys exactly match the target packet-path acceptance contract/u);
  assert.match(source, /gateway\/firewall target requirements are all explicitly true/u);
  assert.match(source, /traffic-matrix keys exactly match the target packet-path acceptance contract/u);
  assert.match(source, /traffic-matrix requirements are all explicitly true/u);
  assert.match(source, /resilience-matrix keys exactly match the target packet-path acceptance contract/u);
  assert.match(source, /resilience-matrix requirements are all explicitly true/u);
  assert.match(source, /retained-evidence keys exactly match the target packet-path evidence bundle contract/u);
  assert.match(source, /full Helm-render IPsec proof pack/u);
  assert.match(source, /nftablesConntrackApplyReport requires firewall, gateway-agent, and strongSwan units active and enabled for boot-persistent target evidence/u);
  assert.match(source, /windowsCertificateExecutableReport requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service\/UI\/IKEv2 transport\/protected-DNS hash-bound executable command evidence/u);
  assert.match(source, /Target packet-path evidence bundle verification summary did not hash-bind 23 artifacts/u);
  assert.match(source, /retained-evidence keys exactly match the target packet-path evidence bundle contract/u);
  assert.match(source, /site_mode_enabled/u);
  assert.match(source, /site_mode_checks/u);
  assert.match(source, /source_manifest_file/u);
  assert.match(source, /manifest_file/u);
  assert.match(source, /manifest_sha256/u);
  assert.match(source, /require_no_sentinels/u);
  assert.match(source, /CHANGE_ME\|PENDING_ACCEPTANCE\|REPLACE_WITH_/u);
  assert.match(source, /Post-manifest production site preflight/u);
  assert.match(source, /Source-mode production preflight/u);
  assert.match(source, /production_promotion_source_preflight/u);
  assert.match(source, /Source-mode production preflight evidence file is missing/u);
  assert.match(source, /Source-mode production preflight check count mismatch/u);
  assert.match(source, /kubernetes_ha_render/u);
  assert.match(source, /Kubernetes HA render summary did not retain 300-session N\+1 surviving capacity/u);
  assert.match(source, /Kubernetes HA render verifier log/u);
  assert.match(source, /kubernetes_production_guard/u);
  assert.match(source, /Kubernetes production guard summary retained production hostNetwork pods/u);
  assert.match(source, /Kubernetes production guard summary retained production data-plane DaemonSets/u);
  assert.match(source, /Kubernetes production guard summary did not retain placeholder manifest-hash rejection/u);
  assert.match(source, /Kubernetes production guard verifier log/u);
  assert.match(source, /Get-FileHash -Algorithm SHA256/u);
});

test('local proof-pack summary verifier default ignores failed retained proof packs and selects latest success', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath],
    { maxBuffer: 1024 * 1024 },
  );
  const result = JSON.parse(stdout);
  assert.equal(result.kind, 'secure-transmission.local-proof-pack-summary.verified.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.summary.path, latestSummaryPath);
  assert.equal(result.manifest.artifact_count, 43);
});

test('local proof-pack summary verifier accepts latest retained summary', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', latestSummaryPath],
    { maxBuffer: 1024 * 1024 },
  );
  const result = JSON.parse(stdout);
  assert.equal(result.kind, 'secure-transmission.local-proof-pack-summary.verified.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.manifest.artifact_count, 43);
  assert.equal(result.proof_pack_steps.count, 41);
  assert.equal(result.proof_pack_steps.first_step, 'server-gateway-policy-materialization');
  assert.equal(result.proof_pack_steps.logs[1].name, 'demo-acceptance');
  assert.equal(result.proof_pack_steps.last_step, 'production-promotion-site-preflight-guard');
  assert.equal(result.windows_client_commissioning_guard.self_checks, 7);
  assert.equal(result.windows_client_commissioning_guard.wfp_evidence_requirements, 9);
  assert.equal(result.windows_client_commissioning_guard.tunnel_evidence_requirements, 6);
  assert.equal(result.windows_client_commissioning_guard.installer_evidence_requirements, 7);
  assert.equal(result.windows_client_commissioning_guard.checks, 52);
  assert.equal(result.windows_client_dotnet_acceptance.sdk_version, '10.0.302');
  assert.equal(result.windows_client_dotnet_acceptance.total_tests, 307);
  assert.equal(result.windows_client_dotnet_acceptance.passed_tests, 307);
  assert.equal(result.windows_client_dotnet_acceptance.failed_tests, 0);
  assert.equal(result.windows_client_dotnet_acceptance.checks, 7);
  assert.equal(result.gateway_production_config_guard.gateway_id, 'vpn-gw-01');
  assert.equal(result.gateway_production_config_guard.runtime_heartbeat_maximum_sessions, 100);
  assert.equal(result.gateway_production_config_guard.max_concurrent_authorizations, 100);
  assert.equal(result.gateway_production_config_guard.firewall_ack_signature_algorithm, 'SignedEnvelopeV2');
  assert.equal(result.gateway_production_config_guard.firewall_ack_signed_envelope_v2_mode, 'ga');
  assert.equal(result.gateway_production_config_guard.rejected_checks, 13);
  assert.equal(result.gateway_production_config_guard.source_checks, 17);
  assert.equal(result.firewall_production_config_guard.acknowledgement_signature_algorithm, 'SignedEnvelopeV2');
  assert.equal(result.firewall_production_config_guard.acknowledgement_key_id, 'vpn-gw-01-firewall-ack-2026-a');
  assert.equal(result.firewall_production_config_guard.acknowledgement_ml_dsa65_key_id, 'vpn-gw-01-firewall-ack-ml-dsa65-2026-a');
  assert.equal(result.firewall_production_config_guard.watchdog_interval_ms, 1000);
  assert.equal(result.firewall_production_config_guard.rejected_checks, 9);
  assert.equal(result.firewall_production_config_guard.source_checks, 7);
  assert.equal(result.systemd_dac_guard.checks, 22);
  assert.equal(result.linux_dataplane_commissioning_guard.firewall_kernel_evidence_requirements, 9);
  assert.equal(result.linux_dataplane_commissioning_guard.ha_no_bypass_evidence_requirements, 9);
  assert.equal(result.linux_dataplane_commissioning_guard.checks, 42);
  assert.equal(result.kubernetes_dataplane_acceptance_guard.daemonsets, 2);
  assert.equal(result.kubernetes_dataplane_acceptance_guard.host_network_pods, 2);
  assert.equal(result.kubernetes_dataplane_acceptance_guard.production_kubernetes_managed_dataplane, 'rejected');
  assert.equal(result.kubernetes_dataplane_acceptance_guard.checks, 29);
  assert.equal(result.kubeadm_ha_bootstrap_guard.control_planes, 3);
  assert.equal(result.kubeadm_ha_bootstrap_guard.control_workers, 3);
  assert.equal(result.kubeadm_ha_bootstrap_guard.gateway_workers, 4);
  assert.equal(result.kubeadm_ha_bootstrap_guard.checks, 40);
  assert.equal(result.onprem_dependencies_commissioning_guard.site_prerequisites, 8);
  assert.equal(result.onprem_dependencies_commissioning_guard.postgres_ha_evidence_requirements, 7);
  assert.equal(result.onprem_dependencies_commissioning_guard.checks, 32);
  assert.equal(result.external_ha_services_acceptance_guard.postgres_requirements, 8);
  assert.equal(result.external_ha_services_acceptance_guard.kubernetes_network_requirements, 8);
  assert.equal(result.external_ha_services_acceptance_guard.retained_evidence_artifacts, 14);
  assert.equal(result.external_ha_services_acceptance_guard.checks, 27);
  assert.equal(result.operations_resilience_acceptance_guard.backup_restore_requirements, 8);
  assert.equal(result.operations_resilience_acceptance_guard.rollback_break_glass_requirements, 8);
  assert.equal(result.operations_resilience_acceptance_guard.checks, 27);
  assert.equal(result.entropy_key_rotation_acceptance_guard.entropy_source_requirements, 9);
  assert.equal(result.entropy_key_rotation_acceptance_guard.rotation_rekey_requirements, 10);
  assert.equal(result.entropy_key_rotation_acceptance_guard.checks, 25);
  assert.equal(result.security_assurance_acceptance_guard.key_ceremony_secret_requirements, 7);
  assert.equal(result.security_assurance_acceptance_guard.retained_evidence_artifacts, 20);
  assert.equal(result.security_assurance_acceptance_guard.checks, 27);
  assert.equal(result.offline_supply_chain_acceptance_guard.workload_images, 4);
  assert.equal(result.offline_supply_chain_acceptance_guard.signature_sbom_provenance_requirements, 10);
  assert.equal(result.offline_supply_chain_acceptance_guard.checks, 35);
  assert.equal(result.server_gateway_policy_materialization.target_sessions, 300);
  assert.equal(result.server_gateway_policy_materialization.expected_tuple_count, 300);
  assert.equal(result.server_gateway_policy_materialization.test_exit, 0);
  assert.equal(result.gateway_revocation_latency.target_sessions, 300);
  assert.equal(result.gateway_revocation_latency.killed_sessions, 300);
  assert.equal(result.gateway_revocation_latency.pending_broker_termination_after_revocation, 0);
  assert.equal(result.firewall_tuple_removal.removed_tuple_count, 300);
  assert.equal(result.firewall_tuple_removal.conntrack_deletes, 300);
  assert.equal(result.firewall_tuple_removal.pending_conntrack_deletes, 0);
  assert.equal(result.revoke_to_firewall_policy.removed_tuple_count, 300);
  assert.equal(result.revoke_to_firewall_policy.stale_policy_replay_code, 'REPLAY_ERROR');
  assert.equal(result.revoke_to_firewall_policy.stale_policy_epoch_code, 'VALIDATION_ERROR');
  assert.equal(result.gateway_ack_rotation.retired_key_status, 'rejected');
  assert.equal(result.gateway_ack_rotation.misbound_acknowledgement_reader_status, 'rejected');
  assert.equal(result.gateway_ack_rotation.misbound_acknowledgement_reader_error, 'FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH');
  assert.equal(result.gateway_ack_rotation.fail_closed_runtime_admission_reason, 'gateway_not_ready');
  assert.equal(result.gateway_ack_rotation.test_exit, 0);
  assert.equal(result.firewall_gateway_ack_rotation.old_key_overlap_status, 'applied');
  assert.equal(result.firewall_gateway_ack_rotation.new_key_overlap_status, 'applied');
  assert.equal(result.firewall_gateway_ack_rotation.retired_old_key_code, 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT');
  assert.equal(result.onprem_site_workbook_guard.availability_mode, 'external_failure_domains');
  assert.equal(result.onprem_site_workbook_guard.failure_domains, 3);
  assert.equal(result.onprem_site_workbook_guard.database_mode, 'external_ha_postgresql');
  assert.equal(result.onprem_site_workbook_guard.database_tls_mode, 'verify-full');
  assert.equal(result.onprem_site_workbook_guard.database_tls_server_name, 'postgres-ha.internal.example');
  assert.equal(result.onprem_site_workbook_guard.vpn_gateway_instances, 4);
  assert.equal(result.onprem_site_workbook_guard.firewall_instances, 4);
  assert.equal(result.onprem_site_workbook_guard.vpn_surviving_capacity_after_one_loss, 300);
  assert.equal(result.onprem_site_workbook_guard.forbidden_secret_material_names, 0);
  assert.equal(result.onprem_site_workbook_guard.checks, 39);
  assert.equal(result.production_acceptance_dossier_guard.production_stop_conditions, 10);
  assert.equal(result.production_acceptance_dossier_guard.unmapped_production_stop_conditions, 0);
  assert.equal(result.production_acceptance_dossier_guard.duplicate_production_stop_condition_numbers, 0);
  assert.equal(result.production_acceptance_dossier_guard.stop_condition_live_evidence_links, 36);
  assert.equal(result.production_acceptance_dossier_guard.stop_condition_static_guard_links, 31);
  assert.equal(result.production_acceptance_dossier_guard.stop_condition_invariant_links, 19);
  assert.equal(result.production_acceptance_dossier_guard.stop_condition_retained_artifact_links, 26);
  assert.equal(result.production_acceptance_dossier_guard.product_requirements, 8);
  assert.equal(result.production_acceptance_dossier_guard.product_requirement_stop_condition_links, 30);
  assert.equal(result.production_acceptance_dossier_guard.product_requirement_static_guard_links, 40);
  assert.equal(result.production_acceptance_dossier_guard.product_requirement_live_evidence_links, 33);
  assert.equal(result.production_acceptance_dossier_guard.product_requirement_invariant_links, 21);
  assert.equal(result.production_acceptance_dossier_guard.product_requirement_retained_artifact_links, 27);
  assert.equal(result.production_dossier_verification_suite_proof.test_exit_code, 0);
  assert.equal(result.production_dossier_verification_suite_proof.source_checks, 23);
  assert.equal(result.target_packet_path_acceptance_guard.minimum_concurrent_users, 300);
  assert.equal(result.target_packet_path_acceptance_guard.checks, 35);
  assert.equal(result.vpn_ha_traffic_acceptance_guard.gateway_firewall_workers, 4);
  assert.equal(result.vpn_ha_traffic_acceptance_guard.required_sessions_after_failure, 300);
  assert.equal(result.vpn_ha_traffic_acceptance_guard.checks, 29);
  assert.equal(result.gateway_fleet_lifecycle_acceptance_guard.fleet_topology_requirements, 5);
  assert.equal(result.gateway_fleet_lifecycle_acceptance_guard.failover_policy_requirements, 7);
  assert.equal(result.gateway_fleet_lifecycle_acceptance_guard.checks, 29);
  assert.deepEqual(result.admin_control_plane_acceptance_guard.commissioned_admin_source_cidr_values, ['10.20.10.0/24']);
  assert.equal(result.admin_control_plane_acceptance_guard.commissioned_admin_jump_hosts, 1);
  assert.deepEqual(result.admin_control_plane_acceptance_guard.commissioned_admin_jump_host_ids, ['admin-jump-01']);
  assert.equal(result.admin_control_plane_acceptance_guard.commissioned_administrator_devices, 2);
  assert.deepEqual(result.admin_control_plane_acceptance_guard.commissioned_administrator_device_ids, [
    'admin-workstation-01',
    'break-glass-admin-01',
  ]);
  assert.equal(result.admin_control_plane_acceptance_guard.forbidden_secret_bundle_retained_artifacts, 0);
  assert.equal(result.admin_control_plane_acceptance_guard.checks, 37);
  assert.equal(result.external_access_contract_guard.gateway_endpoints, 4);
  assert.equal(result.external_access_contract_guard.denied_direct_network_classes, 7);
  assert.equal(result.external_access_contract_guard.direct_denial_matrix_entries, 14);
  assert.equal(result.external_access_contract_guard.checks, 57);
  assert.equal(result.production_identity_pki_acceptance_guard.identity_mfa_requirements, 12);
  assert.equal(result.production_identity_pki_acceptance_guard.device_certificate_requirements, 14);
  assert.equal(result.production_identity_pki_acceptance_guard.checks, 45);
  assert.equal(result.broker_edge_mtls_crl_acceptance_guard.sni_load_balancer_requirements, 8);
  assert.equal(result.broker_edge_mtls_crl_acceptance_guard.revocation_rollover_requirements, 8);
  assert.equal(result.broker_edge_mtls_crl_acceptance_guard.checks, 31);
  assert.equal(result.windows_client_installer_enrollment_acceptance_guard.tpm_enrollment_requirements, 8);
  assert.equal(result.windows_client_installer_enrollment_acceptance_guard.certificate_lifecycle_requirements, 8);
  assert.equal(result.windows_client_installer_enrollment_acceptance_guard.checks, 32);
  assert.equal(result.windows_client_bypass_acceptance_guard.wfp_network_bypass_requirements, 12);
  assert.equal(result.windows_client_bypass_acceptance_guard.identity_certificate_tunnel_requirements, 6);
  assert.equal(result.windows_client_bypass_acceptance_guard.checks, 22);
  assert.equal(result.windows_client_release_acceptance_guard.identity_certificate_acceptance_requirements, 8);
  assert.equal(result.windows_client_release_acceptance_guard.network_bypass_acceptance_requirements, 8);
  assert.equal(result.windows_client_release_acceptance_guard.checks, 24);
  assert.equal(result.windows_client_app_guard_dns_acceptance_guard.wfp_ale_application_guard_requirements, 8);
  assert.equal(result.windows_client_app_guard_dns_acceptance_guard.protected_dns_transition_requirements, 8);
  assert.equal(result.windows_client_app_guard_dns_acceptance_guard.checks, 27);
  assert.equal(result.windows_client_production_promotion_guard.wfp_dns_no_bypass_requirements, 9);
  assert.equal(result.windows_client_production_promotion_guard.tunnel_ipsec_requirements, 8);
  assert.equal(result.windows_client_production_promotion_guard.forbidden_certificate_import_api_hits, 0);
  assert.equal(result.windows_client_production_promotion_guard.checks, 36);
  assert.equal(result.target_packet_path_evidence_bundle_verification.bundle_artifact_count, 23);
  assert.equal(result.target_packet_path_evidence_bundle_verification.expected_artifact_count, 23);
  assert.equal(result.target_packet_path_evidence_bundle_verification.artifact_hashes, 23);
  assert.equal(result.target_packet_path_evidence_bundle_verification.checks, 91);
  assert.equal(result.production_promotion_source_preflight.synthetic_negative_cases, 10);
  assert.equal(result.production_promotion_source_preflight.checks, 31);
  assert.equal(result.production_promotion_site_preflight.site_mode_checks, 29);
  assert.equal(result.production_promotion_site_preflight.checks, 61);
  assert.equal(result.production_promotion_preflight_guard.checks, 31);
  assert.equal(result.production_promotion_site_preflight_guard.site_mode_checks, 29);
  assert.equal(result.production_promotion_site_preflight_guard.checks, 61);
  assert.equal(result.kubernetes_ha_render.resources, 23);
  assert.equal(result.kubernetes_ha_render.gateway_ids, 4);
  assert.equal(result.kubernetes_ha_render.sessions_per_gateway_node, 100);
  assert.equal(result.kubernetes_ha_render.max_concurrent_authorizations_per_gateway, 100);
  assert.equal(result.kubernetes_ha_render.n_plus_one_surviving_gateway_nodes, 3);
  assert.equal(result.kubernetes_ha_render.n_plus_one_surviving_capacity, 300);
  assert.equal(result.kubernetes_production_guard.production_resource_count, 17);
  assert.equal(result.kubernetes_production_guard.production_hostNetwork_count, 0);
  assert.equal(result.kubernetes_production_guard.production_daemonset_count, 0);
  assert.equal(result.kubernetes_production_guard.experimental_production_exit, 1);
  assert.equal(result.kubernetes_production_guard.pending_evidence_exit, 1);
  assert.equal(result.kubernetes_production_guard.placeholder_manifest_hash_exit, 1);
});

test('local proof-pack summary verifier accepts copied proof pack with workstation-specific recorded manifest path', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-copied-summary-'));
  const manifestDirectory = join(directory, 'demo-evidence-manifest');
  await mkdir(manifestDirectory, { recursive: true });
  const summaryPath = join(directory, 'summary.json');
  const embeddedManifestPath = join(manifestDirectory, 'manifest.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const manifestSource = await readFile(join(dirname(latestSummaryPath), 'demo-evidence-manifest', 'manifest.json'), 'utf8');

  summary.manifest.path = join(directory, 'old-workstation', 'missing', 'manifest.json');
  await writeFile(embeddedManifestPath, manifestSource, 'utf8');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath],
    { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 },
  );
  const result = parseJsonAllowBom(stdout);
  assert.equal(result.kind, 'secure-transmission.local-proof-pack-summary.verified.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.manifest.path, embeddedManifestPath);
  assert.equal(result.manifest.recorded_path, summary.manifest.path);
}
);

test('local proof-pack summary verifier rejects failing production dossier verification-suite proof source checks', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-suite-proof-'));
  const summaryPath = join(directory, 'summary.json');
  const forgedEvidencePath = join(directory, 'production-dossier-verification-suite-proof.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const suiteProofEvidence = parseJsonAllowBom(await readFile(summary.production_dossier_verification_suite_proof.evidence_file, 'utf8'));

  assert.ok(suiteProofEvidence.source_checks.length > 0);
  suiteProofEvidence.source_checks[0] = {
    ...suiteProofEvidence.source_checks[0],
    passed: false,
  };
  assert.equal(suiteProofEvidence.check_count, summary.production_dossier_verification_suite_proof.source_checks);

  summary.production_dossier_verification_suite_proof.evidence_file = forgedEvidencePath;
  await writeFile(forgedEvidencePath, `${JSON.stringify(suiteProofEvidence, null, 2)}\n`, 'utf8');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production dossier verification-suite proof retained failing source checks/u,
  );
});

test('local proof-pack summary verifier rejects missing required orchestration steps', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-missing-step-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.steps = summary.steps.filter((step) => step.name !== 'offline-supply-chain-acceptance-guard');
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Local proof-pack summary did not retain the exact required step orchestration/u,
  );
});

test('local proof-pack summary verifier rejects failed orchestration step exit codes', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-failed-step-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const step = summary.steps.find((candidate) => candidate.name === 'production-promotion-site-preflight-guard');
  step.exit_code = 1;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Local proof-pack step production-promotion-site-preflight-guard did not retain a zero exit code/u,
  );
});

test('local proof-pack summary verifier rejects production dossier suite proof missing hardened checked files', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-suite-proof-checked-files-'));
  const summaryPath = join(directory, 'summary.json');
  const forgedEvidencePath = join(directory, 'production-dossier-verification-suite-proof.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const suiteProofEvidence = parseJsonAllowBom(await readFile(summary.production_dossier_verification_suite_proof.evidence_file, 'utf8'));

  assert.ok(suiteProofEvidence.checked_files.staticGuardEvidenceVerifier);
  delete suiteProofEvidence.checked_files.staticGuardEvidenceVerifier;

  summary.production_dossier_verification_suite_proof.evidence_file = forgedEvidencePath;
  await writeFile(forgedEvidencePath, `${JSON.stringify(suiteProofEvidence, null, 2)}\n`, 'utf8');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production dossier verification-suite proof did not retain the staticGuardEvidenceVerifier checked file/u,
  );
});

test('local proof-pack summary verifier rejects production dossier suite proof without firewall summary-verifier source lock', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-suite-proof-firewall-summary-'));
  const summaryPath = join(directory, 'summary.json');
  const forgedEvidencePath = join(directory, 'production-dossier-verification-suite-proof.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const suiteProofEvidence = parseJsonAllowBom(await readFile(summary.production_dossier_verification_suite_proof.evidence_file, 'utf8'));

  const requiredCheckIndex = suiteProofEvidence.source_checks.findIndex(
    (check) =>
      check.name ===
      'suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check',
  );
  assert.notEqual(requiredCheckIndex, -1);
  suiteProofEvidence.source_checks[requiredCheckIndex] = {
    ...suiteProofEvidence.source_checks[requiredCheckIndex],
    name: 'renamed firewall summary verifier source lock',
  };

  summary.production_dossier_verification_suite_proof.evidence_file = forgedEvidencePath;
  await writeFile(forgedEvidencePath, `${JSON.stringify(suiteProofEvidence, null, 2)}\n`, 'utf8');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production dossier verification-suite proof did not retain the firewall reserved-state summary-verifier source-lock\s+check/u,
  );
});

test('local proof-pack summary verifier rejects production dossier suite proof without HA admission-cap summary-verifier source lock', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-suite-proof-ha-admission-cap-'));
  const summaryPath = join(directory, 'summary.json');
  const forgedEvidencePath = join(directory, 'production-dossier-verification-suite-proof.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const suiteProofEvidence = parseJsonAllowBom(await readFile(summary.production_dossier_verification_suite_proof.evidence_file, 'utf8'));

  const requiredCheckIndex = suiteProofEvidence.source_checks.findIndex(
    (check) =>
      check.name ===
      'suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check',
  );
  assert.notEqual(requiredCheckIndex, -1);
  suiteProofEvidence.source_checks[requiredCheckIndex] = {
    ...suiteProofEvidence.source_checks[requiredCheckIndex],
    name: 'renamed HA admission-cap summary verifier source lock',
  };

  summary.production_dossier_verification_suite_proof.evidence_file = forgedEvidencePath;
  await writeFile(forgedEvidencePath, `${JSON.stringify(suiteProofEvidence, null, 2)}\n`, 'utf8');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production dossier verification-suite proof did not retain the HA CONNECT admission-cap summary-verifier source-lock\s+check/u,
  );
});

test('local proof-pack summary verifier rejects weakened production stop-condition coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-stop-condition-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.production_acceptance_dossier_guard.production_stop_conditions = 9;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production acceptance dossier guard summary did not retain all ten stop conditions/u,
  );
});

test('local proof-pack summary verifier rejects weakened production product-requirement traceability', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-product-requirements-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.production_acceptance_dossier_guard.product_requirements = 7;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production acceptance dossier guard summary did not retain the eight product-requirement traceability rows/u,
  );
});

test('local proof-pack summary verifier rejects weakened target packet-path concurrent-user evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-target-path-users-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.target_packet_path_acceptance_guard.minimum_concurrent_users = 299;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Target packet-path acceptance guard summary did not retain 300 concurrent-user target evidence/u,
  );
});

test('local proof-pack summary verifier rejects weakened VPN HA after-failure capacity', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-vpn-ha-capacity-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.vpn_ha_traffic_acceptance_guard.required_sessions_after_failure = 299;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /VPN HA traffic acceptance guard summary did not retain 300 sessions after one gateway failure/u,
  );
});

test('local proof-pack summary verifier rejects weakened gateway fleet failover policy coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-gateway-fleet-failover-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.gateway_fleet_lifecycle_acceptance_guard.failover_policy_requirements = 6;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Gateway fleet lifecycle acceptance guard summary retained too few failover policy requirements/u,
  );
});

test('local proof-pack summary verifier rejects missing commissioned admin jump-host evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-admin-jump-host-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.admin_control_plane_acceptance_guard.commissioned_admin_jump_hosts = 0;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Admin control-plane acceptance guard summary retained no commissioned admin jump hosts/u,
  );
});

test('local proof-pack summary verifier rejects mismatched commissioned admin device inventory values', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-admin-device-values-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.admin_control_plane_acceptance_guard.commissioned_administrator_device_ids = [
    'admin-workstation-01',
    'unauthorized-admin-pc',
  ];
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Admin control-plane acceptance guard commissioned administrator-device IDs value mismatch/u,
  );
});

test('local proof-pack summary verifier rejects downgraded admin control-plane check coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-admin-control-count-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.admin_control_plane_acceptance_guard.checks = 36;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Admin control-plane acceptance guard summary retained too few checks/u,
  );
});

test('local proof-pack summary verifier rejects weakened external direct-denial matrix coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-direct-denial-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.external_access_contract_guard.direct_denial_matrix_entries = 13;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /External access contract guard summary retained too few direct-denial matrix entries/u,
  );
});

test('local proof-pack summary verifier rejects weakened production identity/PKI certificate coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-identity-pki-cert-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.production_identity_pki_acceptance_guard.device_certificate_requirements = 13;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production identity\/PKI acceptance guard summary retained too few device certificate requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened broker edge revocation rollover coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-broker-revocation-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.broker_edge_mtls_crl_acceptance_guard.revocation_rollover_requirements = 7;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Broker edge mTLS\/CRL acceptance guard summary retained too few revocation rollover requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened Windows installer TPM enrollment coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-windows-installer-tpm-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.windows_client_installer_enrollment_acceptance_guard.tpm_enrollment_requirements = 7;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client installer\/enrollment guard summary retained too few TPM enrollment requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened Windows WFP bypass coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-windows-wfp-bypass-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.windows_client_bypass_acceptance_guard.wfp_network_bypass_requirements = 11;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client bypass guard summary retained too few WFP\/network bypass requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened Windows release no-PFX identity coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-windows-release-identity-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.windows_client_release_acceptance_guard.identity_certificate_acceptance_requirements = 7;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client release guard summary retained too few identity\/certificate requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened Windows protected-DNS coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-windows-protected-dns-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.windows_client_app_guard_dns_acceptance_guard.protected_dns_transition_requirements = 7;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client app-guard\/DNS guard summary retained too few protected DNS transition requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened Windows production no-bypass promotion coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-windows-production-nobypass-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.windows_client_production_promotion_guard.wfp_dns_no_bypass_requirements = 7;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client production promotion guard summary retained too few WFP\/DNS\/no-bypass requirements/u,
  );
});

test('local proof-pack summary verifier rejects Windows production promotion evidence without tunnel-coordinator WFP startup gate', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-windows-production-tunnel-coordinator-'));
  const summaryPath = join(directory, 'summary.json');
  const forgedEvidencePath = join(directory, 'windows-client-production-promotion-guard.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const evidence = parseJsonAllowBom(await readFile(summary.windows_client_production_promotion_guard.evidence_file, 'utf8'));
  const requiredCheckName =
    'tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup and refuses inactive or wrong-generation protection health';
  const checkIndex = evidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(checkIndex, -1);
  evidence.checks[checkIndex] = {
    name: 'tunnel coordinator applies WFP before tunnel startup',
    passed: true,
  };
  assert.equal(evidence.checks.length, summary.windows_client_production_promotion_guard.checks);

  summary.windows_client_production_promotion_guard.evidence_file = forgedEvidencePath;
  await writeFile(forgedEvidencePath, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client production promotion guard[\s\S]*tunnel coordinator verifies the applied\s+fail-closed WFP inventory/u,
  );
});

test('local proof-pack summary verifier rejects weakened gateway production freshness', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-gateway-production-freshness-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.gateway_production_config_guard.rejected_checks = 12;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Gateway production config guard summary retained too few rejection checks/u,
  );
});

test('local proof-pack summary verifier rejects gateway production evidence without durable queue recovery checks', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-gateway-production-queue-recovery-'));
  const summaryPath = join(directory, 'summary.json');
  const forgedEvidencePath = join(directory, 'gateway-production-config-guard.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const evidence = parseJsonAllowBom(await readFile(summary.gateway_production_config_guard.evidence_file, 'utf8'));
  const requiredCheckNames = new Set([
    'gateway durable state write queue recovers after a failed persistence attempt',
    'gateway strongSwan control terminates IKE SAs through swanctl without a shell',
    'gateway service-token emergency revocation terminates active sessions immediately',
    'gateway runtime admission reserves in-flight authorizations against maximum session capacity',
    'gateway configuration caps concurrent authorizations at runtime maximum sessions',
    'gateway service-token revocation withdraws runtime readiness immediately',
    'gateway assertion admission requires current runtime service-token binding',
    'gateway assertion redemption requires runtime token-bound readiness',
    'gateway session heartbeat renewal requires current runtime lease and firewall generation',
  ]);
  assert.equal(evidence.source_checks.filter((check) => requiredCheckNames.has(check.name)).length, 9);
  evidence.source_checks = evidence.source_checks.map((check) =>
    requiredCheckNames.has(check.name)
      ? { ...check, name: `renamed ${check.name}` }
      : check,
  );
  assert.equal(evidence.source_checks.length, summary.gateway_production_config_guard.source_checks);

  summary.gateway_production_config_guard.evidence_file = forgedEvidencePath;
  await writeFile(forgedEvidencePath, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Gateway production config guard[\s\S]*gateway durable state write queue recovers after a failed\s+persistence attempt/u,
  );
});

test('local proof-pack summary verifier rejects weakened firewall production config', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-firewall-production-config-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.firewall_production_config_guard.rejected_checks = 8;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Firewall production config guard summary retained too few rejection checks/u,
  );
});

test('local proof-pack summary verifier rejects firewall production evidence without mandatory source checks', async () => {
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const originalEvidence = parseJsonAllowBom(await readFile(summary.firewall_production_config_guard.evidence_file, 'utf8'));
  for (const { requiredCheckName, renamedCheckName, expectedError } of [
    {
      requiredCheckName: 'firewall acknowledgement publisher queue recovers after failed publication',
      renamedCheckName: 'renamed firewall acknowledgement publisher queue recovery check',
      expectedError: /Firewall production config guard[\s\S]*firewall acknowledgement publisher queue recovers after\s+failed publication/u,
    },
    {
      requiredCheckName: 'firewall reserved state rejects unbound retained policy material before acknowledgement',
      renamedCheckName: 'renamed firewall reserved-state policy binding source check',
      expectedError: /Firewall production config guard[\s\S]*firewall reserved state rejects unbound retained policy\s+material before acknowledgement/u,
    },
  ]) {
    const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-firewall-source-check-'));
    const summaryPath = join(directory, 'summary.json');
    const forgedEvidencePath = join(directory, 'firewall-production-config-guard.json');
    const forgedSummary = structuredClone(summary);
    const evidence = structuredClone(originalEvidence);
    const checkIndex = evidence.source_checks.findIndex((check) => check.name === requiredCheckName);
    assert.notEqual(checkIndex, -1);
    evidence.source_checks[checkIndex] = {
      ...evidence.source_checks[checkIndex],
      name: renamedCheckName,
    };
    assert.equal(evidence.source_checks.length, forgedSummary.firewall_production_config_guard.source_checks);

    forgedSummary.firewall_production_config_guard.evidence_file = forgedEvidencePath;
    await writeFile(forgedEvidencePath, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
    await writeFile(summaryPath, `${JSON.stringify(forgedSummary, null, 2)}\n`, 'utf8');

    await assert.rejects(
      execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath], {
        cwd: dirname(scriptPath),
        maxBuffer: 1024 * 1024,
      }),
      expectedError,
    );
  }
});

test('local proof-pack summary verifier rejects weakened Linux dataplane no-bypass coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-linux-dataplane-nobypass-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.linux_dataplane_commissioning_guard.ha_no_bypass_evidence_requirements = 8;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Linux dataplane commissioning guard summary retained too few HA\/no-bypass requirements/u,
  );
});

test('local proof-pack summary verifier rejects Kubernetes dataplane production acceptance drift', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-kubernetes-dataplane-production-drift-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.kubernetes_dataplane_acceptance_guard.production_kubernetes_managed_dataplane = 'accepted';
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Kubernetes dataplane acceptance guard summary did not retain production rejection/u,
  );
});

test('local proof-pack summary verifier rejects weakened policy materialization tuple coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-policy-materialization-tuples-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.server_gateway_policy_materialization.expected_tuple_count = 299;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Server gateway policy materialization summary retained too few expected firewall tuples/u,
  );
});

test('local proof-pack summary verifier rejects weakened gateway revocation session coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-gateway-revocation-sessions-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.gateway_revocation_latency.target_sessions = 299;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Gateway revocation latency summary retained too few target sessions/u,
  );
});

test('local proof-pack summary verifier rejects weakened firewall tuple removal threshold', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-firewall-tuple-threshold-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.firewall_tuple_removal.threshold_ms = 6000;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Firewall tuple removal summary retained too-loose threshold/u,
  );
});

test('local proof-pack summary verifier rejects weakened revoke stale replay protection', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-revoke-stale-replay-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.revoke_to_firewall_policy.stale_policy_replay_code = 'VALIDATION_ERROR';
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Revoke-to-firewall policy summary did not retain stale replay rejection/u,
  );
});

test('local proof-pack summary verifier rejects weakened gateway ACK fail-closed admission', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-gateway-ack-admission-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.gateway_ack_rotation.fail_closed_runtime_admission_status = 'allowed';
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Gateway ACK rotation summary did not retain fail-closed admission denial/u,
  );
});

test('local proof-pack summary verifier rejects weakened firewall ACK retired-key protection', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-firewall-ack-retired-key-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.firewall_gateway_ack_rotation.retired_old_key_status = 'applied';
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Firewall\/gateway ACK rotation summary did not retain retired old-key rejection/u,
  );
});

test('local proof-pack summary verifier rejects weakened kubeadm gateway worker HA coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-kubeadm-gateway-workers-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.kubeadm_ha_bootstrap_guard.gateway_workers = 3;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Kubeadm HA bootstrap guard summary retained too few gateway\/firewall workers/u,
  );
});

test('local proof-pack summary verifier rejects weakened on-prem dependency prerequisites', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-onprem-prerequisites-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.onprem_dependencies_commissioning_guard.site_prerequisites = 7;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /On-prem dependencies guard summary retained too few site prerequisites/u,
  );
});

test('local proof-pack summary verifier rejects weakened external HA Kubernetes network coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-external-ha-k8s-network-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.external_ha_services_acceptance_guard.kubernetes_network_requirements = 7;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /External HA services guard summary retained too few Kubernetes\/network requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened operations backup coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-operations-backup-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.operations_resilience_acceptance_guard.backup_restore_requirements = 7;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Operations resilience guard summary retained too few backup\/restore requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened entropy rekey coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-entropy-rekey-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.entropy_key_rotation_acceptance_guard.rotation_rekey_requirements = 9;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Entropy\/key-rotation guard summary retained too few rotation\/rekey requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened security key-ceremony coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-security-key-ceremony-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.security_assurance_acceptance_guard.key_ceremony_secret_requirements = 6;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Security assurance guard summary retained too few key-ceremony\/secret requirements/u,
  );
});

test('local proof-pack summary verifier rejects weakened offline supply-chain integrity coverage', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-offline-integrity-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.offline_supply_chain_acceptance_guard.signature_sbom_provenance_requirements = 9;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Offline supply-chain guard summary retained too few signature\/SBOM\/provenance requirements/u,
  );
});

test('local proof-pack summary verifier rejects downgraded Windows commissioning guard count', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-windows-commissioning-count-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.windows_client_commissioning_guard.checks = 41;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client commissioning guard summary did not retain the 51-check exact production commissioning policy/u,
  );
});

test('local proof-pack summary verifier rejects skipped Kubernetes HA render evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-ha-render-skipped-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.kubernetes_ha_render.skipped = true;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Local proof-pack summary reports Kubernetes HA render as skipped/u,
  );
});

test('local proof-pack summary verifier rejects Windows evidence without executable inventory path-safety check', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-windows-commissioning-policy-'));
  const summaryPath = join(directory, 'summary.json');
  const forgedEvidencePath = join(directory, 'windows-client-commissioning-guard.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const windowsEvidence = parseJsonAllowBom(await readFile(summary.windows_client_commissioning_guard.evidence_file, 'utf8'));

  const policyCheckName = 'service configuration rejects unsafe executable inventory paths before runtime digest or WFP application-ID use';
  const policyCheckIndex = windowsEvidence.checks.findIndex((check) => check.name === policyCheckName);
  assert.notEqual(policyCheckIndex, -1);
  windowsEvidence.checks[policyCheckIndex] = {
    name: 'service configuration rejects obvious non-executable paths',
    passed: true,
  };
  assert.equal(windowsEvidence.checks.length, summary.windows_client_commissioning_guard.checks);

  summary.windows_client_commissioning_guard.evidence_file = forgedEvidencePath;
  await writeFile(forgedEvidencePath, `${JSON.stringify(windowsEvidence, null, 2)}\n`, 'utf8');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client commissioning guard evidence did not retain the executable inventory path-safety policy check/u,
  );
});

test('local proof-pack summary verifier rejects gateway production evidence without strongSwan control source check', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-strongswan-control-'));
  const summaryPath = join(directory, 'summary.json');
  const forgedEvidencePath = join(directory, 'gateway-production-config-guard.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  const gatewayEvidence = parseJsonAllowBom(await readFile(summary.gateway_production_config_guard.evidence_file, 'utf8'));

  const controlCheckName = 'gateway strongSwan control terminates IKE SAs through swanctl without a shell';
  const controlCheckIndex = gatewayEvidence.source_checks.findIndex((check) => check.name === controlCheckName);
  assert.notEqual(controlCheckIndex, -1);
  gatewayEvidence.source_checks[controlCheckIndex] = {
    name: 'gateway control path has generic session termination',
    passed: true,
  };
  assert.equal(gatewayEvidence.source_checks.length, summary.gateway_production_config_guard.source_checks);

  summary.gateway_production_config_guard.evidence_file = forgedEvidencePath;
  await writeFile(forgedEvidencePath, `${JSON.stringify(gatewayEvidence, null, 2)}\n`, 'utf8');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Gateway production config guard evidence missing source check:\s+gateway strongSwan control terminates IKE SAs through\s+swanctl without a shell/u,
  );
});

test('local proof-pack summary verifier rejects missing post-manifest site preflight summary', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-summary-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  delete summary.production_promotion_site_preflight_guard;
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /lacks post-manifest production site preflight evidence/u,
  );
});

test('local proof-pack summary verifier rejects missing source-mode preflight evidence file', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-summary-source-'));
  const copyPath = join(directory, 'summary.json');
  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.production_promotion_preflight_guard.evidence_file = join(directory, 'missing-source-preflight.json');
  await writeFile(copyPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-SummaryPath', copyPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Source-mode production preflight evidence file is missing/u,
  );
});
