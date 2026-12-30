import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import nodeTest from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/verify-demo-evidence-manifest.ps1', import.meta.url));
const latestProofPackPath = fileURLToPath(
  new URL('../../deploy/runtime/tunnel/evidence/local-proof-pack-20260727T071220Z', import.meta.url),
);
const latestManifestPath = fileURLToPath(
  new URL('../../deploy/runtime/tunnel/evidence/local-proof-pack-20260727T071220Z/demo-evidence-manifest/manifest.json', import.meta.url),
);
const source = await readFile(scriptPath, 'utf8');
const retainedManifestFixtureAvailable = existsSync(latestManifestPath);
const sourceLockTestName = 'demo evidence manifest verifier checks hashes and all proof classes';

function test(name, fn) {
  if (!retainedManifestFixtureAvailable && name !== sourceLockTestName) {
    return nodeTest(name, {
      skip: 'retained demo evidence manifest fixture is archived outside the cleaned repository; run against the evidence store for live verification',
    }, () => {});
  }
  return nodeTest(name, fn);
}

function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

test(sourceLockTestName, () => {
  assert.match(source, /secure-transmission\.demo-evidence-manifest\.verified\.v1/u);
  assert.match(source, /Get-FileHash -Algorithm SHA256/u);
  assert.match(source, /diagnose-client-bundles/u);
  assert.match(source, /integrity_manifest_verified_all_bundles/u);
  assert.match(source, /client-bundle integrity-manifest verification proof/u);
  assert.match(source, /pfx_password_matches_all_bundles/u);
  assert.match(source, /required_demo_tcp_reachability_present_all_bundles/u);
  assert.match(source, /require_prompt_free_demo_root/u);
  assert.match(source, /prompt-free demo root requirement flag/u);
  assert.match(source, /prompt_free_demo_root_ready_all_bundles/u);
  assert.match(source, /ready_for_browser_demo_all_bundles/u);
  assert.match(source, /TCP 8443\/9443 reachability for every copied client bundle/u);
  assert.match(source, /prompt-free demo root trust readiness status for every copied client bundle/u);
  assert.match(source, /ready for browser demo/u);
  assert.match(source, /client_bundle_diagnosis_import_attempted/u);
  assert.match(source, /production_enrollment_guard_rejected_all_bundles/u);
  assert.match(source, /production enrollment guard rejects every demo PFX bundle/u);
  assert.match(source, /production_enrollment_guard_certificate_import_attempted/u);
  assert.match(source, /production_enrollment_guard_exit_code/u);
  assert.match(source, /per-bundle production enrollment guard rejection/u);
  assert.match(source, /diagnose-client-bundle/u);
  assert.match(source, /required_evidence_present/u);
  assert.match(source, /required_demo_tcp_reachability_present/u);
  assert.match(source, /prompt_free_demo_root_ready/u);
  assert.match(source, /ready_for_browser_demo/u);
  assert.match(source, /browser 400 guidance/u);
  assert.match(source, /helper diagnosis that attempted certificate import/u);
  assert.match(source, /inner diagnosis without prompt-free demo root trust readiness status/u);
  assert.match(source, /local-proof-pack-\*/u);
  assert.match(source, /demo-evidence-manifest\\manifest\.json/u);
  assert.match(source, /proofPackManifestPath/u);
  assert.match(source, /proof_pack_summary/u);
  assert.match(source, /secure-transmission\.local-proof-pack\.v1/u);
  assert.match(source, /proof_pack_summary\.result -eq 'success'/u);
  assert.match(source, /Pick the newest successful manifest by default/u);
  assert.match(source, /kubernetes_ha_render\.skipped/u);
  assert.match(source, /secure-transmission\.demo-acceptance-evidence\.v1/u);
  assert.match(source, /verify-tunnel-login/u);
  assert.match(source, /tunnel_login_proof_requested/u);
  assert.match(source, /Get-OptionalProperty -Object \$manifestTunnelLoginProof -Name 'retained'/u);
  assert.match(source, /demo-login identity source/u);
  assert.match(source, /Manifest tunnel-login identity_id is invalid/u);
  assert.match(source, /Manifest tunnel-login allow proof lacks gateway-to-backend TLS 1\.3/u);
  assert.match(source, /packet_path_ipsec/u);
  assert.match(source, /linux-xfrm-ipsec-stxfrm0/u);
  assert.match(source, /ikev2_udp500_and_4500_required/u);
  assert.match(source, /software-capacity-result/u);
  assert.match(source, /server-gateway-policy-materialization-result\.v1/u);
  assert.match(source, /server_gateway_policy_materialization/u);
  assert.match(source, /gateway_policy_snapshot_file/u);
  assert.match(source, /gateway_policy_snapshot_safety_checks/u);
  assert.match(source, /gateway_policy_snapshot_safety_checks\)\.Count -ge 8/u);
  assert.match(source, /gateway policy route reads and signs current policy epoch/u);
  assert.match(source, /gateway readiness requires positive signed policy epoch/u);
  assert.match(source, /PostgreSQL policy materialization requires runtime-lease-bound gateway readiness/u);
  assert.match(source, /policy cache deadline includes gateway runtime lease freshness/u);
  assert.match(source, /PostgreSQL runtime test proves stale runtime lease drops policy material before heartbeat renewal/u);
  assert.match(source, /revalidation tests cap cache deadline at runtime lease and reject stale runtime state/u);
  assert.match(source, /missing required signed firewall snapshot source check/u);
  assert.match(source, /gateway-revocation-latency-result\.v1/u);
  assert.match(source, /below 300 sessions/u);
  assert.match(source, /firewall-tuple-removal-result\.v1/u);
  assert.match(source, /revoke-to-firewall-policy-result\.v1/u);
  assert.match(source, /stale_policy_replay_code/u);
  assert.match(source, /initial_policy_epoch/u);
  assert.match(source, /post_revoke_policy_epoch/u);
  assert.match(source, /stale_policy_epoch_code/u);
  assert.match(source, /firewall-production-config-guard-result\.v1/u);
  assert.match(source, /ACKNOWLEDGEMENT_REQUIRED/u);
  assert.match(source, /ACK_SIGNED_ENVELOPE_V2_REQUIRED/u);
  assert.match(source, /acknowledgement_signature_algorithm/u);
  assert.match(source, /acknowledgement_ml_dsa65_key_id/u);
  assert.match(source, /WATCHDOG_TOO_SLOW/u);
  assert.match(source, /POLICY_EPOCH_FLOOR_REQUIRED/u);
  assert.match(source, /minimum_policy_epoch/u);
  assert.match(source, /IPV6_TUPLES_NOT_COMMISSIONED/u);
  assert.match(source, /allow_ipv6_tuples/u);
  assert.match(source, /PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH/u);
  assert.match(source, /firewallConfigRejected\.Count -ge 9/u);
  assert.match(source, /firewallProductionConfigSourceChecks/u);
  assert.match(source, /firewall lock regression rejects malformed live-PID locks before trusting ownership/u);
  assert.match(source, /firewall acknowledgement publisher queue recovers after failed publication/u);
  assert.match(source, /firewall conntrack cleanup drops re-authorized tuples from stale retry state/u);
  assert.match(source, /firewall reserved state rejects unbound retained policy material before acknowledgement/u);
  assert.match(source, /gateway-production-config-guard-result\.v1/u);
  assert.match(source, /FIREWALL_ACKNOWLEDGEMENT_REQUIRED/u);
  assert.match(source, /FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED/u);
  assert.match(source, /FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED/u);
  assert.match(source, /firewall_ack_signature_algorithm/u);
  assert.match(source, /firewall_ack_signed_envelope_v2_mode/u);
  assert.match(source, /RUNTIME_HEARTBEAT_REQUIRED/u);
  assert.match(source, /REVOCATION_FRESHNESS_TOO_LOOSE/u);
  assert.match(source, /GATEWAY_ADMISSION_OVERCOMMITTED/u);
  assert.match(source, /PRODUCTION_CONFIG_KEYS_MISMATCH/u);
  assert.match(source, /max_concurrent_authorizations/u);
  assert.match(source, /overcommitted concurrent authorizations/u);
  assert.match(source, /gatewayConfigRejected\.Count -ge 13/u);
  assert.match(source, /BROKER_SERVER_NAME_MISMATCH/u);
  assert.match(source, /gatewayProductionConfigSourceChecks\.Count -ge 17/u);
  assert.match(source, /gatewayProductionConfigSourceChecks/u);
  assert.match(source, /gateway state regression rejects off-pool and replayed local session bindings before runtime trust/u);
  assert.match(source, /gateway durable state write queue recovers after a failed persistence attempt/u);
  assert.match(source, /gateway strongSwan control terminates IKE SAs through swanctl without a shell/u);
  assert.match(source, /gateway service-token emergency revocation terminates active sessions immediately/u);
  assert.match(source, /gateway service-token revocation withdraws runtime readiness immediately/u);
  assert.match(source, /gateway runtime admission reserves in-flight authorizations against maximum session capacity/u);
  assert.match(source, /gateway configuration caps concurrent authorizations at runtime maximum sessions/u);
  assert.match(source, /gateway runtime heartbeat request is locally validated before broker publication/u);
  assert.match(source, /gateway assertion admission requires current runtime service-token binding/u);
  assert.match(source, /gateway assertion redemption requires runtime token-bound readiness/u);
  assert.match(source, /gateway session heartbeat renewal requires current runtime lease and firewall generation/u);
  assert.match(source, /gateway-ack-rotation-result\.v1/u);
  assert.match(source, /gateway_ack_rotation/u);
  assert.match(source, /retired_key_status/u);
  assert.match(source, /not currently trusted/u);
  assert.match(source, /fail_closed_generation_coverage_status/u);
  assert.match(source, /does not cover the delivered policy generation/u);
  assert.match(source, /fail_closed_runtime_heartbeat_status/u);
  assert.match(source, /fail_closed_runtime_firewall_generation/u);
  assert.match(source, /runtime_heartbeat_policy_epoch_status/u);
  assert.match(source, /misbound_acknowledgement_reader_status/u);
  assert.match(source, /FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH/u);
  assert.match(source, /fail_closed_runtime_admission_status/u);
  assert.match(source, /fail_closed_runtime_admission_reason/u);
  assert.match(source, /Gateway acknowledgement runtime evidence did not report fail-closed as unavailable/u);
  assert.match(source, /firewall-gateway-ack-rotation-result\.v1/u);
  assert.match(source, /firewall_gateway_ack_rotation/u);
  assert.match(source, /policy_epoch/u);
  assert.match(source, /old_key_overlap_status/u);
  assert.match(source, /retired_old_key_status/u);
  assert.match(source, /systemd-dac-guard-result\.v1/u);
  assert.match(source, /systemd_dac_guard/u);
  assert.match(source, /Systemd DAC guard/u);
  assert.match(source, /linux-dataplane-commissioning-guard-result\.v1/u);
  assert.match(source, /linux_dataplane_commissioning_guard/u);
  assert.match(source, /Linux data-plane commissioning guard/u);
  assert.match(source, /systemd_evidence_requirements/u);
  assert.match(source, /firewall_kernel_evidence_requirements/u);
  assert.match(source, /ha_no_bypass_evidence_requirements/u);
  assert.match(source, /linuxDataplaneCommissioningBoundaryChecks/u);
  assert.match(source, /target host is a dedicated node-resident gateway\/firewall worker/u);
  assert.match(source, /contract requires fail-closed systemd ordering and gateway withdrawal evidence/u);
  assert.match(source, /contract requires nftables default-drop, tuple, conntrack, expiry, replay, crash, and tamper evidence/u);
  assert.match(source, /contract requires reviewed strongSwan\/IKEv2, XFRM, PQ\/rekey, CRL, broker-address, assertion, and revocation evidence/u);
  assert.match(source, /contract requires HA, local-health withdrawal, and no-bypass evidence/u);
  assert.match(source, /firewall operations require 300-tunnel N-1 workload and soak evidence/u);
  assert.match(source, /Linux data-plane commissioning guard evidence missing boundary check/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
  assert.match(source, /forbidden_secret_material_evidence_artifacts/u);
  assert.match(source, /forbidden_secret_material_retained_artifacts/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
  assert.match(source, /forbidden_certificate_import_api_hits/u);
  assert.match(source, /forbidden PFX\/PKCS#12 certificate import APIs/u);
  assert.match(source, /forbidden_key_material_retained_artifacts/u);
  assert.match(source, /retained evidence artifact names are not unique/u);
  assert.match(source, /retained evidence artifact names imply secret bundles/u);
  assert.match(source, /retained evidence artifact names imply key material/u);
  assert.match(source, /target-packet-path-acceptance-guard-result\.v1/u);
  assert.match(source, /target_packet_path_acceptance_guard/u);
  assert.match(source, /Target packet-path acceptance guard/u);
  assert.match(source, /traffic_matrix_requirements/u);
  assert.match(source, /resilience_matrix_requirements/u);
  assert.match(source, /vpn-ha-traffic-acceptance-guard-result\.v1/u);
  assert.match(source, /vpn_ha_traffic_acceptance_guard/u);
  assert.match(source, /VPN HA traffic acceptance guard/u);
  assert.match(source, /required_sessions_after_failure/u);
  assert.match(source, /acceptance_evidence_requirements/u);
  assert.match(source, /retained_evidence_artifacts/u);
  assert.match(source, /gateway-fleet-lifecycle-acceptance-guard-result\.v1/u);
  assert.match(source, /gateway_fleet_lifecycle_acceptance_guard/u);
  assert.match(source, /Gateway fleet lifecycle acceptance guard/u);
  assert.match(source, /admin_lifecycle_requirements/u);
  assert.match(source, /readiness_lease_capacity_requirements/u);
  assert.doesNotMatch(source, /openvpn-management-profile-guard-result\.v1/u);
  assert.doesNotMatch(source, /openvpn_management_profile_guard/u);
  assert.doesNotMatch(source, /22-check exact parser-backed profile policy/u);
  assert.doesNotMatch(source, /profile contains no route, DNS, script, plugin, client-bypass, or pushed bypass directives/u);
  assert.doesNotMatch(source, /profile directive keys exactly match the approved management-only contract/u);
  assert.doesNotMatch(source, /pushed directives exactly match the approved IPv6-block-only contract/u);
  assert.doesNotMatch(source, /parser-backed route\/DNS\/script\/plugin\/pushed-bypass policy check/u);
  assert.match(source, /kubeadm-ha-bootstrap-guard-result\.v1/u);
  assert.match(source, /kubeadm_ha_bootstrap_guard/u);
  assert.match(source, /kubeadm HA bootstrap guard/u);
  assert.match(source, /kubeadmHaBootstrapBoundaryChecks/u);
  assert.match(source, /cluster template uses external API load-balancer endpoint/u);
  assert.match(source, /worker join cannot create a control plane/u);
  assert.match(source, /cluster validator verifies gateway\/firewall capacity after largest zone loss/u);
  assert.match(source, /gateway\/firewall workers retain at least two nodes after the largest single-zone loss/u);
  assert.match(source, /kubeadm HA bootstrap guard evidence missing boundary check/u);
  assert.match(source, /onprem-site-workbook-guard-result\.v1/u);
  assert.match(source, /onprem_site_workbook_guard/u);
  assert.match(source, /On-prem site workbook guard/u);
  assert.match(source, /external_failure_domains/u);
  assert.match(source, /external_ha_postgresql/u);
  assert.match(source, /verify-full/u);
  assert.match(source, /vpn_surviving_capacity_after_one_loss/u);
  assert.match(source, /onprem-dependencies-commissioning-guard-result\.v1/u);
  assert.match(source, /onprem_dependencies_commissioning_guard/u);
  assert.match(source, /On-prem dependency commissioning guard/u);
  assert.match(source, /postgres_ha_evidence_requirements/u);
  assert.match(source, /monitoring_audit_evidence_requirements/u);
  assert.match(source, /onpremDependenciesCommissioningBoundaryChecks/u);
  assert.match(source, /PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO\/RTO/u);
  assert.match(source, /CA\/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL/u);
  assert.match(source, /IdP\/MFA evidence covers production IdP, token contract, MFA freshness/u);
  assert.match(source, /network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints/u);
  assert.match(source, /On-prem dependency commissioning guard evidence missing boundary check/u);
  assert.match(source, /external-ha-services-acceptance-guard-result\.v1/u);
  assert.match(source, /external_ha_services_acceptance_guard/u);
  assert.match(source, /External HA services acceptance guard/u);
  assert.match(source, /postgres_requirements/u);
  assert.match(source, /registry_monitoring_backup_requirements/u);
  assert.match(source, /externalHaServicesBoundaryChecks/u);
  assert.match(source, /PostgreSQL external HA acceptance retains topology, TLS, failover/u);
  assert.match(source, /identity\/PKI acceptance retains production IdP\/MFA, OIDC\/JWKS claim behavior/u);
  assert.match(source, /DNS\/NTP acceptance retains authoritative and resolver failover/u);
  assert.match(source, /Kubernetes\/network acceptance retains API\/etcd, CNI, load-balancer SNI\/client IP/u);
  assert.match(source, /offline registry\/monitoring\/backup acceptance retains registry HA/u);
  assert.match(source, /target matrix covers failure domains, normal\/failover\/disaster modes/u);
  assert.match(source, /External HA services acceptance guard evidence missing boundary check/u);
  assert.match(source, /operations-resilience-acceptance-guard-result\.v1/u);
  assert.match(source, /operations_resilience_acceptance_guard/u);
  assert.match(source, /Operations resilience acceptance guard/u);
  assert.match(source, /observability_audit_requirements/u);
  assert.match(source, /backup_restore_requirements/u);
  assert.match(source, /rollback_break_glass_requirements/u);
  assert.match(source, /support_incident_requirements/u);
  assert.match(source, /operationsResilienceBoundaryChecks/u);
  assert.match(source, /observability\/audit acceptance retains dashboard, alert, audit-chain, SIEM\/WORM/u);
  assert.match(source, /backup\/restore acceptance retains PostgreSQL, isolated restore, etcd/u);
  assert.match(source, /rollback\/break-glass acceptance retains offline bundle, Helm values, database restore/u);
  assert.match(source, /support bundle script encrypts to age recipient, writes manifest, redacts sensitive headers\/fields/u);
  assert.match(source, /Operations resilience acceptance guard evidence missing boundary check/u);
  assert.match(source, /entropy-key-rotation-acceptance-guard-result\.v1/u);
  assert.match(source, /entropy_key_rotation_acceptance_guard/u);
  assert.match(source, /Entropy\/key-rotation acceptance guard/u);
  assert.match(source, /crypto_claim_requirements/u);
  assert.match(source, /entropy_source_requirements/u);
  assert.match(source, /rotation_rekey_requirements/u);
  assert.match(source, /entropyKeyRotationExactContractChecks/u);
  assert.match(source, /checked file keys exactly match the entropy\/key-rotation source contract/u);
  assert.match(source, /contract top-level keys exactly match the entropy\/key-rotation contract/u);
  assert.match(source, /crypto claim keys exactly match the entropy\/key-rotation contract/u);
  assert.match(source, /entropy source keys exactly match the entropy\/key-rotation contract/u);
  assert.match(source, /rotation and rekey keys exactly match the entropy\/key-rotation contract/u);
  assert.match(source, /entropyKeyRotationProductionBoundaryChecks/u);
  assert.match(source, /all entropy source requirements are retained/u);
  assert.match(source, /retained entropy\/key-rotation evidence does not name raw QRNG key\/seed, dummy-seed use, PFX, password, or private-key bundle artifacts/u);
  assert.match(source, /Entropy\/key-rotation acceptance guard evidence missing production-boundary check/u);
  assert.match(source, /security-assurance-acceptance-guard-result\.v1/u);
  assert.match(source, /security_assurance_acceptance_guard/u);
  assert.match(source, /Security assurance acceptance guard/u);
  assert.match(source, /assurance_review_requirements/u);
  assert.match(source, /penetration_testing_requirements/u);
  assert.match(source, /failure_rollback_drill_requirements/u);
  assert.match(source, /securityAssuranceExactContractChecks/u);
  assert.match(source, /checked file keys exactly match the security-assurance source contract/u);
  assert.match(source, /contract top-level keys exactly match the security-assurance contract/u);
  assert.match(source, /site keys exactly match the security-assurance contract/u);
  assert.match(source, /assurance review keys exactly match the security-assurance contract/u);
  assert.match(source, /penetration-test keys exactly match the security-assurance contract/u);
  assert.match(source, /key-ceremony and secrets keys exactly match the security-assurance contract/u);
  assert.match(source, /failure and rollback drill keys exactly match the security-assurance contract/u);
  assert.match(source, /risk and customer acceptance keys exactly match the security-assurance contract/u);
  assert.match(source, /securityAssuranceBoundaryChecks/u);
  assert.match(source, /all assurance review requirements are retained/u);
  assert.match(source, /all penetration-test requirements are retained/u);
  assert.match(source, /all key-ceremony and secrets requirements are retained/u);
  assert.match(source, /risk register requires owner, scope, compensating controls/u);
  assert.match(source, /Security assurance acceptance guard evidence missing boundary check/u);
  assert.match(source, /production-identity-pki-acceptance-guard-result\.v1/u);
  assert.match(source, /production_identity_pki_acceptance_guard/u);
  assert.match(source, /Production identity\/PKI acceptance guard/u);
  assert.match(source, /identity_mfa_requirements/u);
  assert.match(source, /device_certificate_requirements/u);
  assert.match(source, /admin_user_access_requirements/u);
  assert.match(source, /pki_revocation_monitoring_requirements/u);
  assert.match(source, /broker-edge-mtls-crl-acceptance-guard-result\.v1/u);
  assert.match(source, /broker_edge_mtls_crl_acceptance_guard/u);
  assert.match(source, /Broker edge mTLS\/CRL acceptance guard/u);
  assert.match(source, /sni_load_balancer_requirements/u);
  assert.match(source, /nginx_mtls_requirements/u);
  assert.match(source, /revocation_rollover_requirements/u);
  assert.match(source, /admin-control-plane-acceptance-guard-result\.v1/u);
  assert.match(source, /admin_control_plane_acceptance_guard/u);
  assert.match(source, /Admin control-plane acceptance guard/u);
  assert.match(source, /admin_control_plane_acceptance_guard\.check_count -ge 37/u);
  assert.match(source, /contract top-level keys exactly match the admin control-plane contract/u);
  assert.match(source, /site acceptance keys exactly match the admin control-plane contract/u);
  assert.match(source, /Admin control-plane acceptance guard evidence did not retain exact contract check/u);
  assert.match(source, /administrator_access_requirements/u);
  assert.match(source, /commissioned_admin_source_cidrs/u);
  assert.match(source, /commissioned_admin_source_cidr_values/u);
  assert.match(source, /commissioned_admin_jump_hosts/u);
  assert.match(source, /commissioned_admin_jump_host_ids/u);
  assert.match(source, /commissioned_administrator_devices/u);
  assert.match(source, /commissioned_administrator_device_ids/u);
  assert.match(source, /Admin control-plane acceptance guard commissioned administrator-device IDs/u);
  assert.match(source, /\$Label value mismatch/u);
  assert.match(source, /kubernetes_ingress_requirements/u);
  assert.match(source, /administrator_device_requirements/u);
  assert.match(source, /Admin control-plane acceptance guard evidence retained too few checks/u);
  assert.match(source, /Admin control-plane acceptance guard forbidden secret-bundle retained artifact count mismatch/u);
  assert.match(source, /Admin control-plane acceptance guard retained evidence artifact names imply secret bundles/u);
  assert.match(source, /offline-supply-chain-acceptance-guard-result\.v1/u);
  assert.match(source, /offline_supply_chain_acceptance_guard/u);
  assert.match(source, /Offline supply-chain acceptance guard/u);
  assert.match(source, /offline_bundle_evidence_requirements/u);
  assert.match(source, /signature_sbom_provenance_requirements/u);
  assert.match(source, /node_runtime_baseline_requirements/u);
  assert.match(source, /offlineSupplyChainBoundaryChecks/u);
  assert.match(source, /workload image names exactly match the four project workloads/u);
  assert.match(source, /offline verifier rejects sentinels, unsafe paths, duplicate\/missing required rows/u);
  assert.match(source, /Dockerfile pins Node and NGINX base images by digest/u);
  assert.match(source, /version pins forbid stable\/latest substitution/u);
  assert.match(source, /Offline supply-chain acceptance guard evidence missing boundary check/u);
  assert.match(source, /external-access-contract-guard-result\.v1/u);
  assert.match(source, /external_access_contract_guard/u);
  assert.match(source, /External access contract guard/u);
  assert.match(source, /allowed_source_cidrs/u);
  assert.match(source, /site_values_admin_source_cidrs/u);
  assert.match(source, /External access contract guard did not retain Kubernetes site-values admin source CIDRs/u);
  assert.match(source, /portal\/broker allowed source CIDRs/u);
  assert.match(source, /l4-tcp-tls-passthrough/u);
  assert.match(source, /per-gateway-endpoints/u);
  assert.match(source, /direct_denial_matrix_entries/u);
  assert.match(source, /retained_no_bypass_artifacts/u);
  assert.match(source, /unique_direct_denial_matrix_entries/u);
  assert.match(source, /unique_retained_no_bypass_artifacts/u);
  assert.match(source, /direct-denial matrix entries are not unique/u);
  assert.match(source, /retained no-bypass artifact names are not unique/u);
  assert.match(source, /external_access_contract_guard\.check_count -ge 57/u);
  assert.match(source, /kubernetes-dataplane-acceptance-guard-result\.v1/u);
  assert.match(source, /kubernetes_dataplane_acceptance_guard/u);
  assert.match(source, /Kubernetes data-plane acceptance guard/u);
  assert.match(source, /kubernetesDataplaneExactContractChecks/u);
  assert.match(source, /values_data_plane_keys/u);
  assert.match(source, /schema_data_plane_keys/u);
  assert.match(source, /checked file keys exactly match the Kubernetes data-plane source contract/u);
  assert.match(source, /values dataPlane keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /values dataPlane toleration keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /values dataPlane firewall keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /values dataPlane gateway keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /schema dataPlane keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /schema dataPlane firewall keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /schema dataPlane gateway keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /production_kubernetes_managed_dataplane/u);
  assert.match(source, /stale_firewall_readiness_limit_seconds/u);
  assert.match(source, /windows-client-commissioning-guard-result\.v1/u);
  assert.match(source, /windows_client_commissioning_guard/u);
  assert.match(source, /Windows client commissioning guard/u);
  assert.match(source, /windows_client_commissioning_guard\.check_count -ge 51/u);
  assert.match(source, /checked file keys exactly match the Windows client commissioning source contract/u);
  assert.match(source, /WFP evidence keys exactly match the Windows no-bypass evidence contract/u);
  assert.match(source, /self_checks/u);
  assert.match(source, /wfp_evidence_requirements/u);
  assert.match(source, /installer_evidence_requirements/u);
  assert.match(source, /windows-client-dotnet-acceptance-result\.v1/u);
  assert.match(source, /windows_client_dotnet_acceptance/u);
  assert.match(source, /Windows client dotnet acceptance/u);
  assert.match(source, /sdk_version/u);
  assert.match(source, /total_tests/u);
  assert.match(source, /passed_tests/u);
  assert.match(source, /retained_trx/u);
  assert.match(source, /command_log_count/u);
  assert.match(source, /Release test TRX retained and all tests pass/u);
  assert.match(source, /windows-client-release-acceptance-guard-result\.v1/u);
  assert.match(source, /windows_client_release_acceptance_guard/u);
  assert.match(source, /Windows client release acceptance guard/u);
  assert.match(source, /package_acceptance_requirements/u);
  assert.match(source, /network_bypass_acceptance_requirements/u);
  assert.match(source, /tunnel_acceptance_requirements/u);
  assert.match(source, /Windows client release acceptance guard unique retained artifact count mismatch/u);
  assert.match(source, /Windows client release acceptance guard retained evidence artifact names imply secret bundles/u);
  assert.match(source, /windowsClientReleaseBoundaryChecks/u);
  assert.match(source, /package acceptance requires signed install\/update\/rollback\/repair\/uninstall and SBOM evidence/u);
  assert.match(source, /identity acceptance forbids PFX\/password prompts and requires TPM\/RA/u);
  assert.match(source, /network bypass acceptance requires WFP pre-readiness, early boot, ACL/u);
  assert.match(source, /tunnel acceptance requires reviewed IKEv2\/IPsec, exact gateway binding/u);
  assert.match(source, /Windows client release acceptance guard evidence missing boundary check/u);
  assert.match(source, /windows-client-installer-enrollment-acceptance-guard-result\.v1/u);
  assert.match(source, /windows_client_installer_enrollment_acceptance_guard/u);
  assert.match(source, /Windows client installer\/enrollment acceptance guard/u);
  assert.match(source, /installer_trust_anchor_requirements/u);
  assert.match(source, /certificate_lifecycle_requirements/u);
  assert.match(source, /Windows client installer\/enrollment acceptance guard unique retained artifact count mismatch/u);
  assert.match(source, /Windows client installer\/enrollment acceptance guard retained evidence artifact names imply secret bundles/u);
  assert.match(source, /windowsClientInstallerEnrollmentBoundaryChecks/u);
  assert.match(source, /installer trust-anchor requirements forbid PFX\/password bundles and require prompt-free public trust anchors/u);
  assert.match(source, /TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key/u);
  assert.match(source, /certificate lifecycle client sends only public CSR\/attestation material and accepts revocation only as HTTP 204/u);
  assert.match(source, /Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested/u);
  assert.match(source, /Windows client installer\/enrollment acceptance guard evidence missing boundary check/u);
  assert.match(source, /windows-client-app-guard-dns-acceptance-guard-result\.v1/u);
  assert.match(source, /windows_client_app_guard_dns_acceptance_guard/u);
  assert.match(source, /Windows client application guard\/protected-DNS acceptance guard/u);
  assert.match(source, /final_executable_inventory_requirements/u);
  assert.match(source, /dns_abuse_negative_matrix_requirements/u);
  assert.match(source, /Windows client application guard\/protected-DNS unique retained artifact count mismatch/u);
  assert.match(source, /Windows client application guard\/protected-DNS retained evidence artifact names imply secret bundles/u);
  assert.match(source, /windowsClientAppGuardDnsBoundaryChecks/u);
  assert.match(source, /WFP ALE application guard requires ALE_AUTH_CONNECT v4\/v6/u);
  assert.match(source, /protected DNS transition requires exact signed bootstrap resolvers/u);
  assert.match(source, /DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH\/DoT\/DoQ\/QUIC/u);
  assert.match(source, /runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy/u);
  assert.match(source, /Windows client application guard\/protected-DNS acceptance guard evidence missing boundary check/u);
  assert.match(source, /windows-client-bypass-acceptance-guard-result\.v1/u);
  assert.match(source, /windows_client_bypass_acceptance_guard/u);
  assert.match(source, /Windows client bypass acceptance guard/u);
  assert.match(source, /target_matrix_requirements/u);
  assert.match(source, /wfp_network_bypass_requirements/u);
  assert.match(source, /identity_certificate_tunnel_requirements/u);
  assert.match(source, /Windows client bypass acceptance guard unique retained artifact count mismatch/u);
  assert.match(source, /Windows client bypass acceptance guard retained evidence artifact names imply secret bundles/u);
  assert.match(source, /windowsClientBypassBoundaryChecks/u);
  assert.match(source, /WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition/u);
  assert.match(source, /identity, certificate, and tunnel matrix forbids PFX\/password enrollment/u);
  assert.match(source, /installer and operations matrix requires signed package, executable inventory\/WFP parity/u);
  assert.match(source, /status page keeps Windows target hardware bypass evidence as a production blocker/u);
  assert.match(source, /Windows client bypass acceptance guard evidence missing boundary check/u);
  for (const pattern of [
    /systemd_dac_guard\.check_count -ge 22/u,
    /linux_dataplane_commissioning_guard\.check_count -ge 42/u,
    /target_packet_path_acceptance_guard\.check_count -ge 30/u,
    /vpn_ha_traffic_acceptance_guard\.check_count -ge 27/u,
    /gateway_fleet_lifecycle_acceptance_guard\.check_count -ge 29/u,
    /kubeadm_ha_bootstrap_guard\.check_count -ge 40/u,
    /onprem_site_workbook_guard\.check_count -ge 39/u,
    /onprem_dependencies_commissioning_guard\.check_count -ge 32/u,
    /external_ha_services_acceptance_guard\.check_count -ge 27/u,
    /operations_resilience_acceptance_guard\.check_count -ge 27/u,
    /entropy_key_rotation_acceptance_guard\.check_count -ge 25/u,
    /security_assurance_acceptance_guard\.check_count -ge 27/u,
    /production_identity_pki_acceptance_guard\.check_count -ge 45/u,
    /broker_edge_mtls_crl_acceptance_guard\.check_count -ge 31/u,
    /offline_supply_chain_acceptance_guard\.check_count -ge 35/u,
    /kubernetes_dataplane_acceptance_guard\.check_count -ge 29/u,
    /windows_client_release_acceptance_guard\.check_count -ge 24/u,
    /windows_client_installer_enrollment_acceptance_guard\.check_count -ge 32/u,
    /TPM key store validates issued LocalMachine leaf certificate profile before install/u,
    /windows_client_app_guard_dns_acceptance_guard\.check_count -ge 27/u,
    /windows_client_bypass_acceptance_guard\.check_count -ge 22/u,
    /windows_client_production_promotion_guard\.check_count -ge 36/u,
  ]) {
    assert.match(source, pattern);
  }
  assert.match(source, /windows-client-production-promotion-guard-result\.v1/u);
  assert.match(source, /windows_client_production_promotion_guard/u);
  assert.match(source, /Windows client production promotion guard/u);
  assert.match(source, /identity_enrollment_requirements/u);
  assert.match(source, /tunnel_ipsec_requirements/u);
  assert.match(source, /wfp_dns_no_bypass_requirements/u);
  assert.match(source, /tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup/u);
  assert.match(source, /tunnel coordinator tests assert inactive WFP health stops before tunnel startup/u);
  assert.match(source, /Windows client production promotion guard unique retained artifact count mismatch/u);
  assert.match(source, /Windows client production promotion guard retained evidence artifact names imply secret bundles/u);
  assert.match(source, /production-acceptance-dossier-guard-result\.v1/u);
  assert.match(source, /production_acceptance_dossier_guard/u);
  assert.match(source, /Production acceptance dossier guard/u);
  assert.match(source, /live_acceptance_evidence_requirements/u);
  assert.match(source, /acceptance_evidence_manifest_sha256/u);
  assert.match(source, /static_guard_evidence_requirements -ge 26/u);
  assert.match(source, /check_count -ge 60/u);
  assert.match(source, /staticGuardEvidenceVerifier/u);
  assert.match(source, /verify-production-dossier-static-guard-evidence\\\.ps1/u);
  assert.match(source, /live_acceptance_evidence_requirements -ge 24/u);
  assert.match(source, /production_invariants -ge 13/u);
  assert.match(source, /production_stop_conditions/u);
  assert.match(source, /unmapped_production_stop_conditions/u);
  assert.match(source, /duplicate_production_stop_condition_numbers/u);
  assert.match(source, /stop_condition_live_evidence_links/u);
  assert.match(source, /stop_condition_static_guard_links/u);
  assert.match(source, /stop_condition_invariant_links/u);
  assert.match(source, /stop_condition_retained_artifact_links/u);
  assert.match(source, /product_requirements/u);
  assert.match(source, /product_requirement_static_guard_links/u);
  assert.match(source, /product_requirement_live_evidence_links/u);
  assert.match(source, /product requirement traceability maps admin\/device\/user\/application control/u);
  assert.match(source, /product-requirement traceability source lock/u);
  assert.match(source, /retained_dossier_artifacts -ge 52/u);
  assert.match(source, /60-check static, stop-condition, product-requirement, live-readiness, suite-proof, signer-policy, and shared-map source lock/u);
  assert.match(source, /stop-condition coverage source lock/u);
  assert.match(source, /retained_dossier_artifacts/u);
  assert.match(source, /unique_retained_dossier_artifacts/u);
  assert.match(source, /forbidden_secret_bundle_retained_dossier_artifacts/u);
  assert.match(source, /Production acceptance dossier guard unique retained dossier artifact count mismatch/u);
  assert.match(source, /Production acceptance dossier guard retained dossier artifact names imply secret bundles/u);
  assert.match(source, /separated from static\/demo\/proof-pack\/test evidence/u);
  assert.match(source, /live\/static evidence separation source lock/u);
  assert.match(source, /signer-policy live\/static evidence separation source lock/u);
  assert.match(source, /signature-report batch verifier-input preflight source lock/u);
  assert.match(source, /retained verifier-input separation source lock/u);
  assert.match(source, /unique live IDs\/artifact\/report\/signature paths/u);
  assert.match(source, /no static\/demo\/proof-pack\/test live\/report\/signature\/verifier material/u);
  assert.match(source, /production-promotion-preflight-guard-result\.v1/u);
  assert.match(source, /production_promotion_preflight_guard/u);
  assert.match(source, /Production promotion preflight guard/u);
  assert.match(source, /production_promotion_preflight_guard\.check_count -ge 31/u);
  assert.match(source, /productionPromotionPreflightExactContractChecks/u);
  assert.match(source, /checked source-file keys exactly match the production-promotion preflight source contract/u);
  assert.match(source, /emitted checked_files keys exactly match the production-promotion preflight evidence contract/u);
  assert.match(source, /contract summary keys exactly match the production-promotion preflight evidence contract/u);
  assert.match(source, /synthetic_negative_cases/u);
  assert.match(source, /source_requirements -ge 21/u);
  assert.match(source, /synthetic_binding_checks -ge 28/u);
  assert.match(source, /synthetic_negative_cases -ge 10/u);
  assert.match(source, /production_promotion_preflight_guard\.check_count -ge 31/u);
  assert.match(source, /production-dossier-verification-suite-proof\.v1/u);
  assert.match(source, /production_dossier_verification_suite_proof/u);
  assert.match(source, /Production dossier verification suite proof/u);
  assert.match(source, /test_exit_code -eq 0/u);
  assert.match(source, /check_count -ge 23/u);
  assert.match(source, /source check count does not match check_count/u);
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
  assert.match(source, /production_dossier_live_evidence_readiness/u);
  assert.match(source, /product_requirement_live_evidence_readiness/u);
  assert.match(source, /product_requirements_ready/u);
  assert.match(source, /semanticLiveEvidenceRequirements/u);
  assert.match(source, /addSemanticLiveEvidenceChecks/u);
  assert.match(source, /semantic live-evidence artifact records required production booleans/u);
  assert.match(source, /semantic live-evidence artifact records required production thresholds/u);
  assert.match(source, /requiredEvidenceArtifacts/u);
  assert.match(source, /inspectSemanticEvidenceArtifactRefs/u);
  assert.match(source, /semantic live-evidence artifact has evidenceArtifacts map/u);
  assert.match(source, /semantic live-evidence artifact has evidenceArtifactSha256 map/u);
  assert.match(source, /semantic evidence artifact \$\{evidenceArtifactName\} has SHA-256 binding/u);
  assert.match(source, /semantic live-evidence artifact retained evidence artifact paths are unique/u);
  assert.match(source, /is not the live report artifact itself/u);
  assert.match(source, /semantic live-evidence artifact retains required evidence artifacts/u);
  assert.match(source, /linuxDataplaneCommissioningBoundaryChecks/u);
  assert.match(source, /retains Linux dataplane commissioning guard check/u);
  assert.match(source, /kubeadmHaBootstrapBoundaryChecks/u);
  assert.match(source, /cluster template uses external API load-balancer endpoint/u);
  assert.match(source, /worker join cannot create a control plane/u);
  assert.match(source, /cluster validator verifies gateway\/firewall capacity after largest zone loss/u);
  assert.match(source, /gateway\/firewall workers retain at least two nodes after the largest single-zone loss/u);
  assert.match(source, /retains kubeadm HA bootstrap guard check/u);
  assert.match(source, /onpremDependenciesCommissioningBoundaryChecks/u);
  assert.match(source, /PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO\/RTO/u);
  assert.match(source, /CA\/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL/u);
  assert.match(source, /IdP\/MFA evidence covers production IdP, token contract, MFA freshness/u);
  assert.match(source, /network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints/u);
  assert.match(source, /retains on-prem dependencies commissioning guard check/u);
  assert.match(source, /externalHaServicesBoundaryChecks/u);
  assert.match(source, /PostgreSQL external HA acceptance retains topology, TLS, failover/u);
  assert.match(source, /identity\/PKI acceptance retains production IdP\/MFA, OIDC\/JWKS claim behavior/u);
  assert.match(source, /DNS\/NTP acceptance retains authoritative and resolver failover/u);
  assert.match(source, /Kubernetes\/network acceptance retains API\/etcd, CNI, load-balancer SNI\/client IP/u);
  assert.match(source, /offline registry\/monitoring\/backup acceptance retains registry HA/u);
  assert.match(source, /target matrix covers failure domains, normal\/failover\/disaster modes/u);
  assert.match(source, /retains external HA services guard check/u);
  assert.match(source, /productionIdentityPkiBoundaryChecks/u);
  assert.match(source, /identity\/MFA acceptance requires production IdP/u);
  assert.match(source, /device certificate acceptance requires no-PFX CSR lifecycle/u);
  assert.match(source, /RA attestation binds device id, CSR SHA-256, and public-key SPKI SHA-256/u);
  assert.match(source, /tunnel route requires current MFA and verified device certificate for tunnel assertions/u);
  assert.match(source, /retains production identity\/PKI guard check/u);
  assert.match(source, /adminControlPlaneBoundaryChecks/u);
  assert.match(source, /administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence/u);
  assert.match(source, /contract records exact commissioned admin portal source CIDRs that are canonical, unique, and narrow/u);
  assert.match(source, /contract records exact commissioned admin jump hosts and administrator devices/u);
  assert.match(source, /server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass/u);
  assert.match(source, /retains admin control-plane guard check/u);
  assert.match(source, /brokerEdgeMtlsCrlBoundaryChecks/u);
  assert.match(source, /SNI\/load-balancer acceptance requires dedicated broker SNI/u);
  assert.match(source, /NGINX mTLS acceptance requires client CA\/CRL/u);
  assert.match(source, /revocation rollout acceptance requires current\/no\/revoked\/expired certificate tests/u);
  assert.match(source, /tunnel broker routes require the verified mTLS peer thumbprint for assertions and gateway operations/u);
  assert.match(source, /retains broker edge mTLS\/CRL guard check/u);
  assert.match(source, /vpnHaTrafficBoundaryChecks/u);
  assert.match(source, /topology requires four gateway\/firewall workers across at least three failure domains/u);
  assert.match(source, /topology requires 300 sessions before and after one gateway loss/u);
  assert.match(source, /topology capacity math proves configured per-gateway session limits/u);
  assert.match(source, /workload profile requires rekey, reconnect storm, policy removal, and revocation under load/u);
  assert.match(source, /retained evidence exactly names load, traffic-profile, failover/u);
  assert.match(source, /retains VPN HA traffic guard check/u);
  assert.match(source, /gatewayFleetLifecycleBoundaryChecks/u);
  assert.match(source, /fleet topology requires four gateway\/firewall workers, three failure domains/u);
  assert.match(source, /admin lifecycle requires disabled-by-default gateways, activate\/drain\/disable/u);
  assert.match(source, /readiness, lease, capacity, and ACK requirements have positive finite heartbeat\/lease bounds/u);
  assert.match(source, /failover policy requires fresh gateway assertions, no arbitrary selection, token revocation/u);
  assert.match(source, /server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state/u);
  assert.match(source, /retains gateway fleet lifecycle guard check/u);
  assert.match(source, /windowsClientReleaseBoundaryChecks/u);
  assert.match(source, /package acceptance requires signed install\/update\/rollback\/repair\/uninstall and SBOM evidence/u);
  assert.match(source, /identity acceptance forbids PFX\/password prompts and requires TPM\/RA/u);
  assert.match(source, /network bypass acceptance requires WFP pre-readiness, early boot, ACL/u);
  assert.match(source, /tunnel acceptance requires reviewed IKEv2\/IPsec, exact gateway binding/u);
  assert.match(source, /retains Windows release guard check/u);
  assert.match(source, /windowsClientInstallerEnrollmentBoundaryChecks/u);
  assert.match(source, /installer trust-anchor requirements forbid PFX\/password bundles and require prompt-free public trust anchors/u);
  assert.match(source, /TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key/u);
  assert.match(source, /certificate lifecycle client sends only public CSR\/attestation material and accepts revocation only as HTTP 204/u);
  assert.match(source, /Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested/u);
  assert.match(source, /retains Windows installer\/enrollment guard check/u);
  assert.match(source, /windowsClientAppGuardDnsBoundaryChecks/u);
  assert.match(source, /WFP ALE application guard requires ALE_AUTH_CONNECT v4\/v6/u);
  assert.match(source, /protected DNS transition requires exact signed bootstrap resolvers/u);
  assert.match(source, /DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH\/DoT\/DoQ\/QUIC/u);
  assert.match(source, /runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy/u);
  assert.match(source, /retains Windows app-guard\/DNS guard check/u);
  assert.match(source, /windowsClientBypassBoundaryChecks/u);
  assert.match(source, /WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition/u);
  assert.match(source, /identity, certificate, and tunnel matrix forbids PFX\/password enrollment/u);
  assert.match(source, /installer and operations matrix requires signed package, executable inventory\/WFP parity/u);
  assert.match(source, /status page keeps Windows target hardware bypass evidence as a production blocker/u);
  assert.match(source, /retains Windows bypass guard check/u);
  assert.match(source, /externalAccessNoBypassBoundaryChecks/u);
  assert.match(source, /portal\/broker load balancer uses L4 TLS pass-through/u);
  assert.match(source, /shared UDP VIP is explicitly forbidden/u);
  assert.match(source, /protected application VIPs route only behind gateway\/firewall/u);
  assert.match(source, /direct access is denied from all non-tunnel and infrastructure network classes/u);
  assert.match(source, /product charter requires protected applications only through tunnel\/firewall/u);
  assert.match(source, /retains external-access no-bypass guard check/u);
  assert.match(source, /strongSwanIpsecTargetPacketPathReport/u);
  assert.match(source, /vpnHa300UserFailoverSoakReport/u);
  assert.match(source, /windowsClientProductionPromotionReport/u);
  assert.match(source, /noPfxNoPasswordProduction/u);
  assert.match(source, /windowsClientProductionPromotionBoundaryChecks/u);
  assert.match(source, /no PFX\/password distribution/u);
  assert.match(source, /tunnel and IPsec promotion requires approved IKEv2\/IPsec/u);
  assert.match(source, /WFP, DNS, and no-bypass promotion requires early boot fail-closed/u);
  assert.match(source, /retains Windows client production-promotion guard check/u);
  assert.match(source, /not itself completed live on-prem evidence/u);
  assert.match(source, /kubernetes-ha-render\.validated\.v1/u);
  assert.match(source, /sessions_per_gateway_node/u);
  assert.match(source, /max_concurrent_authorizations_per_gateway/u);
  assert.match(source, /Kubernetes HA render allowed per-gateway CONNECT authorization overcommit/u);
  assert.match(source, /n_plus_one_surviving_capacity/u);
  assert.match(source, /preserve 300 sessions after one gateway\/firewall node loss/u);
  assert.match(source, /kubernetes-production-guard\.validated\.v1/u);
  assert.match(source, /experimental_production_exit/u);
  assert.match(source, /pending_evidence_exit/u);
  assert.match(source, /placeholder_manifest_hash_exit/u);
  assert.match(source, /acceptance_evidence_manifest_sha256/u);
});

test('demo evidence manifest verifier accepts the latest retained manifest', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const result = JSON.parse(stdout);
  assert.equal(result.kind, 'secure-transmission.demo-evidence-manifest.verified.v1');
  assert.equal(result.result, 'pass');
  const manifest = JSON.parse((await readFile(result.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  if (manifest.kubernetes_ha_render?.skipped) {
    assert.ok(result.artifact_count >= 41);
  } else {
    assert.ok(result.artifact_count >= 43);
    assert.match(result.manifest.path, /local-proof-pack-/u);
  }
  assert.match(result.manifest.sha256, /^[a-f0-9]{64}$/u);
  assert.equal(result.manifest.path, latestManifestPath);
});

test('demo evidence manifest verifier accepts a proof-pack directory path', async () => {
  const proofPackDirectory = latestProofPackPath;
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      proofPackDirectory,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const result = JSON.parse(stdout);
  assert.equal(result.result, 'pass');
  assert.equal(result.artifact_count, 45);
  assert.equal(dirname(dirname(result.manifest.path)), proofPackDirectory);
  assert.match(result.manifest.path, /local-proof-pack-.*demo-evidence-manifest.*manifest\.json/u);
});

test('demo evidence manifest verifier rejects artifact_count drift', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const verifiedManifestPath = verified.manifest.path;
  const manifest = JSON.parse((await readFile(verifiedManifestPath, 'utf8')).replace(/^\uFEFF/u, ''));
  manifest.artifact_count = 1;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-manifest-drift-'));
  const driftManifestPath = join(tempDir, 'manifest.json');
  await writeFile(driftManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        driftManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Manifest artifact_count 1 does not match independently verified artifact count/u,
  );
});

test('demo evidence manifest verifier rejects gateway admission overcommit in HA render evidence', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  manifest.kubernetes_ha_render.result.max_concurrent_authorizations_per_gateway =
    manifest.kubernetes_ha_render.result.sessions_per_gateway_node + 1;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-ha-admission-overcommit-'));
  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Kubernetes HA render allowed per-gateway CONNECT authorization overcommit/u,
  );
});

test('demo evidence manifest verifier rejects missing production-enrollment guard proof', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  assert.equal(manifest.demo_acceptance.production_enrollment_guard_rejected_all_bundles, true);
  manifest.demo_acceptance.production_enrollment_guard_rejected_all_bundles = false;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-production-enrollment-guard-manifest-'));
  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Manifest lacks proof that the production enrollment guard rejects every demo PFX bundle/u,
  );
});

test('demo evidence manifest verifier rejects per-bundle production-enrollment guard drift', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const demoSummaryPath = manifest.demo_acceptance.summary.path;
  const demoSummary = JSON.parse((await readFile(demoSummaryPath, 'utf8')).replace(/^\uFEFF/u, ''));
  const diagnoseStep = demoSummary.steps.find((step) => step.name === 'diagnose-client-bundles');
  assert.ok(diagnoseStep);
  assert.equal(diagnoseStep.parsed_json.production_enrollment_guard_rejected_all_bundles, true);
  assert.ok(diagnoseStep.parsed_json.results.length > 0);
  diagnoseStep.parsed_json.results[0].production_enrollment_guard_rejected_demo_bundle = false;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-production-enrollment-guard-summary-'));
  const forgedSummaryPath = join(tempDir, 'summary.json');
  const forgedSummaryText = `${JSON.stringify(demoSummary, null, 2)}\n`;
  await writeFile(forgedSummaryPath, forgedSummaryText);
  manifest.demo_acceptance.summary.path = forgedSummaryPath;
  manifest.demo_acceptance.summary.sha256 = sha256Hex(forgedSummaryText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Demo acceptance summary retained a bundle result without per-bundle production enrollment guard rejection/u,
  );
});

test('demo evidence manifest verifier rejects per-bundle helper diagnosis drift', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const demoSummaryPath = manifest.demo_acceptance.summary.path;
  const demoSummary = JSON.parse((await readFile(demoSummaryPath, 'utf8')).replace(/^\uFEFF/u, ''));
  const diagnoseStep = demoSummary.steps.find((step) => step.name === 'diagnose-client-bundles');
  assert.ok(diagnoseStep);
  assert.equal(diagnoseStep.parsed_json.results[0].parsed_json.action, 'diagnose-client-bundle');
  assert.equal(diagnoseStep.parsed_json.results[0].parsed_json.required_evidence_present, true);
  diagnoseStep.parsed_json.results[0].parsed_json.required_evidence_present = false;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-helper-diagnosis-summary-'));
  const forgedSummaryPath = join(tempDir, 'summary.json');
  const forgedSummaryText = `${JSON.stringify(demoSummary, null, 2)}\n`;
  await writeFile(forgedSummaryPath, forgedSummaryText);
  manifest.demo_acceptance.summary.path = forgedSummaryPath;
  manifest.demo_acceptance.summary.sha256 = sha256Hex(forgedSummaryText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Demo acceptance summary retained a bundle result without required_evidence_present/u,
  );
});

test('demo evidence manifest verifier rejects kubeadm HA evidence without named topology boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const kubeadmEvidencePath = manifest.kubeadm_ha_bootstrap_guard.evidence.path;
  const kubeadmEvidence = JSON.parse((await readFile(kubeadmEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const requiredCheckName = 'worker join cannot create a control plane';
  const requiredCheckIndex = kubeadmEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  kubeadmEvidence.checks[requiredCheckIndex] = {
    name: 'legacy aggregate kubeadm HA bootstrap fixture',
    passed: true,
  };
  assert.equal(kubeadmEvidence.checks.length, manifest.kubeadm_ha_bootstrap_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-kubeadm-ha-boundary-'));
  const forgedEvidencePath = join(tempDir, 'kubeadm-ha-bootstrap-guard.json');
  const forgedEvidenceText = `${JSON.stringify(kubeadmEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.kubeadm_ha_bootstrap_guard.evidence.path = forgedEvidencePath;
  manifest.kubeadm_ha_bootstrap_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /kubeadm HA bootstrap guard evidence missing boundary check:\s+worker join cannot create a control plane/u,
  );
});

test('demo evidence manifest verifier rejects Linux dataplane evidence without named gateway/firewall boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const linuxEvidencePath = manifest.linux_dataplane_commissioning_guard.evidence.path;
  const linuxEvidence = JSON.parse((await readFile(linuxEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const requiredCheckName = 'firewall unit starts before strongSwan and gateway agent';
  const requiredCheckIndex = linuxEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  linuxEvidence.checks[requiredCheckIndex] = {
    name: 'legacy aggregate Linux dataplane commissioning fixture',
    passed: true,
  };
  assert.equal(linuxEvidence.checks.length, manifest.linux_dataplane_commissioning_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-linux-dataplane-boundary-'));
  const forgedEvidencePath = join(tempDir, 'linux-dataplane-commissioning-guard.json');
  const forgedEvidenceText = `${JSON.stringify(linuxEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.linux_dataplane_commissioning_guard.evidence.path = forgedEvidencePath;
  manifest.linux_dataplane_commissioning_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Linux data-plane commissioning guard evidence missing boundary check:\s+firewall unit starts before strongSwan and gateway\s+agent/u,
  );
});

test('demo evidence manifest verifier rejects on-prem dependency evidence without named prerequisite boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const onpremEvidencePath = manifest.onprem_dependencies_commissioning_guard.evidence.path;
  const onpremEvidence = JSON.parse((await readFile(onpremEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const requiredCheckName = 'PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO/RTO';
  const requiredCheckIndex = onpremEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  onpremEvidence.checks[requiredCheckIndex] = {
    name: 'legacy aggregate on-prem dependency fixture',
    passed: true,
  };
  assert.equal(onpremEvidence.checks.length, manifest.onprem_dependencies_commissioning_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-onprem-dependency-boundary-'));
  const forgedEvidencePath = join(tempDir, 'onprem-dependencies-commissioning-guard.json');
  const forgedEvidenceText = `${JSON.stringify(onpremEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.onprem_dependencies_commissioning_guard.evidence.path = forgedEvidencePath;
  manifest.onprem_dependencies_commissioning_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /On-prem dependency commissioning guard evidence missing boundary check:\s+PostgreSQL HA evidence covers TLS,/u,
  );
});

test('demo evidence manifest verifier rejects external HA services evidence without named HA boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const externalHaEvidencePath = manifest.external_ha_services_acceptance_guard.evidence.path;
  const externalHaEvidence = JSON.parse((await readFile(externalHaEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const requiredCheckName =
    'PostgreSQL external HA acceptance retains topology, TLS, failover, readiness withdrawal, restore, PITR, capacity, and RPO/RTO requirements';
  const requiredCheckIndex = externalHaEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  externalHaEvidence.checks[requiredCheckIndex] = {
    name: 'legacy aggregate external HA services fixture',
    passed: true,
  };
  assert.equal(externalHaEvidence.checks.length, manifest.external_ha_services_acceptance_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-external-ha-boundary-'));
  const forgedEvidencePath = join(tempDir, 'external-ha-services-acceptance-guard.json');
  const forgedEvidenceText = `${JSON.stringify(externalHaEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.external_ha_services_acceptance_guard.evidence.path = forgedEvidencePath;
  manifest.external_ha_services_acceptance_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /External HA services acceptance guard evidence missing boundary check:\s+PostgreSQL external HA acceptance retains\s+topology,/u,
  );
});

test('demo evidence manifest verifier rejects operations resilience evidence without named recovery boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const operationsEvidencePath = manifest.operations_resilience_acceptance_guard.evidence.path;
  const operationsEvidence = JSON.parse((await readFile(operationsEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const requiredCheckName =
    'backup/restore acceptance retains PostgreSQL, isolated restore, etcd, release media, CA/HSM, DNS, RPO/RTO, and audit continuity requirements';
  const requiredCheckIndex = operationsEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  operationsEvidence.checks[requiredCheckIndex] = {
    name: 'legacy aggregate operations resilience fixture',
    passed: true,
  };
  assert.equal(operationsEvidence.checks.length, manifest.operations_resilience_acceptance_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-operations-resilience-boundary-'));
  const forgedEvidencePath = join(tempDir, 'operations-resilience-acceptance-guard.json');
  const forgedEvidenceText = `${JSON.stringify(operationsEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.operations_resilience_acceptance_guard.evidence.path = forgedEvidencePath;
  manifest.operations_resilience_acceptance_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Operations resilience acceptance guard evidence missing boundary check:\s+backup\/restore acceptance retains PostgreSQL,\s+isolated restore,/u,
  );
});

test('demo evidence manifest verifier rejects Windows release evidence without named release-boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const releaseEvidencePath = manifest.windows_client_release_acceptance_guard.evidence.path;
  const releaseEvidence = JSON.parse((await readFile(releaseEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const requiredCheckName =
    'identity acceptance forbids PFX/password prompts and requires TPM/RA, lifecycle, CRL/OCSP, OIDC/MFA, and broker bridge evidence';
  const requiredCheckIndex = releaseEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  releaseEvidence.checks[requiredCheckIndex] = {
    name: 'legacy aggregate Windows release identity fixture',
    passed: true,
  };
  assert.equal(releaseEvidence.checks.length, manifest.windows_client_release_acceptance_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-windows-release-boundary-'));
  const forgedEvidencePath = join(tempDir, 'windows-client-release-acceptance-guard.json');
  const forgedEvidenceText = `${JSON.stringify(releaseEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.windows_client_release_acceptance_guard.evidence.path = forgedEvidencePath;
  manifest.windows_client_release_acceptance_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Windows client release acceptance guard evidence missing boundary check:\s+identity acceptance forbids PFX\/password\s+prompts/u,
  );
});

test('demo evidence manifest verifier rejects downgraded admin control-plane check coverage', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const adminEvidencePath = manifest.admin_control_plane_acceptance_guard.evidence.path;
  const adminEvidence = JSON.parse((await readFile(adminEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  assert.equal(adminEvidence.checks.length, 37);
  adminEvidence.checks = adminEvidence.checks.slice(0, 36);
  manifest.admin_control_plane_acceptance_guard.check_count = 36;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-admin-control-evidence-'));
  const forgedEvidencePath = join(tempDir, 'admin-control-plane-acceptance-guard.json');
  const forgedEvidenceText = `${JSON.stringify(adminEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.admin_control_plane_acceptance_guard.evidence.path = forgedEvidencePath;
  manifest.admin_control_plane_acceptance_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Admin control-plane acceptance guard evidence retained too few checks/u,
  );
});

test('demo evidence manifest verifier rejects mismatched commissioned admin device inventory values', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  manifest.admin_control_plane_acceptance_guard.commissioned_administrator_device_ids = [
    'admin-workstation-01',
    'unauthorized-admin-pc',
  ];

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-admin-control-inventory-'));
  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Admin control-plane acceptance guard commissioned administrator-device IDs value mismatch/u,
  );
});

test('demo evidence manifest verifier rejects downgraded external-access no-bypass check coverage', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const externalAccessEvidencePath = manifest.external_access_contract_guard.evidence.path;
  const externalAccessEvidence = JSON.parse((await readFile(externalAccessEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  assert.equal(externalAccessEvidence.checks.length, 57);
  externalAccessEvidence.checks = externalAccessEvidence.checks.slice(0, 56);
  manifest.external_access_contract_guard.check_count = 56;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-external-access-evidence-'));
  const forgedEvidencePath = join(tempDir, 'external-access-contract-guard.json');
  const forgedEvidenceText = `${JSON.stringify(externalAccessEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.external_access_contract_guard.evidence.path = forgedEvidencePath;
  manifest.external_access_contract_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /External access contract guard evidence retained too few checks/u,
  );
});

test('demo evidence manifest verifier rejects Windows bypass evidence without named no-bypass boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const bypassEvidencePath = manifest.windows_client_bypass_acceptance_guard.evidence.path;
  const bypassEvidence = JSON.parse((await readFile(bypassEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const requiredCheckName =
    'WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition, encrypted DNS/QUIC, sleep, process kill, local admin, hostile driver, and failover';
  const requiredCheckIndex = bypassEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  bypassEvidence.checks[requiredCheckIndex] = {
    name: 'legacy aggregate Windows WFP bypass fixture',
    passed: true,
  };
  assert.equal(bypassEvidence.checks.length, manifest.windows_client_bypass_acceptance_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-windows-bypass-boundary-'));
  const forgedEvidencePath = join(tempDir, 'windows-client-bypass-acceptance-guard.json');
  const forgedEvidenceText = `${JSON.stringify(bypassEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.windows_client_bypass_acceptance_guard.evidence.path = forgedEvidencePath;
  manifest.windows_client_bypass_acceptance_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Windows client bypass acceptance guard evidence missing boundary check:\s+WFP and network bypass matrix covers early\s+boot/u,
  );
});

test('demo evidence manifest verifier rejects downgraded production acceptance dossier check coverage', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const dossierEvidencePath = manifest.production_acceptance_dossier_guard.evidence.path;
  const dossierEvidence = JSON.parse((await readFile(dossierEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  assert.equal(dossierEvidence.checks.length, 60);
  dossierEvidence.checks = dossierEvidence.checks.slice(0, 50);
  manifest.production_acceptance_dossier_guard.check_count = 50;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-production-dossier-evidence-'));
  const forgedEvidencePath = join(tempDir, 'production-acceptance-dossier-guard.json');
  const forgedEvidenceText = `${JSON.stringify(dossierEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.production_acceptance_dossier_guard.evidence.path = forgedEvidencePath;
  manifest.production_acceptance_dossier_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Production acceptance dossier guard evidence did not retain the 60-check static, stop-condition, product-requirement,\s+live-readiness, suite-proof, signer-policy, and shared-map source lock/u,
  );
});

test('demo evidence manifest verifier rejects downgraded production product-requirement traceability', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  manifest.production_acceptance_dossier_guard.product_requirements = 7;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-product-requirements-manifest-'));
  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Production acceptance dossier guard product-requirement count mismatch/u,
  );
});

test('demo evidence manifest verifier rejects entropy evidence without no-dummy-seed production-boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const entropyEvidencePath = manifest.entropy_key_rotation_acceptance_guard.evidence.path;
  const entropyEvidence = JSON.parse((await readFile(entropyEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));
  const requiredCheckName =
    'retained entropy/key-rotation evidence does not name raw QRNG key/seed, dummy-seed use, PFX, password, or private-key bundle artifacts';
  const requiredCheckIndex = entropyEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  entropyEvidence.checks[requiredCheckIndex] = {
    ...entropyEvidence.checks[requiredCheckIndex],
    name: 'renamed dummy seed boundary check',
  };
  assert.equal(entropyEvidence.checks.length, manifest.entropy_key_rotation_acceptance_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-entropy-no-dummy-'));
  const forgedEvidencePath = join(tempDir, 'entropy-key-rotation-acceptance-guard.json');
  const forgedEvidenceText = `${JSON.stringify(entropyEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.entropy_key_rotation_acceptance_guard.evidence.path = forgedEvidencePath;
  manifest.entropy_key_rotation_acceptance_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Entropy\/key-rotation acceptance guard evidence missing production-boundary check:\s+retained entropy\/key-rotation\s+evidence does not name raw QRNG key\/seed/u,
  );
});

test('demo evidence manifest verifier rejects security assurance evidence without named assurance boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const securityEvidencePath = manifest.security_assurance_acceptance_guard.evidence.path;
  const securityEvidence = JSON.parse((await readFile(securityEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const requiredCheckName = 'all key-ceremony and secrets requirements are retained';
  const requiredCheckIndex = securityEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  securityEvidence.checks[requiredCheckIndex] = {
    name: 'legacy aggregate security-assurance key ceremony fixture',
    passed: true,
  };
  assert.equal(securityEvidence.checks.length, manifest.security_assurance_acceptance_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-security-assurance-boundary-'));
  const forgedEvidencePath = join(tempDir, 'security-assurance-acceptance-guard.json');
  const forgedEvidenceText = `${JSON.stringify(securityEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.security_assurance_acceptance_guard.evidence.path = forgedEvidencePath;
  manifest.security_assurance_acceptance_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Security assurance acceptance guard evidence missing boundary check:\s+all key-ceremony and secrets requirements are\s+retained/u,
  );
});

test('demo evidence manifest verifier rejects offline supply-chain evidence without named artifact-integrity boundary check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const offlineEvidencePath = manifest.offline_supply_chain_acceptance_guard.evidence.path;
  const offlineEvidence = JSON.parse((await readFile(offlineEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const requiredCheckName = 'workload image names exactly match the four project workloads';
  const requiredCheckIndex = offlineEvidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(requiredCheckIndex, -1);
  offlineEvidence.checks[requiredCheckIndex] = {
    name: 'legacy aggregate offline supply-chain workload fixture',
    passed: true,
  };
  assert.equal(offlineEvidence.checks.length, manifest.offline_supply_chain_acceptance_guard.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-offline-supply-chain-boundary-'));
  const forgedEvidencePath = join(tempDir, 'offline-supply-chain-acceptance-guard.json');
  const forgedEvidenceText = `${JSON.stringify(offlineEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.offline_supply_chain_acceptance_guard.evidence.path = forgedEvidencePath;
  manifest.offline_supply_chain_acceptance_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Offline supply-chain acceptance guard evidence missing boundary check:\s+workload image names exactly match the four\s+project workloads/u,
  );
});

test('demo evidence manifest verifier rejects gateway production evidence without strongSwan control source check', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const verifiedManifestPath = verified.manifest.path;
  const manifest = JSON.parse((await readFile(verifiedManifestPath, 'utf8')).replace(/^\uFEFF/u, ''));
  const gatewayEvidencePath = manifest.gateway_production_config_guard.evidence.path;
  const gatewayEvidence = JSON.parse((await readFile(gatewayEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  const controlCheckName = 'gateway strongSwan control terminates IKE SAs through swanctl without a shell';
  const controlCheckIndex = gatewayEvidence.source_checks.findIndex((check) => check.name === controlCheckName);
  assert.notEqual(controlCheckIndex, -1);
  gatewayEvidence.source_checks[controlCheckIndex] = {
    name: 'gateway control path has generic session termination',
    passed: true,
  };
  assert.equal(gatewayEvidence.source_checks.length, manifest.gateway_production_config_guard.source_checks);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-gateway-strongswan-evidence-'));
  const forgedEvidencePath = join(tempDir, 'gateway-production-config-guard.json');
  const forgedEvidenceText = `${JSON.stringify(gatewayEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.gateway_production_config_guard.evidence.path = forgedEvidencePath;
  manifest.gateway_production_config_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Gateway production config guard evidence missing source check:\s+gateway strongSwan control terminates IKE SAs through\s+swanctl without a shell/u,
  );
});

test('demo evidence manifest verifier rejects gateway production evidence without durable queue recovery checks', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const gatewayEvidencePath = manifest.gateway_production_config_guard.evidence.path;
  const gatewayEvidence = JSON.parse((await readFile(gatewayEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));
  const requiredCheckNames = new Set([
    'gateway durable state write queue recovers after a failed persistence attempt',
    'gateway strongSwan control terminates IKE SAs through swanctl without a shell',
    'gateway service-token emergency revocation terminates active sessions immediately',
    'gateway service-token revocation withdraws runtime readiness immediately',
    'gateway runtime heartbeat request is locally validated before broker publication',
    'gateway runtime admission reserves in-flight authorizations against maximum session capacity',
    'gateway configuration caps concurrent authorizations at runtime maximum sessions',
    'gateway assertion admission requires current runtime service-token binding',
    'gateway assertion redemption requires runtime token-bound readiness',
    'gateway session heartbeat renewal requires current runtime lease and firewall generation',
  ]);
  assert.equal(gatewayEvidence.source_checks.filter((check) => requiredCheckNames.has(check.name)).length, 10);
  gatewayEvidence.source_checks = gatewayEvidence.source_checks.map((check) =>
    requiredCheckNames.has(check.name)
      ? { ...check, name: `renamed ${check.name}` }
      : check,
  );
  assert.equal(gatewayEvidence.source_checks.length, manifest.gateway_production_config_guard.source_checks);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-gateway-production-evidence-'));
  const forgedEvidencePath = join(tempDir, 'gateway-production-config-guard.json');
  const forgedEvidenceText = `${JSON.stringify(gatewayEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.gateway_production_config_guard.evidence.path = forgedEvidencePath;
  manifest.gateway_production_config_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Gateway production config guard did not retain the durable-state write-queue recovery source check|Gateway production config guard did not retain the runtime-heartbeat local-validation source check|Gateway production config guard did not retain the in-flight admission capacity source check|Gateway production config guard did not retain the concurrent-authorization cap source check/u,
  );
});

test('demo evidence manifest verifier rejects firewall production evidence without mandatory source checks', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const firewallEvidencePath = manifest.firewall_production_config_guard.evidence.path;
  const originalFirewallEvidence = JSON.parse((await readFile(firewallEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));
  for (const {
    requiredCheckName,
    renamedCheckName,
    expectedError,
  } of [
    {
      requiredCheckName: 'firewall acknowledgement publisher queue recovers after failed publication',
      renamedCheckName: 'renamed firewall acknowledgement publisher queue recovery check',
      expectedError: /Firewall production config guard did not retain the acknowledgement queue recovery source check/u,
    },
    {
      requiredCheckName: 'firewall reserved state rejects unbound retained policy material before acknowledgement',
      renamedCheckName: 'renamed firewall reserved-state policy binding source check',
      expectedError: /Firewall production config guard did not retain the reserved-state policy-binding source check/u,
    },
  ]) {
    const forgedManifest = structuredClone(manifest);
    const firewallEvidence = structuredClone(originalFirewallEvidence);
    const checkIndex = firewallEvidence.source_checks.findIndex((check) => check.name === requiredCheckName);
    assert.notEqual(checkIndex, -1);
    firewallEvidence.source_checks[checkIndex] = {
      ...firewallEvidence.source_checks[checkIndex],
      name: renamedCheckName,
    };
    assert.equal(firewallEvidence.source_checks.length, forgedManifest.firewall_production_config_guard.source_checks);

    const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-firewall-production-evidence-'));
    const forgedEvidencePath = join(tempDir, 'firewall-production-config-guard.json');
    const forgedEvidenceText = `${JSON.stringify(firewallEvidence, null, 2)}\n`;
    await writeFile(forgedEvidencePath, forgedEvidenceText);
    forgedManifest.firewall_production_config_guard.evidence.path = forgedEvidencePath;
    forgedManifest.firewall_production_config_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

    const forgedManifestPath = join(tempDir, 'manifest.json');
    await writeFile(forgedManifestPath, JSON.stringify(forgedManifest, null, 2));

    await assert.rejects(
      execFileAsync(
        'powershell.exe',
        [
          '-NoProfile',
          '-ExecutionPolicy',
          'Bypass',
          '-File',
          scriptPath,
          '-ManifestPath',
          forgedManifestPath,
        ],
        { maxBuffer: 1024 * 1024 },
      ),
      expectedError,
    );
  }
});

test('demo evidence manifest verifier rejects production dossier suite proof source-check count drift', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const suiteProofEvidencePath = manifest.production_dossier_verification_suite_proof.evidence.path;
  const suiteProofEvidence = JSON.parse((await readFile(suiteProofEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  assert.equal(suiteProofEvidence.check_count, 23);
  assert.equal(suiteProofEvidence.source_checks.length, 23);
  suiteProofEvidence.source_checks = suiteProofEvidence.source_checks.slice(0, 22);
  assert.equal(suiteProofEvidence.check_count, manifest.production_dossier_verification_suite_proof.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-suite-proof-evidence-'));
  const forgedEvidencePath = join(tempDir, 'production-dossier-verification-suite-proof.json');
  const forgedEvidenceText = `${JSON.stringify(suiteProofEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.production_dossier_verification_suite_proof.evidence.path = forgedEvidencePath;
  manifest.production_dossier_verification_suite_proof.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Production dossier verification suite proof source check count does not match check_count/u,
  );
});

test('demo evidence manifest verifier rejects production dossier suite proof without firewall summary-verifier source lock', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const suiteProofEvidencePath = manifest.production_dossier_verification_suite_proof.evidence.path;
  const suiteProofEvidence = JSON.parse((await readFile(suiteProofEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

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
  assert.equal(suiteProofEvidence.source_checks.length, manifest.production_dossier_verification_suite_proof.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-suite-proof-firewall-summary-'));
  const forgedEvidencePath = join(tempDir, 'production-dossier-verification-suite-proof.json');
  const forgedEvidenceText = `${JSON.stringify(suiteProofEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.production_dossier_verification_suite_proof.evidence.path = forgedEvidencePath;
  manifest.production_dossier_verification_suite_proof.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Production dossier verification suite proof did not retain the firewall reserved-state summary-verifier source-lock\s+check/u,
  );
});

test('demo evidence manifest verifier rejects production dossier suite proof without HA admission-cap summary-verifier source lock', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const suiteProofEvidencePath = manifest.production_dossier_verification_suite_proof.evidence.path;
  const suiteProofEvidence = JSON.parse((await readFile(suiteProofEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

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
  assert.equal(suiteProofEvidence.source_checks.length, manifest.production_dossier_verification_suite_proof.check_count);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-suite-proof-ha-admission-cap-'));
  const forgedEvidencePath = join(tempDir, 'production-dossier-verification-suite-proof.json');
  const forgedEvidenceText = `${JSON.stringify(suiteProofEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.production_dossier_verification_suite_proof.evidence.path = forgedEvidencePath;
  manifest.production_dossier_verification_suite_proof.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Production dossier verification suite proof did not retain the HA CONNECT admission-cap summary-verifier source-lock\s+check/u,
  );
});

test('demo evidence manifest verifier rejects production dossier suite proof missing hardened checked files', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const suiteProofEvidencePath = manifest.production_dossier_verification_suite_proof.evidence.path;
  const suiteProofEvidence = JSON.parse((await readFile(suiteProofEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  assert.ok(suiteProofEvidence.checked_files.staticGuardEvidenceVerifier);
  delete suiteProofEvidence.checked_files.staticGuardEvidenceVerifier;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-suite-proof-checked-files-'));
  const forgedEvidencePath = join(tempDir, 'production-dossier-verification-suite-proof.json');
  const forgedEvidenceText = `${JSON.stringify(suiteProofEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.production_dossier_verification_suite_proof.evidence.path = forgedEvidencePath;
  manifest.production_dossier_verification_suite_proof.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Production dossier verification suite proof did not retain the staticGuardEvidenceVerifier checked file/u,
  );
});

test('demo evidence manifest verifier rejects missing production live-evidence readiness source locks', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));

  assert.equal(manifest.production_dossier_live_evidence_readiness.product_requirements, 8);
  assert.ok(
    manifest.production_dossier_live_evidence_readiness.required_source_locks.includes('semanticLiveEvidenceRequirements'),
  );
  manifest.production_dossier_live_evidence_readiness.required_source_locks =
    manifest.production_dossier_live_evidence_readiness.required_source_locks.filter(
      (value) => value !== 'semanticLiveEvidenceRequirements',
    );

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-readiness-manifest-'));
  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Production dossier live-evidence readiness manifest is missing source lock: semanticLiveEvidenceRequirements/u,
  );
});

test('demo evidence manifest verifier rejects production live-evidence readiness writer source drift', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const readinessWriterSource = await readFile(
    manifest.production_dossier_live_evidence_readiness.writer_source.path,
    'utf8',
  );

  assert.match(readinessWriterSource, /semanticLiveEvidenceRequirements/u);
  const forgedSourceText = readinessWriterSource.replaceAll(
    'semanticLiveEvidenceRequirements',
    'semanticLiveEvidenceDowngraded',
  );
  assert.doesNotMatch(forgedSourceText, /semanticLiveEvidenceRequirements/u);

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-readiness-source-'));
  const forgedSourcePath = join(tempDir, 'write-production-dossier-live-evidence-readiness.mjs');
  await writeFile(forgedSourcePath, forgedSourceText);
  manifest.production_dossier_live_evidence_readiness.writer_source.path = forgedSourcePath;
  manifest.production_dossier_live_evidence_readiness.writer_source.sha256 = sha256Hex(forgedSourceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-ManifestPath', forgedManifestPath],
      {
        maxBuffer: 1024 * 1024,
      },
    ),
    /Production dossier live-evidence readiness writer source is missing source lock: semanticLiveEvidenceRequirements/u,
  );
});

test('demo evidence manifest verifier rejects downgraded production preflight negative-case coverage', async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ManifestPath',
      latestManifestPath,
    ],
    { maxBuffer: 1024 * 1024 },
  );
  const verified = JSON.parse(stdout);
  const manifest = JSON.parse((await readFile(verified.manifest.path, 'utf8')).replace(/^\uFEFF/u, ''));
  const preflightEvidencePath = manifest.production_promotion_preflight_guard.evidence.path;
  const preflightEvidence = JSON.parse((await readFile(preflightEvidencePath, 'utf8')).replace(/^\uFEFF/u, ''));

  assert.equal(preflightEvidence.contract_summary.synthetic_negative_cases, 10);
  preflightEvidence.contract_summary.synthetic_negative_cases = 9;
  manifest.production_promotion_preflight_guard.synthetic_negative_cases = 9;

  const tempDir = await mkdtemp(join(tmpdir(), 'secure-transmission-preflight-evidence-'));
  const forgedEvidencePath = join(tempDir, 'production-promotion-preflight-guard.json');
  const forgedEvidenceText = `${JSON.stringify(preflightEvidence, null, 2)}\n`;
  await writeFile(forgedEvidencePath, forgedEvidenceText);
  manifest.production_promotion_preflight_guard.evidence.path = forgedEvidencePath;
  manifest.production_promotion_preflight_guard.evidence.sha256 = sha256Hex(forgedEvidenceText);

  const forgedManifestPath = join(tempDir, 'manifest.json');
  await writeFile(forgedManifestPath, JSON.stringify(manifest, null, 2));

  await assert.rejects(
    execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-ManifestPath',
        forgedManifestPath,
      ],
      { maxBuffer: 1024 * 1024 },
    ),
    /Production promotion preflight guard retained too few synthetic negative cases/u,
  );
});
