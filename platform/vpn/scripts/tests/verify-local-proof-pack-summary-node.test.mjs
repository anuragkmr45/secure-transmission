import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import nodeTest from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/verify-local-proof-pack-summary.mjs', import.meta.url));
const latestProofPackPath = fileURLToPath(
  new URL('../../deploy/runtime/tunnel/evidence/local-proof-pack-20260727T071220Z', import.meta.url),
);
const verifierSource = await readFile(scriptPath, 'utf8');
const latestSummaryPath = join(latestProofPackPath, 'summary.json');
const latestManifestPath = join(latestProofPackPath, 'demo-evidence-manifest', 'manifest.json');
const retainedProofPackFixtureAvailable = existsSync(latestSummaryPath) && existsSync(latestManifestPath);
const sourceLockTestName = 'cross-platform local proof-pack summary verifier source-locks optional refreshed demo login evidence';
const copiedProofPackFiles = [
  'windows-client-commissioning-guard.log',
  'windows-client-dotnet-acceptance.log',
  'gateway-production-config-guard.log',
  'firewall-production-config-guard.log',
  'systemd-dac-guard.log',
  'linux-dataplane-commissioning-guard.log',
  'kubernetes-dataplane-acceptance-guard.log',
  'kubeadm-ha-bootstrap-guard.log',
  'onprem-dependencies-commissioning-guard.log',
  'external-ha-services-acceptance-guard.log',
  'operations-resilience-acceptance-guard.log',
  'entropy-key-rotation-acceptance-guard.log',
  'security-assurance-acceptance-guard.log',
  'offline-supply-chain-acceptance-guard.log',
  'server-gateway-policy-materialization.log',
  'gateway-revocation-latency.log',
  'firewall-tuple-removal.log',
  'revoke-to-firewall-policy.log',
  'gateway-ack-rotation.log',
  'firewall-gateway-ack-rotation.log',
  'onprem-site-workbook-guard.log',
  'production-acceptance-dossier-guard.log',
  'production-dossier-verification-suite-proof.log',
  'target-packet-path-acceptance-guard.log',
  'target-packet-path-evidence-bundle-verification.log',
  'vpn-ha-traffic-acceptance-guard.log',
  'gateway-fleet-lifecycle-acceptance-guard.log',
  'admin-control-plane-acceptance-guard.log',
  'external-access-contract-guard.log',
  'production-identity-pki-acceptance-guard.log',
  'broker-edge-mtls-crl-acceptance-guard.log',
  'windows-client-installer-enrollment-acceptance-guard.log',
  'windows-client-bypass-acceptance-guard.log',
  'windows-client-release-acceptance-guard.log',
  'windows-client-app-guard-dns-acceptance-guard.log',
  'windows-client-production-promotion-guard.log',
  'target-packet-path-evidence-bundle.proof/target-packet-path-evidence-bundle-verification.json',
  'production-promotion-preflight-guard.log',
  'write-demo-evidence-manifest.log',
  'verify-demo-evidence-manifest.log',
  'production-promotion-site-preflight-guard.log',
  'production-promotion-manifest.proof.json',
];

function parseJsonAllowBom(text) {
  return JSON.parse(text.replace(/^\uFEFF/u, ''));
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function test(name, fn) {
  if (!retainedProofPackFixtureAvailable && name !== sourceLockTestName) {
    return nodeTest(name, {
      skip: 'retained local proof-pack fixture is archived outside the cleaned repository; run against the evidence store for live verification',
    }, () => {});
  }
  return nodeTest(name, fn);
}

test(sourceLockTestName, () => {
  assert.match(verifierSource, /refreshed_demo_acceptance/u);
  assert.match(verifierSource, /demo-acceptance/u);
  assert.match(verifierSource, /require_prompt_free_demo_root/u);
  assert.match(verifierSource, /prompt-free demo root requirement flag/u);
  assert.match(verifierSource, /required prompt-free demo root readiness but retained an unready client bundle/u);
  assert.match(verifierSource, /required_demo_tcp_reachability_present_all_bundles/u);
  assert.match(verifierSource, /prompt_free_demo_root_ready_all_bundles/u);
  assert.match(verifierSource, /ready_for_browser_demo_all_bundles/u);
  assert.match(verifierSource, /TCP 8443\/9443 reachability for demo client bundles/u);
  assert.match(verifierSource, /prompt-free demo root trust readiness status for demo client bundles/u);
  assert.match(verifierSource, /browser-demo readiness for demo client bundles/u);
  assert.match(verifierSource, /integrity_manifest_verified_all_bundles/u);
  assert.match(verifierSource, /integrity-verified demo client bundles/u);
  assert.match(verifierSource, /production_enrollment_guard_rejected_all_bundles/u);
  assert.match(verifierSource, /production-enrollment guard rejection for demo PFX bundles/u);
  assert.match(verifierSource, /forbidden_certificate_import_api_hits/u);
  assert.match(verifierSource, /forbidden certificate-import API hits/u);
  assert.match(verifierSource, /forbidden PFX\/PKCS#12 certificate import APIs/u);
  assert.match(verifierSource, /Gateway production config guard summary retained too few source checks/u);
  assert.match(verifierSource, /full Helm-render IPsec proof pack/u);
  assert.match(verifierSource, /firewall_ack_signature_algorithm/u);
  assert.match(verifierSource, /FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED/u);
  assert.match(verifierSource, /FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED/u);
  assert.match(verifierSource, /ACK_SIGNED_ENVELOPE_V2_REQUIRED/u);
  assert.match(verifierSource, /acknowledgement_signature_algorithm/u);
  assert.match(verifierSource, /max_concurrent_authorizations/u);
  assert.match(verifierSource, /GATEWAY_ADMISSION_OVERCOMMITTED/u);
  assert.match(verifierSource, /overcommitted concurrent authorizations/u);
  assert.match(verifierSource, /gateway state regression rejects off-pool and replayed local session bindings before runtime trust/u);
  assert.match(verifierSource, /gateway durable state write queue recovers after a failed persistence attempt/u);
  assert.match(verifierSource, /gateway strongSwan control terminates IKE SAs through swanctl without a shell/u);
  assert.match(verifierSource, /gateway service-token emergency revocation terminates active sessions immediately/u);
  assert.match(verifierSource, /gateway service-token revocation withdraws runtime readiness immediately/u);
  assert.match(verifierSource, /gateway runtime admission reserves in-flight authorizations against maximum session capacity/u);
  assert.match(verifierSource, /gateway configuration caps concurrent authorizations at runtime maximum sessions/u);
  assert.match(verifierSource, /gateway assertion admission requires current runtime service-token binding/u);
  assert.match(verifierSource, /gateway assertion redemption requires runtime token-bound readiness/u);
  assert.match(verifierSource, /gateway session heartbeat renewal requires current runtime lease and firewall generation/u);
  assert.match(verifierSource, /Firewall production config guard summary retained too few source checks/u);
  assert.match(verifierSource, /firewall lock regression rejects malformed live-PID locks before trusting ownership/u);
  assert.match(verifierSource, /firewall acknowledgement publisher queue recovers after failed publication/u);
  assert.match(verifierSource, /firewall conntrack cleanup drops re-authorized tuples from stale retry state/u);
  assert.match(verifierSource, /firewall reserved state rejects unbound retained policy material before acknowledgement/u);
  assert.match(verifierSource, /localProofPackSummaryVerifier/u);
  assert.match(verifierSource, /suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check/u);
  assert.match(verifierSource, /suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check/u);
  assert.match(verifierSource, /boot-persistent target evidence/u);
  assert.match(verifierSource, /running automatic BFE and SecureTransmission\.VpnClient services/u);
  assert.match(verifierSource, /tunnel_login_proof_requested/u);
  assert.match(verifierSource, /Local proof-pack manifest tunnel-login proof did not retain demo-login identity source/u);
  assert.match(verifierSource, /Admin control-plane acceptance guard summary retained too few checks/u);
  assert.match(verifierSource, /commissioned_admin_source_cidr_values/u);
  assert.match(verifierSource, /commissioned_admin_jump_host_ids/u);
  assert.match(verifierSource, /commissioned_administrator_device_ids/u);
  assert.match(verifierSource, /Admin control-plane acceptance guard commissioned administrator-device IDs/u);
  assert.match(verifierSource, /\$\{label\} value mismatch/u);
  assert.match(verifierSource, /contract top-level keys exactly match the admin control-plane contract/u);
  assert.match(verifierSource, /site acceptance keys exactly match the admin control-plane contract/u);
  assert.match(verifierSource, /gateway policy route reads and signs current policy epoch/u);
  assert.match(verifierSource, /gateway readiness requires positive signed policy epoch/u);
  assert.match(verifierSource, /PostgreSQL policy materialization requires runtime-lease-bound gateway readiness/u);
  assert.match(verifierSource, /policy cache deadline includes gateway runtime lease freshness/u);
  assert.match(verifierSource, /PostgreSQL runtime test proves stale runtime lease drops policy material before heartbeat renewal/u);
  assert.match(verifierSource, /revalidation tests cap cache deadline at runtime lease and reject stale runtime state/u);
  assert.match(verifierSource, /max_concurrent_authorizations_per_gateway/u);
  assert.match(verifierSource, /Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit/u);
  assert.match(verifierSource, /tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup/u);
  assert.match(verifierSource, /tunnel coordinator tests assert inactive WFP health stops before tunnel startup/u);
});

async function makeSummaryFixture(mutator, manifestMutator) {
  const directory = await mkdtemp(join(tmpdir(), 'st-proof-pack-node-summary-'));
  const manifestDirectory = join(directory, 'demo-evidence-manifest');
  await mkdir(manifestDirectory, { recursive: true });

  const manifest = parseJsonAllowBom(await readFile(latestManifestPath, 'utf8'));
  manifestMutator?.(manifest);
  const manifestBuffer = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  const manifestPath = join(manifestDirectory, 'manifest.json');
  await writeFile(manifestPath, manifestBuffer);
  for (const relativePath of ['demo-evidence-manifest/ha-render.log', 'demo-evidence-manifest/production-guard.log']) {
    const destination = join(directory, relativePath);
    await mkdir(dirname(destination), { recursive: true });
    await writeFile(destination, await readFile(join(latestProofPackPath, relativePath)));
  }
  for (const fileName of copiedProofPackFiles) {
    const destination = join(directory, fileName);
    await mkdir(dirname(destination), { recursive: true });
    await writeFile(destination, await readFile(join(latestProofPackPath, fileName)));
  }
  await writeFile(join(directory, 'demo-acceptance.log'), 'fixture demo acceptance log\n');

  const summary = parseJsonAllowBom(await readFile(latestSummaryPath, 'utf8'));
  summary.manifest = {
    path: manifestPath,
    sha256: sha256(manifestBuffer),
  };
  mutator?.(summary);

  const summaryPath = join(directory, 'summary.json');
  await writeFile(summaryPath, `${JSON.stringify(summary, null, 2)}\n`);
  return summaryPath;
}

test('cross-platform local proof-pack summary verifier accepts refreshed demo MFA tunnel-login proof', async () => {
  const summaryPath = await makeSummaryFixture(
    (summary) => {
      summary.refreshed_demo_acceptance = true;
      summary.require_prompt_free_demo_root = false;
      summary.demo_acceptance = {
        refreshed: true,
        require_prompt_free_demo_root: false,
        required_demo_tcp_reachability_present_all_bundles: true,
        prompt_free_demo_root_ready_all_bundles: false,
        ready_for_browser_demo_all_bundles: true,
        integrity_manifest_verified_all_bundles: true,
        production_enrollment_guard_rejected_all_bundles: true,
        tunnel_login_proof_requested: true,
        tunnel_login_proof_retained: true,
      };
      if (!summary.steps.some((step) => step.name === 'demo-acceptance')) {
        summary.steps.splice(1, 0, {
          name: 'demo-acceptance',
          started_at_utc: '2026-07-25T00:00:00.000Z',
          ended_at_utc: '2026-07-25T00:00:01.000Z',
          exit_code: 0,
          log: 'demo-acceptance.log',
        });
      }
    },
    (manifest) => {
      manifest.demo_acceptance.require_prompt_free_demo_root = false;
      manifest.demo_acceptance.required_demo_tcp_reachability_present_all_bundles = true;
      manifest.demo_acceptance.prompt_free_demo_root_ready_all_bundles = false;
      manifest.demo_acceptance.ready_for_browser_demo_all_bundles = true;
      manifest.demo_acceptance.integrity_manifest_verified_all_bundles = true;
      manifest.demo_acceptance.production_enrollment_guard_rejected_all_bundles = true;
      manifest.demo_acceptance.tunnel_login_proof_requested = true;
      manifest.demo_acceptance.tunnel_login_proof = {
        retained: true,
        decision: 'allow',
        identity_id: '33333333-3333-4333-8333-333333333333',
        identity_source: 'demo-login',
        gateway_policy_epoch: 21,
        tls_protocol: 'TLSv1.3',
        backend_tls_protocol: 'TLSv1.3',
      };
    },
  );
  const { stdout } = await execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
    maxBuffer: 1024 * 1024,
  });
  const result = JSON.parse(stdout);
  assert.equal(result.result, 'pass');
  assert.equal(result.proof_pack_steps.count, 41);
  assert.equal(result.proof_pack_steps.logs[1].name, 'demo-acceptance');
});

test('cross-platform local proof-pack summary verifier rejects strict prompt-free root requirement without readiness', async () => {
  const summaryPath = await makeSummaryFixture(
    (summary) => {
      summary.refreshed_demo_acceptance = true;
      summary.require_prompt_free_demo_root = true;
      summary.demo_acceptance.require_prompt_free_demo_root = true;
      summary.demo_acceptance.prompt_free_demo_root_ready_all_bundles = false;
    },
    (manifest) => {
      manifest.demo_acceptance.require_prompt_free_demo_root = true;
      manifest.demo_acceptance.prompt_free_demo_root_ready_all_bundles = false;
    },
  );
  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      maxBuffer: 1024 * 1024,
    }),
    /required prompt-free demo root readiness but retained an unready client bundle/u,
  );
});

test('cross-platform local proof-pack summary verifier accepts latest retained proof pack', async () => {
  const { stdout } = await execFileAsync(process.execPath, [scriptPath, '--summary', latestSummaryPath], {
    maxBuffer: 1024 * 1024,
  });
  const result = JSON.parse(stdout);
  assert.equal(result.kind, 'secure-transmission.local-proof-pack-summary.verified.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.summary.path, latestSummaryPath);
  assert.equal(result.manifest.path, latestManifestPath);
  assert.equal(result.manifest.artifact_count, 45);
  assert.equal(result.proof_pack_steps.count, 42);
  assert.equal(result.proof_pack_steps.first_step, 'server-gateway-policy-materialization');
  assert.equal(result.proof_pack_steps.logs[1].name, 'demo-acceptance');
  assert.equal(result.proof_pack_steps.last_step, 'production-promotion-site-preflight-guard');
  assert.equal(result.windows_client_commissioning_guard.checks, 52);
  assert.equal(result.windows_client_dotnet_acceptance.sdk_version, '10.0.302');
  assert.equal(result.windows_client_dotnet_acceptance.total_tests, 307);
  assert.equal(result.windows_client_dotnet_acceptance.failed_tests, 0);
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
  assert.equal(result.onprem_site_workbook_guard.vpn_surviving_capacity_after_one_loss, 300);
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
  assert.equal(result.production_promotion_source_preflight.checks, 31);
  assert.equal(result.production_promotion_site_preflight.checks, 61);
  assert.equal(result.production_promotion_preflight_guard.checks, 31);
  assert.equal(result.production_promotion_site_preflight_guard.checks, 61);
  assert.equal(result.kubernetes_ha_render.max_concurrent_authorizations_per_gateway, 100);
  assert.equal(result.kubernetes_ha_render.n_plus_one_surviving_capacity, 300);
  assert.equal(result.kubernetes_production_guard.production_hostNetwork_count, 0);
  assert.equal(result.kubernetes_production_guard.production_daemonset_count, 0);
});

test('cross-platform local proof-pack summary verifier default selects latest success', async () => {
  const { stdout } = await execFileAsync(process.execPath, [scriptPath], {
    maxBuffer: 1024 * 1024,
  });
  const result = JSON.parse(stdout);
  assert.equal(result.result, 'pass');
  assert.equal(result.summary.path, latestSummaryPath);
});

test('cross-platform local proof-pack summary verifier rejects weak artifact count', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.artifact_count = 43;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Local proof-pack summary retained too few artifacts for a full Helm-render IPsec proof pack/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects missing live-evidence readiness manifest retention', async () => {
  const summaryPath = await makeSummaryFixture(undefined, (manifest) => {
    delete manifest.production_dossier_live_evidence_readiness;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Local proof-pack manifest lacks production dossier live-evidence readiness source retention/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects missing required orchestration steps', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.steps = summary.steps.filter((step) => step.name !== 'offline-supply-chain-acceptance-guard');
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Local proof-pack summary did not retain the exact required step orchestration/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects failed orchestration step exit codes', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    const step = summary.steps.find((candidate) => candidate.name === 'production-promotion-site-preflight-guard');
    step.exit_code = 1;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Local proof-pack step production-promotion-site-preflight-guard did not retain a zero exit code/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects skipped HA render evidence', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.kubernetes_ha_render.skipped = true;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Local proof-pack summary reports Kubernetes HA render as skipped/u,
  );
});

test('cross-platform local proof-pack summary verifier accepts copied proof packs with workstation-specific recorded manifest paths', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.manifest.path = 'C:\\build-host\\secureTransmission\\deploy\\runtime\\tunnel\\evidence\\local-proof-pack-copy\\demo-evidence-manifest\\manifest.json';
    summary.windows_client_commissioning_guard.evidence_file = 'C:\\build-host\\missing\\windows-client-commissioning-guard.json';
    summary.windows_client_dotnet_acceptance.evidence_file = 'C:\\build-host\\missing\\windows-client-dotnet-acceptance.json';
    summary.gateway_production_config_guard.evidence_file = 'C:\\build-host\\missing\\gateway-production-config-guard.json';
    summary.firewall_production_config_guard.evidence_file = 'C:\\build-host\\missing\\firewall-production-config-guard.json';
    summary.systemd_dac_guard.evidence_file = 'C:\\build-host\\missing\\systemd-dac-guard.json';
    summary.linux_dataplane_commissioning_guard.evidence_file = 'C:\\build-host\\missing\\linux-dataplane-commissioning-guard.json';
    summary.kubernetes_dataplane_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\kubernetes-dataplane-acceptance-guard.json';
    summary.kubeadm_ha_bootstrap_guard.evidence_file = 'C:\\build-host\\missing\\kubeadm-ha-bootstrap-guard.json';
    summary.onprem_dependencies_commissioning_guard.evidence_file = 'C:\\build-host\\missing\\onprem-dependencies-commissioning-guard.json';
    summary.external_ha_services_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\external-ha-services-acceptance-guard.json';
    summary.operations_resilience_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\operations-resilience-acceptance-guard.json';
    summary.entropy_key_rotation_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\entropy-key-rotation-acceptance-guard.json';
    summary.security_assurance_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\security-assurance-acceptance-guard.json';
    summary.offline_supply_chain_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\offline-supply-chain-acceptance-guard.json';
    summary.server_gateway_policy_materialization.evidence_file = 'C:\\build-host\\missing\\server-gateway-policy-materialization.json';
    summary.gateway_revocation_latency.evidence_file = 'C:\\build-host\\missing\\gateway-revocation-latency.json';
    summary.firewall_tuple_removal.evidence_file = 'C:\\build-host\\missing\\firewall-tuple-removal.json';
    summary.revoke_to_firewall_policy.evidence_file = 'C:\\build-host\\missing\\revoke-to-firewall-policy.json';
    summary.gateway_ack_rotation.evidence_file = 'C:\\build-host\\missing\\gateway-ack-rotation.json';
    summary.firewall_gateway_ack_rotation.evidence_file = 'C:\\build-host\\missing\\firewall-gateway-ack-rotation.json';
    summary.onprem_site_workbook_guard.evidence_file = 'C:\\build-host\\missing\\onprem-site-workbook-guard.json';
    summary.production_acceptance_dossier_guard.evidence_file = 'C:\\build-host\\missing\\production-acceptance-dossier-guard.json';
    summary.production_dossier_verification_suite_proof.evidence_file = 'C:\\build-host\\missing\\production-dossier-verification-suite-proof.json';
    summary.target_packet_path_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\target-packet-path-acceptance-guard.json';
    summary.vpn_ha_traffic_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\vpn-ha-traffic-acceptance-guard.json';
    summary.gateway_fleet_lifecycle_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\gateway-fleet-lifecycle-acceptance-guard.json';
    summary.admin_control_plane_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\admin-control-plane-acceptance-guard.json';
    summary.external_access_contract_guard.evidence_file = 'C:\\build-host\\missing\\external-access-contract-guard.json';
    summary.production_identity_pki_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\production-identity-pki-acceptance-guard.json';
    summary.broker_edge_mtls_crl_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\broker-edge-mtls-crl-acceptance-guard.json';
    summary.windows_client_installer_enrollment_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\windows-client-installer-enrollment-acceptance-guard.json';
    summary.windows_client_bypass_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\windows-client-bypass-acceptance-guard.json';
    summary.windows_client_release_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\windows-client-release-acceptance-guard.json';
    summary.windows_client_app_guard_dns_acceptance_guard.evidence_file = 'C:\\build-host\\missing\\windows-client-app-guard-dns-acceptance-guard.json';
    summary.windows_client_production_promotion_guard.evidence_file = 'C:\\build-host\\missing\\windows-client-production-promotion-guard.json';
    summary.production_promotion_preflight_guard.evidence_file = 'C:\\build-host\\missing\\production-promotion-preflight-guard.json';
    summary.production_promotion_site_preflight_guard.evidence_file = 'C:\\build-host\\missing\\production-promotion-site-preflight-guard.json';
    summary.production_promotion_site_preflight_guard.manifest_file = 'C:\\build-host\\missing\\production-promotion-manifest.proof.json';
  });

  const { stdout } = await execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
    cwd: dirname(scriptPath),
    maxBuffer: 1024 * 1024,
  });
  const result = JSON.parse(stdout);
  assert.equal(result.result, 'pass');
  assert.ok(result.manifest.path.endsWith(join('demo-evidence-manifest', 'manifest.json')));
  assert.ok(result.windows_client_dotnet_acceptance.evidence_file.endsWith('windows-client-dotnet-acceptance.log'));
  assert.ok(result.gateway_production_config_guard.evidence_file.endsWith('gateway-production-config-guard.log'));
  assert.ok(result.firewall_production_config_guard.evidence_file.endsWith('firewall-production-config-guard.log'));
  assert.ok(result.systemd_dac_guard.evidence_file.endsWith('systemd-dac-guard.log'));
  assert.ok(result.linux_dataplane_commissioning_guard.evidence_file.endsWith('linux-dataplane-commissioning-guard.log'));
  assert.ok(result.kubernetes_dataplane_acceptance_guard.evidence_file.endsWith('kubernetes-dataplane-acceptance-guard.log'));
  assert.ok(result.kubeadm_ha_bootstrap_guard.evidence_file.endsWith('kubeadm-ha-bootstrap-guard.log'));
  assert.ok(result.onprem_dependencies_commissioning_guard.evidence_file.endsWith('onprem-dependencies-commissioning-guard.log'));
  assert.ok(result.external_ha_services_acceptance_guard.evidence_file.endsWith('external-ha-services-acceptance-guard.log'));
  assert.ok(result.operations_resilience_acceptance_guard.evidence_file.endsWith('operations-resilience-acceptance-guard.log'));
  assert.ok(result.entropy_key_rotation_acceptance_guard.evidence_file.endsWith('entropy-key-rotation-acceptance-guard.log'));
  assert.ok(result.security_assurance_acceptance_guard.evidence_file.endsWith('security-assurance-acceptance-guard.log'));
  assert.ok(result.offline_supply_chain_acceptance_guard.evidence_file.endsWith('offline-supply-chain-acceptance-guard.log'));
  assert.ok(result.server_gateway_policy_materialization.evidence_file.endsWith('server-gateway-policy-materialization.log'));
  assert.ok(result.gateway_revocation_latency.evidence_file.endsWith('gateway-revocation-latency.log'));
  assert.ok(result.firewall_tuple_removal.evidence_file.endsWith('firewall-tuple-removal.log'));
  assert.ok(result.revoke_to_firewall_policy.evidence_file.endsWith('revoke-to-firewall-policy.log'));
  assert.ok(result.gateway_ack_rotation.evidence_file.endsWith('gateway-ack-rotation.log'));
  assert.ok(result.firewall_gateway_ack_rotation.evidence_file.endsWith('firewall-gateway-ack-rotation.log'));
  assert.ok(result.onprem_site_workbook_guard.evidence_file.endsWith('onprem-site-workbook-guard.log'));
  assert.ok(result.production_acceptance_dossier_guard.evidence_file.endsWith('production-acceptance-dossier-guard.log'));
  assert.ok(result.production_dossier_verification_suite_proof.evidence_file.endsWith('production-dossier-verification-suite-proof.log'));
  assert.ok(result.target_packet_path_acceptance_guard.evidence_file.endsWith('target-packet-path-acceptance-guard.log'));
  assert.ok(result.vpn_ha_traffic_acceptance_guard.evidence_file.endsWith('vpn-ha-traffic-acceptance-guard.log'));
  assert.ok(result.gateway_fleet_lifecycle_acceptance_guard.evidence_file.endsWith('gateway-fleet-lifecycle-acceptance-guard.log'));
  assert.ok(result.admin_control_plane_acceptance_guard.evidence_file.endsWith('admin-control-plane-acceptance-guard.log'));
  assert.ok(result.external_access_contract_guard.evidence_file.endsWith('external-access-contract-guard.log'));
  assert.ok(result.production_identity_pki_acceptance_guard.evidence_file.endsWith('production-identity-pki-acceptance-guard.log'));
  assert.ok(result.broker_edge_mtls_crl_acceptance_guard.evidence_file.endsWith('broker-edge-mtls-crl-acceptance-guard.log'));
  assert.ok(result.windows_client_installer_enrollment_acceptance_guard.evidence_file.endsWith('windows-client-installer-enrollment-acceptance-guard.log'));
  assert.ok(result.windows_client_bypass_acceptance_guard.evidence_file.endsWith('windows-client-bypass-acceptance-guard.log'));
  assert.ok(result.windows_client_release_acceptance_guard.evidence_file.endsWith('windows-client-release-acceptance-guard.log'));
  assert.ok(result.windows_client_app_guard_dns_acceptance_guard.evidence_file.endsWith('windows-client-app-guard-dns-acceptance-guard.log'));
  assert.ok(result.windows_client_production_promotion_guard.evidence_file.endsWith('windows-client-production-promotion-guard.log'));
});

test('cross-platform local proof-pack summary verifier rejects an embedded manifest SHA mismatch', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.manifest.path = latestManifestPath;
    summary.manifest.sha256 = '0'.repeat(64);
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /local proof-pack manifest SHA-256 mismatch/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects downgraded Windows dotnet acceptance', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.windows_client_dotnet_acceptance.failed_tests = 1;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client dotnet acceptance summary retained failed tests/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened on-prem surviving capacity', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.onprem_site_workbook_guard.vpn_surviving_capacity_after_one_loss = 299;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /On-prem site workbook guard summary did not retain N\+1 300-session surviving capacity/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects gateway admission overcommit in HA render evidence', async () => {
  const summaryPath = await makeSummaryFixture(
    (summary) => {
      summary.kubernetes_ha_render.max_concurrent_authorizations_per_gateway = 101;
    },
    (manifest) => {
      manifest.kubernetes_ha_render.result.max_concurrent_authorizations_per_gateway = 101;
    },
  );

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects failing production dossier suite proof', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.production_dossier_verification_suite_proof.test_exit_code = 1;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production dossier verification-suite proof summary did not retain a passing test exit code/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects production dossier suite proof missing hardened checked files', async () => {
  const summaryPath = await makeSummaryFixture();
  const suiteProofPath = join(dirname(summaryPath), 'production-dossier-verification-suite-proof.log');
  const suiteProofEvidence = parseJsonAllowBom(await readFile(suiteProofPath, 'utf8'));
  assert.ok(suiteProofEvidence.checked_files.staticGuardEvidenceVerifier);
  delete suiteProofEvidence.checked_files.staticGuardEvidenceVerifier;
  await writeFile(suiteProofPath, `${JSON.stringify(suiteProofEvidence, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production dossier verification-suite proof did not retain the staticGuardEvidenceVerifier checked file/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects production dossier suite proof without firewall summary-verifier source lock', async () => {
  const summaryPath = await makeSummaryFixture();
  const suiteProofPath = join(dirname(summaryPath), 'production-dossier-verification-suite-proof.log');
  const suiteProofEvidence = parseJsonAllowBom(await readFile(suiteProofPath, 'utf8'));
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
  await writeFile(suiteProofPath, `${JSON.stringify(suiteProofEvidence, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production dossier verification-suite proof.*suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects production dossier suite proof without HA admission-cap summary-verifier source lock', async () => {
  const summaryPath = await makeSummaryFixture();
  const suiteProofPath = join(dirname(summaryPath), 'production-dossier-verification-suite-proof.log');
  const suiteProofEvidence = parseJsonAllowBom(await readFile(suiteProofPath, 'utf8'));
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
  await writeFile(suiteProofPath, `${JSON.stringify(suiteProofEvidence, null, 2)}\n`, 'utf8');

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production dossier verification-suite proof.*suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened production stop-condition coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.production_acceptance_dossier_guard.production_stop_conditions = 9;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production acceptance dossier guard summary did not retain all ten stop conditions/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened production product-requirement traceability', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.production_acceptance_dossier_guard.product_requirements = 7;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production acceptance dossier guard summary did not retain the eight product-requirement traceability rows/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened target packet-path concurrent-user evidence', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.target_packet_path_acceptance_guard.minimum_concurrent_users = 299;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Target packet-path acceptance guard summary did not retain 300 concurrent-user target evidence/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened VPN HA after-failure capacity', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.vpn_ha_traffic_acceptance_guard.required_sessions_after_failure = 299;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /VPN HA traffic acceptance guard summary did not retain 300 sessions after one gateway failure/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened gateway fleet failover policy coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.gateway_fleet_lifecycle_acceptance_guard.failover_policy_requirements = 6;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Gateway fleet lifecycle acceptance guard summary retained too few failover policy requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects missing commissioned admin jump-host evidence', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.admin_control_plane_acceptance_guard.commissioned_admin_jump_hosts = 0;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Admin control-plane acceptance guard summary retained no commissioned admin jump hosts/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects mismatched commissioned admin device inventory values', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.admin_control_plane_acceptance_guard.commissioned_administrator_device_ids = [
      'admin-workstation-01',
      'unauthorized-admin-pc',
    ];
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Admin control-plane acceptance guard commissioned administrator-device IDs value mismatch/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects downgraded admin control-plane check coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.admin_control_plane_acceptance_guard.checks = 36;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Admin control-plane acceptance guard summary retained too few checks/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened external direct-denial matrix coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.external_access_contract_guard.direct_denial_matrix_entries = 13;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /External access contract guard summary retained too few direct-denial matrix entries/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened production identity/PKI certificate coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.production_identity_pki_acceptance_guard.device_certificate_requirements = 13;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Production identity\/PKI acceptance guard summary retained too few device certificate requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened broker edge revocation rollover coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.broker_edge_mtls_crl_acceptance_guard.revocation_rollover_requirements = 7;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Broker edge mTLS\/CRL acceptance guard summary retained too few revocation rollover requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened Windows installer TPM enrollment coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.windows_client_installer_enrollment_acceptance_guard.tpm_enrollment_requirements = 7;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client installer\/enrollment guard summary retained too few TPM enrollment requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened Windows WFP bypass coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.windows_client_bypass_acceptance_guard.wfp_network_bypass_requirements = 11;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client bypass guard summary retained too few WFP\/network bypass requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened Windows release no-PFX identity coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.windows_client_release_acceptance_guard.identity_certificate_acceptance_requirements = 7;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client release guard summary retained too few identity\/certificate requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened Windows protected-DNS coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.windows_client_app_guard_dns_acceptance_guard.protected_dns_transition_requirements = 7;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client app-guard\/DNS guard summary retained too few protected DNS transition requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened Windows production no-bypass promotion coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.windows_client_production_promotion_guard.wfp_dns_no_bypass_requirements = 7;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client production promotion guard summary retained too few WFP\/DNS\/no-bypass requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects Windows production promotion evidence without tunnel-coordinator WFP startup gate', async () => {
  const summaryPath = await makeSummaryFixture();
  const evidencePath = join(dirname(summaryPath), 'windows-client-production-promotion-guard.log');
  const evidence = parseJsonAllowBom(await readFile(evidencePath, 'utf8'));
  const requiredCheckName =
    'tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup and refuses inactive or wrong-generation protection health';
  const checkIndex = evidence.checks.findIndex((check) => check.name === requiredCheckName);
  assert.notEqual(checkIndex, -1);
  evidence.checks[checkIndex] = {
    name: 'tunnel coordinator applies WFP before tunnel startup',
    passed: true,
  };
  await writeFile(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Windows client production promotion guard[\s\S]*tunnel coordinator verifies the applied\s+fail-closed WFP inventory/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened gateway production freshness', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.gateway_production_config_guard.rejected_checks = 12;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Gateway production config guard summary retained too few rejection checks/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects gateway production evidence without durable queue recovery checks', async () => {
  const summaryPath = await makeSummaryFixture();
  const evidencePath = join(dirname(summaryPath), 'gateway-production-config-guard.log');
  const evidence = parseJsonAllowBom(await readFile(evidencePath, 'utf8'));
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
  await writeFile(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`);

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Gateway production config guard[\s\S]*gateway durable state write queue recovers after a failed persistence attempt/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened firewall production config', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.firewall_production_config_guard.rejected_checks = 8;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Firewall production config guard summary retained too few rejection checks/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects firewall production evidence without mandatory source checks', async () => {
  for (const { requiredCheckName, renamedCheckName, expectedError } of [
    {
      requiredCheckName: 'firewall acknowledgement publisher queue recovers after failed publication',
      renamedCheckName: 'renamed firewall acknowledgement publisher queue recovery check',
      expectedError: /Firewall production config guard[\s\S]*firewall acknowledgement publisher queue recovers after failed publication/u,
    },
    {
      requiredCheckName: 'firewall reserved state rejects unbound retained policy material before acknowledgement',
      renamedCheckName: 'renamed firewall reserved-state policy binding source check',
      expectedError: /Firewall production config guard[\s\S]*firewall reserved state rejects unbound retained policy material before acknowledgement/u,
    },
  ]) {
    const summaryPath = await makeSummaryFixture();
    const evidencePath = join(dirname(summaryPath), 'firewall-production-config-guard.log');
    const evidence = parseJsonAllowBom(await readFile(evidencePath, 'utf8'));
    const checkIndex = evidence.source_checks.findIndex((check) => check.name === requiredCheckName);
    assert.notEqual(checkIndex, -1);
    evidence.source_checks[checkIndex] = {
      ...evidence.source_checks[checkIndex],
      name: renamedCheckName,
    };
    await writeFile(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`);

    await assert.rejects(
      execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
        cwd: dirname(scriptPath),
        maxBuffer: 1024 * 1024,
      }),
      expectedError,
    );
  }
});

test('cross-platform local proof-pack summary verifier rejects weakened Linux dataplane no-bypass coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.linux_dataplane_commissioning_guard.ha_no_bypass_evidence_requirements = 8;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Linux dataplane commissioning guard summary retained too few HA\/no-bypass requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects Kubernetes dataplane production acceptance drift', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.kubernetes_dataplane_acceptance_guard.production_kubernetes_managed_dataplane = 'accepted';
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], {
      cwd: dirname(scriptPath),
      maxBuffer: 1024 * 1024,
    }),
    /Kubernetes dataplane acceptance guard summary did not retain production rejection/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened policy materialization tuple coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.server_gateway_policy_materialization.expected_tuple_count = 299;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Server gateway policy materialization summary retained too few expected firewall tuples/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened gateway revocation session coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.gateway_revocation_latency.target_sessions = 299;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Gateway revocation latency summary retained too few target sessions/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened firewall tuple removal threshold', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.firewall_tuple_removal.threshold_ms = 6000;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Firewall tuple removal summary retained too-loose threshold/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened revoke stale replay protection', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.revoke_to_firewall_policy.stale_policy_replay_code = 'VALIDATION_ERROR';
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Revoke-to-firewall policy summary did not retain stale replay rejection/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened gateway ACK fail-closed admission', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.gateway_ack_rotation.fail_closed_runtime_admission_status = 'allowed';
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Gateway ACK rotation summary did not retain fail-closed admission denial/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened firewall ACK retired-key protection', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.firewall_gateway_ack_rotation.retired_old_key_status = 'applied';
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Firewall\/gateway ACK rotation summary did not retain retired old-key rejection/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened kubeadm gateway worker HA coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.kubeadm_ha_bootstrap_guard.gateway_workers = 3;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Kubeadm HA bootstrap guard summary retained too few gateway\/firewall workers/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened on-prem dependency prerequisites', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.onprem_dependencies_commissioning_guard.site_prerequisites = 7;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /On-prem dependencies guard summary retained too few site prerequisites/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened external HA Kubernetes network coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.external_ha_services_acceptance_guard.kubernetes_network_requirements = 7;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /External HA services guard summary retained too few Kubernetes\/network requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened operations backup coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.operations_resilience_acceptance_guard.backup_restore_requirements = 7;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Operations resilience guard summary retained too few backup\/restore requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened entropy rekey coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.entropy_key_rotation_acceptance_guard.rotation_rekey_requirements = 9;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Entropy\/key-rotation guard summary retained too few rotation\/rekey requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened security key-ceremony coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.security_assurance_acceptance_guard.key_ceremony_secret_requirements = 6;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Security assurance guard summary retained too few key-ceremony\/secret requirements/u,
  );
});

test('cross-platform local proof-pack summary verifier rejects weakened offline supply-chain integrity coverage', async () => {
  const summaryPath = await makeSummaryFixture((summary) => {
    summary.offline_supply_chain_acceptance_guard.signature_sbom_provenance_requirements = 9;
  });

  await assert.rejects(
    execFileAsync(process.execPath, [scriptPath, '--summary', summaryPath], { cwd: dirname(scriptPath), maxBuffer: 1024 * 1024 }),
    /Offline supply-chain guard summary retained too few signature\/SBOM\/provenance requirements/u,
  );
});
