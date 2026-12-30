import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { readDocumentationChapter } from '../lib/documentation.mjs';
import {
  AcceptanceError,
  evaluateProbeResult,
  parseArguments,
  runOfflineContract,
  runLiveAcceptance,
  validateLiveConfig,
} from '../demo/run-lan-mvp-acceptance.mjs';

const applicationId = '55555555-5555-4555-8555-555555555555';
const exactTuple = {
  source_ip: '10.82.0.10',
  destination_ip: '10.80.0.10',
  protocol: 'tcp',
  destination_port: 9443,
};

function probe(expect, request = {}) {
  return {
    request: { url: 'https://demo.test/api/v1/check', ...request },
    expect,
  };
}

function liveConfig() {
  const catalogAllowed = probe({ status_in: [200], catalog_exact_application_ids: [applicationId] });
  const catalogDenied = probe({ status_in: [200], catalog_excludes_application_ids: [applicationId] });
  const accessAllowed = probe({ status_in: [200] });
  const accessDenied = probe({ status_in: [401, 403] });
  const tuplePresent = probe({ status_in: [200], tuple_state: 'present' });
  const tupleAbsent = probe({ status_in: [200], tuple_state: 'absent' });
  const trigger = probe({ status_in: [200, 204] }, { method: 'POST' });
  const userADeviceACatalog = probe(
    { status_in: [200], catalog_exact_application_ids: [applicationId] },
    { pfx_file: 'device-a.pfx', pfx_password_file: 'device-a.password', cookie_file: 'user-a-device-a.cookie' },
  );
  const userBDeviceACatalog = probe(
    { status_in: [200], catalog_excludes_application_ids: [applicationId] },
    { pfx_file: 'device-a.pfx', pfx_password_file: 'device-a.password', cookie_file: 'user-b-device-a.cookie' },
  );
  const userADeviceBCatalog = probe(
    { status_in: [200], catalog_excludes_application_ids: [applicationId] },
    { pfx_file: 'device-b.pfx', pfx_password_file: 'device-b.password', cookie_file: 'user-a-device-b.cookie' },
  );
  return {
    kind: 'secure-transmission.lan-mvp-live-input.v1',
    application_id: applicationId,
    threshold_ms: 5_000,
    data_plane: {
      ike_exact_tuple_enforcement: 'wired',
      tuple: exactTuple,
    },
    baseline: {
      user_a_device_a_catalog: userADeviceACatalog,
      user_a_device_a_open: accessAllowed,
      user_b_device_a_catalog: userBDeviceACatalog,
      user_b_device_a_open: accessDenied,
      user_a_device_b_catalog: userADeviceBCatalog,
      user_a_device_b_open: accessDenied,
      direct_lan: probe({ network_error_codes: ['ECONNREFUSED', 'ETIMEDOUT'] }, { url: 'https://192.168.0.8:8444/' }),
      direct_backend: probe({ network_error_codes: ['ECONNREFUSED', 'ETIMEDOUT'] }, { url: 'https://10.81.0.20:9444/' }),
    },
    device_b_assignment_cycle: {
      before: [catalogDenied, accessDenied],
      grant: trigger,
      after_grant: [catalogAllowed, accessAllowed, tuplePresent],
      remove: trigger,
      after_remove: [catalogDenied, accessDenied, tupleAbsent],
    },
    revocation_scenarios: [
      ['user_disable', trigger],
      ['device_quarantine', trigger],
      ['certificate_revocation', trigger],
      ['signout', probe({
        status_in: [200],
        json_equals: { '/signed_out': true, '/portal_uri': '/access/?prompt=login' },
      }, { method: 'POST' })],
    ].map(([name, scenarioTrigger]) => ({
      name,
      before: [accessAllowed, tuplePresent],
      trigger: scenarioTrigger,
      after: [accessDenied, tupleAbsent],
    })),
  };
}

test('live configuration requires the complete two-user/two-device and revocation contract', () => {
  const value = validateLiveConfig(liveConfig());
  assert.equal(value.threshold_ms, 5_000);
  assert.deepEqual(value.data_plane.tuple, exactTuple);
  assert.deepEqual(value.revocation_scenarios.map((scenario) => scenario.name), [
    'user_disable',
    'device_quarantine',
    'certificate_revocation',
    'signout',
  ]);
});

test('live mode fails closed when the integrated IKE tuple path is unwired', () => {
  const value = liveConfig();
  value.data_plane.ike_exact_tuple_enforcement = 'unwired';
  assert.throws(
    () => validateLiveConfig(value),
    (error) => error instanceof AcceptanceError && error.code === 'IKE_DATA_PLANE_UNWIRED',
  );
});

test('live execution cannot be enabled by changing only the input declaration', async () => {
  await assert.rejects(
    runLiveAcceptance(liveConfig(), process.cwd(), {
      xfrmHostPreflight: async () => false,
    }),
    (error) => error instanceof AcceptanceError
      && error.code === 'IKE_TOPOLOGY_UNCOMMISSIONED'
      && /xfrm_host_preflight_passed/u.test(error.message),
  );
});

test('live mode rejects missing tuple-removal evidence and inline secrets', () => {
  const noTupleRemoval = liveConfig();
  noTupleRemoval.revocation_scenarios[0].after = [probe({ status_in: [403] })];
  assert.throws(
    () => validateLiveConfig(noTupleRemoval),
    (error) => error instanceof AcceptanceError && error.code === 'PROBE_COVERAGE_INCOMPLETE',
  );

  const inlineSecret = liveConfig();
  inlineSecret.baseline.user_a_device_a_catalog.request.headers = { Authorization: 'Bearer secret' };
  assert.throws(
    () => validateLiveConfig(inlineSecret),
    (error) => error instanceof AcceptanceError && error.code === 'INLINE_SECRET_REJECTED',
  );
});

test('probe evaluation verifies exact catalog and exact policy tuple semantics', () => {
  const catalogFailures = evaluateProbeResult({
    kind: 'http',
    status: 200,
    json: { items: [{ applicationId }] },
  }, {
    status_in: [200],
    catalog_exact_application_ids: [applicationId],
  }, exactTuple);
  assert.deepEqual(catalogFailures, []);

  const tupleFailures = evaluateProbeResult({
    kind: 'http',
    status: 200,
    json: { tuples: [{
      sourceIp: exactTuple.source_ip,
      destinationIp: exactTuple.destination_ip,
      protocol: 'tcp',
      destinationPort: exactTuple.destination_port,
    }] },
  }, {
    status_in: [200],
    tuple_state: 'absent',
  }, exactTuple);
  assert.match(tupleFailures.join(' '), /still present/u);

  const structuredNetworkFailure = evaluateProbeResult({
    kind: 'network_error',
    code: 'ETIMEDOUT',
  }, {
    network_error_codes: ['ETIMEDOUT'],
    tuple_state: 'absent',
  }, exactTuple);
  assert.match(structuredNetworkFailure.join(' '), /cannot satisfy a structured response expectation/u);
});

test('live CLI requires explicit state-change confirmation', () => {
  assert.throws(
    () => parseArguments(['--mode', 'live', '--config', 'input.json']),
    (error) => error instanceof AcceptanceError && error.code === 'STATE_CHANGE_CONFIRMATION_REQUIRED',
  );
  assert.equal(
    parseArguments(['--mode', 'live', '--config', 'input.json', '--confirm-state-changes']).confirmStateChanges,
    true,
  );
});

test('checked-in live template is fail-closed and the package/runbook expose the command', async () => {
  const template = JSON.parse(await readFile(new URL('../demo/lan-mvp-live-input.example.json', import.meta.url), 'utf8'));
  assert.equal(template.data_plane.ike_exact_tuple_enforcement, 'unwired');
  template.data_plane.ike_exact_tuple_enforcement = 'wired';
  assert.equal(validateLiveConfig(template).application_id, applicationId);

  const packageJson = JSON.parse(await readFile(new URL('../../server/package.json', import.meta.url), 'utf8'));
  assert.equal(packageJson.scripts['acceptance:lan-mvp'], 'node ../scripts/demo/run-lan-mvp-acceptance.mjs --mode contract');
  const runbook = await readDocumentationChapter('DEMO', 'ref-demo-windows-lan-demo');
  assert.match(runbook, /Automated two-user\/two-device MVP acceptance/u);
  assert.match(runbook, /must not be\s+reported as an integrated live tuple-enforcement pass/u);
});

test('offline acceptance executes real route and component contracts without live claims', async () => {
  const result = await runOfflineContract();
  assert.equal(result.result, 'pass');
  assert.equal(result.mode, 'contract');
  assert.equal(result.checks.access_matrix.result, 'pass');
  assert.equal(result.checks.gateway_revocation.component_evidence.result, 'pass');
  assert.equal(result.checks.firewall_tuple_removal.component_evidence.result, 'pass');
  assert.equal(result.checks.signed_revoke_to_firewall_handoff.component_evidence.result, 'pass');
  assert.equal(result.checks.fail_closed_topology.result, 'pass');
  assert.deepEqual(result.checks.fail_closed_topology.integrated_readiness, {
    gateway_agent_service_wired: true,
    firewall_reconciler_service_wired: true,
    windows_assertion_delivery_wired: true,
    gateway_mtls_admission_ingress_wired: true,
    xfrm_interface_packet_path_wired: true,
    commissioned_vip_route_wired: true,
    xfrm_host_preflight_passed: false,
  });
  assert.deepEqual(result.checks.fail_closed_topology.integrated_blockers, [
    'xfrm_host_preflight_passed',
  ]);
  assert.equal(result.checks.fail_closed_topology.integrated_ike_tuple_path_claimed, false);
  assert.ok(result.contract_assertions.includes('user_b_device_a_catalog_and_binding_denied'));
  assert.equal(result.live_claims.integrated_ike_tuple_enforcement, false);
  assert.match(result.proof_boundary, /does not execute the host XFRM preflight/u);
});
