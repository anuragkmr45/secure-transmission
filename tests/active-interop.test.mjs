import assert from 'node:assert/strict';
import test from 'node:test';
import { verifyErpPolicy } from './erp-enforcement.mjs';
import { buildApp } from '../platform/vpn/server/src/app.ts';
import { externalApplicationRuntimeReadiness } from '../platform/vpn/server/src/domain/external-application-runtime.ts';
import { PostgresIntegrationAdapterRepository } from '../platform/vpn/server/src/domain/integration-durable-worker.ts';
import { domain, id, managerFixture, now, nowMs, readDns, readShield, rowsForErp, shieldFixture } from './erp-providers.mjs';

const requirements = { requireHexShield: true, requireHexDns: true, maximumSnapshotAgeSeconds: 120 };

async function applyOver(previous, { updatedAt, ...snapshot }) {
  const client = {
    async query(sql) {
      if (sql.includes('FROM integration_fences')) return { rowCount: 1 };
      if (sql.includes('FROM integration_source_status')) return { rows: [{
        source: previous.source, high_water_generation: previous.sourceGeneration, updated_at: now,
        last_event_at: null, last_snapshot_at: now, dead_letter_count: 0,
      }] };
      if (sql.includes('FROM integration_snapshots')) return { rows: [{
        source_generation: previous.sourceGeneration, payload_digest_sha256: previous.payloadDigestSha256,
        schema_version: previous.schemaVersion, projection_scope: previous.projectionScope ?? null, observed_at: now,
      }] };
      if (/^(BEGIN|ROLLBACK|SELECT pg_advisory_xact_lock)/.test(sql)) return { rows: [] };
      throw new Error('Unexpected write while refusing conflicting or stale evidence');
    },
    release() {},
  };
  const repo = new PostgresIntegrationAdapterRepository({ pool: { connect: async () => client } });
  return repo.applySnapshotWithFence({ source: snapshot.source, workerId: 'worker-test', leaseToken: 'lease-test', nowMs, snapshot });
}

test('ERP: signed provider evidence through VPN polling, runtime and assertion routes', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: nowMs });
  const { dependencies, issue, protectedApplication } =
    await import('../platform/vpn/server/test/tunnel-harness.ts');
  const erp = { ...protectedApplication, name: 'ERP', fqdn: domain, tls_mode: 'mtls', certificate_profile: 'gateway-server',
    version: 17, approved_deployment_generation: 1, deployment_high_water: 1,
    deployment_change_id: '44444444-4444-4444-8444-444444444444' };
  assert.equal(erp.id, id);
  const dns = managerFixture();
  const shield = shieldFixture();
  const hexdns = await readDns(dns, 'active');
  const hexshield = await readShield(shield);

  async function decide(pair, expected, scenario) {
    const result = externalApplicationRuntimeReadiness(erp, requirements, pair, nowMs);
    assert.equal(result.code, expected);
    const deps = dependencies();
    deps.config.externalApplicationRuntime = requirements;
    deps.store.getApplication = async key => key === id ? erp : null;
    const material = deps.store.getGatewayPolicyMaterial.bind(deps.store);
    deps.store.getGatewayPolicyMaterial = async gateway => ({ ...await material(gateway), applications: [erp] });
    deps.store.getIntegrationSnapshot = async source => pair[source];
    const app = await buildApp(deps);
    let trace;
    try {
      if (expected === 'EXTERNAL_RUNTIME_READY') {
        trace = await verifyErpPolicy(app, deps, erp);
      } else {
        const response = await issue(app);
        assert.equal(response.statusCode, 503);
        assert.equal(response.json().error.code, 'APPLICATION_EXTERNAL_RUNTIME_NOT_READY');
        trace = { issued: response.statusCode, denial: response.json().error.code };
      }
    } finally {
      await app.close();
    }
    if (process.env.ST_ERP_TRACE === '1' && scenario) {
      t.diagnostic(JSON.stringify({
        source: 'synthetic-erp', kernel: 'simulated', scenario, decision: result.code,
        dnsGeneration: pair.hexdns?.sourceGeneration, shieldGeneration: pair.hexshield?.sourceGeneration,
        ...trace,
      }));
    }
    return result;
  }

  await t.test('active application can issue, redeem, reconcile and verify signed ACK; DNS bounds the grant', async () => {
    const result = await decide({ hexshield, hexdns }, 'EXTERNAL_RUNTIME_READY', 'active');
    assert.equal(result.revalidationDeadlineMs, nowMs + 118000);
  });
  await t.test('schema-v1 signed record generation advances for each new observation', async () => {
    let previous = await readDns(dns, 'pending');
    for (const name of ['expired', 'serialMismatch', 'contradictory', 'drift', 'active', 'recovered']) {
      const current = await readDns(dns, name);
      assert.ok(current.sourceGeneration > previous.sourceGeneration, name);
      previous = current;
    }
    await decide({ hexshield, hexdns: previous }, 'EXTERNAL_RUNTIME_READY', 'recovered');
  });
  for (const name of ['pending', 'expired', 'serialMismatch', 'contradictory', 'drift']) {
    await t.test('DNS: ' + name, async () => {
      await decide({ hexshield, hexdns: await readDns(dns, name) },
        name === 'expired' ? 'HEXDNS_OBSERVATION_STALE' : 'HEXDNS_APPLICATION_RECORD_NOT_LIVE', name);
    });
  }
  for (const [name, state] of [['removalPending', 'removal_pending'], ['removed', 'authoritatively_removed']]) {
    await t.test('DNS withdrawal: ' + state + ' is retained and blocks admission', async () => {
      const snapshot = await readDns(dns, name);
      assert.equal(snapshot.data.records[0].state, state);
      await decide({ hexshield, hexdns: snapshot }, 'HEXDNS_APPLICATION_RECORD_NOT_LIVE', state);
    });
  }
  await t.test('missing DNS evidence', () => decide({ hexshield, hexdns: null }, 'HEXDNS_SNAPSHOT_MISSING'));
  await t.test('stale probe cannot be refreshed by polling', async () => {
    const rows = rowsForErp();
    rows.application_activation_events.find(e => e.event_type === 'independent_probe').created_at = '2026-08-09T11:57:00Z';
    await decide({ hexdns, hexshield: await readShield(shield, rows) }, 'HEXSHIELD_ACTIVATION_EVIDENCE_INCOMPLETE');
  });
  for (const type of ['gateway_certificate_sds_ack', 'application_activation']) {
    await t.test('no fallback for missing ' + type, async () => {
      const rows = rowsForErp();
      rows.application_activation_events = rows.application_activation_events.filter(e => e.event_type !== type);
      await decide({ hexdns, hexshield: await readShield(shield, rows) }, 'HEXSHIELD_APPLICATION_NOT_ACTIVE');
    });
  }
  for (const plane of ['xds', 'sds']) {
    await t.test(plane + ' NACK overrides historical ACK', async () => {
      const rows = rowsForErp();
      const row = rows.xds_sds_resource_state.find(r => r.plane === plane);
      row.nack_version = row.desired_version;
      row.nack_code = 'INVALID_ARGUMENT';
      await decide({ hexdns, hexshield: await readShield(shield, rows) }, 'HEXSHIELD_APPLICATION_NOT_ACTIVE', plane + '-nack');
    });
  }
  for (const [name, mutate] of [
    ['wrong gateway node', rows => { rows.xds_sds_resource_state[1].node_id = 'gateway-b'; }],
    ['wrong certificate leaf', rows => { rows.certificate_versions[0].fingerprint = 'cc'.repeat(32); }],
    ['wrong resource version', rows => { rows.xds_sds_resource_state[2].ack_version = 'other'; }],
    ['prior activation', rows => { rows.application_activation_events.find(e => e.event_type === 'application_activation').generation = 2; }],
    ['wrong SDS certificate', rows => { rows.application_activation_events.find(e => e.event_type === 'gateway_certificate_sds_ack').evidence.certificate_id = 'other'; }],
  ]) {
    await t.test(name + ' is not active', async () => {
      const rows = rowsForErp();
      mutate(rows);
      await decide({ hexdns, hexshield: await readShield(shield, rows) }, 'HEXSHIELD_APPLICATION_NOT_ACTIVE');
    });
  }
  await t.test('row order cannot change the digest', async () => {
    const rows = rowsForErp();
    rows.application_activation_events.reverse();
    rows.xds_sds_resource_state.reverse();
    assert.equal((await readShield(shield, rows)).payloadDigestSha256, hexshield.payloadDigestSha256);
  });
  await t.test('commissioning rejects unrelated keys and scopes', async () => {
    await assert.rejects(readShield(shield, undefined, { signingPublicKeys: { [shield.keyId]: dns.publicKey } }),
      { code: 'INTEGRATION_POLL_SIGNATURE_INVALID' });
    await assert.rejects(readShield(shield, undefined, { expectedProjectionScopeSha256: '0'.repeat(64) }),
      { code: 'INTEGRATION_POLL_PROJECTION_SCOPE_MISMATCH' });
  });
  await t.test('durable fence refuses rollback and same-generation change', async () => {
    const rows = rowsForErp();
    rows.applications[0].last_probe_status = 'FAIL';
    await assert.rejects(applyOver(hexshield, await readShield(shield, rows)), { code: 'INTEGRATION_GENERATION_CONFLICT' });
    rows.secure_transmission_provider_state[0].source_generation--;
    await assert.rejects(applyOver(hexshield, await readShield(shield, rows)), { code: 'INTEGRATION_STALE_GENERATION' });
  });
  await t.test('same ID cannot be live and retired', async () => {
    const rows = rowsForErp();
    rows.secure_transmission_application_tombstones.push({
      application_id: id, application_generation: 1, fqdn: domain, record_type: 'A', expected_values: ['10.80.0.20'],
      expected_ttl: 60, hexdns_change_id: 'removal-1', hexdns_source_generation: 15,
      removed_observed_at: now, retired_at: now, evidence_reference: 'absence-1', correlation_id: 'retire-1',
    });
    await assert.rejects(readShield(shield, rows), { code: 'INTEGRATION_POLL_HTTP_STATUS' });
  });
});
