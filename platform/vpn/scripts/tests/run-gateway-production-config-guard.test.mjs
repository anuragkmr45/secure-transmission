import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-gateway-production-config-guard.mjs', import.meta.url));
const configExamplePath = fileURLToPath(new URL('../../gateway-agent/config.example.json', import.meta.url));

test('gateway production config guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-prod-guard-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          GATEWAY_PRODUCTION_CONFIG_GUARD_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.gateway-production-config-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.mode, 'self-contained-fixtures');
    assert.equal(evidence.accepted.gateway_id, 'vpn-gw-01');
    assert.equal(evidence.accepted.broker_base_url_host, 'broker.secure-transmission.internal');
    assert.equal(evidence.accepted.broker_server_name, 'broker.secure-transmission.internal');
    assert.equal(evidence.accepted.policy_poll_interval_ms, 3000);
    assert.equal(evidence.accepted.firewall_ack_signature_algorithm, 'SignedEnvelopeV2');
    assert.equal(evidence.accepted.firewall_ack_signed_envelope_v2_mode, 'ga');
    assert.deepEqual(
      evidence.accepted.firewall_ack_accepted_ml_dsa65_key_ids,
      ['vpn-gw-01-firewall-ack-ml-dsa65-2026-a'],
    );
    assert.equal(evidence.accepted.firewall_ack_minimum_generation_exclusive, 0);
    assert.equal(evidence.accepted.firewall_ack_maximum_staleness_ms, 5000);
    assert.equal(evidence.accepted.runtime_heartbeat_interval_ms, 5000);
    assert.equal(evidence.accepted.runtime_heartbeat_maximum_lease_ms, 20_000);
    assert.equal(evidence.accepted.runtime_heartbeat_maximum_sessions, 100);
    assert.equal(evidence.accepted.max_concurrent_authorizations, 100);
    assert.equal(evidence.accepted.revocation_poll_interval_ms, 3000);
    assert.equal(evidence.accepted.revocation_max_staleness_ms, 30_000);
    assert.deepEqual(
      evidence.rejected.map((item) => item.actual_code),
      [
        'FIREWALL_ACKNOWLEDGEMENT_REQUIRED',
        'RUNTIME_HEARTBEAT_REQUIRED',
        'POLICY_POLL_TOO_SLOW',
        'FIREWALL_ACK_STALENESS_TOO_LOOSE',
        'FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED',
        'FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED',
        'INVALID_CONFIG',
        'RUNTIME_HEARTBEAT_TOO_SLOW',
        'REVOCATION_FRESHNESS_TOO_LOOSE',
        'GATEWAY_ADMISSION_OVERCOMMITTED',
        'ACK_KEYRING_REUSES_BROKER_SECRET_PATH',
        'BROKER_SERVER_NAME_MISMATCH',
        'PRODUCTION_CONFIG_KEYS_MISMATCH',
      ],
    );
    assert.ok(evidence.rejected.every((item) => item.passed));
    assert.ok(evidence.source_checks.every((item) => item.passed));
    assert.equal(evidence.source_checks.length, 17);
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway state regression rejects off-pool and replayed local session bindings before runtime trust',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway durable state write queue recovers after a failed persistence attempt',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway strongSwan control terminates IKE SAs through swanctl without a shell',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway service-token emergency revocation terminates active sessions immediately',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway runtime capacity state is database-enforced as internally consistent',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway runtime numeric state is database-bounded to JavaScript safe integers',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway runtime heartbeat request is locally validated before broker publication',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway runtime admission reserves in-flight authorizations against maximum session capacity',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway configuration caps concurrent authorizations at runtime maximum sessions',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway broker URL and TLS server name are bound to one canonical host',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway service-token revocation withdraws runtime readiness immediately',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway assertion admission requires current runtime service-token binding',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway assertion redemption requires runtime token-bound readiness',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'gateway session heartbeat renewal requires current runtime lease and firewall generation',
      ),
    );
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('gateway production config guard source locks production-only invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /FIREWALL_ACKNOWLEDGEMENT_REQUIRED/u);
  assert.match(source, /FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED/u);
  assert.match(source, /FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED/u);
  assert.match(source, /firewall_ack_signature_algorithm/u);
  assert.match(source, /firewall_ack_signed_envelope_v2_mode/u);
  assert.match(source, /RUNTIME_HEARTBEAT_REQUIRED/u);
  assert.match(source, /POLICY_POLL_TOO_SLOW/u);
  assert.match(source, /FIREWALL_ACK_STALENESS_TOO_LOOSE/u);
  assert.match(source, /REVOCATION_FRESHNESS_TOO_LOOSE/u);
  assert.match(source, /ACK_KEYRING_REUSES_BROKER_SECRET_PATH/u);
  assert.match(source, /BROKER_SERVER_NAME_MISMATCH/u);
  assert.match(source, /broker URL host and TLS server name are split/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /PRODUCTION_CONFIG_KEYS_MISMATCH/u);
  assert.match(source, /assumeHealthyLocalFirewall/u);
  assert.match(source, /gatewayRuntimeSourceChecks/u);
  assert.match(source, /gateway state regression rejects off-pool and replayed local session bindings before runtime trust/u);
  assert.match(source, /gateway durable state write queue recovers after a failed persistence attempt/u);
  assert.match(source, /gateway strongSwan control terminates IKE SAs through swanctl without a shell/u);
  assert.match(source, /gateway service-token emergency revocation terminates active sessions immediately/u);
  assert.match(source, /gateway runtime capacity state is database-enforced as internally consistent/u);
  assert.match(source, /gateway_runtime_states_capacity_consistency_check/u);
  assert.match(source, /gateway runtime numeric state is database-bounded to JavaScript safe integers/u);
  assert.match(source, /gateway_runtime_states_policy_generation_safe_integer_check/u);
  assert.match(source, /gateway runtime heartbeat request is locally validated before broker publication/u);
  assert.match(source, /validateGatewayHeartbeatInput/u);
  assert.match(source, /INVALID_GATEWAY_RUNTIME_HEARTBEAT_INPUT/u);
  assert.match(source, /GATEWAY_ADMISSION_OVERCOMMITTED/u);
  assert.match(source, /gateway runtime admission reserves in-flight authorizations against maximum session capacity/u);
  assert.match(source, /reservedSessionCapacity/u);
  assert.match(source, /gateway configuration caps concurrent authorizations at runtime maximum sessions/u);
  assert.match(source, /concurrent authorization limit must not exceed runtime session capacity/u);
  assert.match(source, /gateway broker URL and TLS server name are bound to one canonical host/u);
  assert.match(source, /broker\.baseUrl host and broker\.serverName must be the same canonical host/u);
  assert.match(source, /gateway service-token revocation withdraws runtime readiness immediately/u);
  assert.match(source, /gateway assertion admission requires current runtime service-token binding/u);
  assert.match(source, /gateway assertion redemption requires runtime token-bound readiness/u);
  assert.match(source, /gateway session heartbeat renewal requires current runtime lease and firewall generation/u);
  assert.match(source, /terminate_tunnel_sessions_for_gateway_token/u);
  assert.match(source, /gateway_credential_revoked/u);
  assert.match(source, /postgres-redemption-revocation\.test\.ts/u);
  assert.match(source, /gateway_runtime_states/u);
  assert.match(source, /reported_state='unavailable'/u);
  assert.match(source, /postgres-gateway-runtime\.test\.ts/u);
  assert.match(source, /tunnel-routes\.test\.ts/u);
  assert.match(source, /runtime_token\.revoked_at IS NULL/u);
  assert.match(source, /gateway_runtime\\\.service_token_id=\\\$4/u);
  assert.match(source, /gateway_runtime\\\.service_token_id=\\\$3/u);
  assert.match(source, /heartbeat_security_state_rejected/u);
  assert.match(source, /runtime_token_misbound_redeem/u);
  assert.match(source, /secure-transmission\.gateway-production-config-guard-result\.v1/u);
});

test('gateway production config guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-prod-shortcut-'));
  const configFile = join(directory, 'gateway-shortcut.json');
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const bad = JSON.parse(await readFile(configExamplePath, 'utf8'));
    bad.allowDirectBackendRoutes = true;
    bad.broker.acceptInvalidCertificate = true;
    bad.pool.allowOverlappingProtectedSubnet = true;
    bad.policyDelivery.acknowledgement.skipApplyAckValidation = true;
    bad.runtimeHeartbeat.assumeHealthyLocalFirewall = true;
    await writeFile(configFile, `${JSON.stringify(bad, null, 2)}\n`, 'utf8');

    await assert.rejects(
      execFileAsync(
        process.execPath,
        [scriptPath],
        {
          env: {
            ...process.env,
            GATEWAY_PRODUCTION_CONFIG_FILE: configFile,
            GATEWAY_PRODUCTION_CONFIG_GUARD_EVIDENCE_FILE: evidenceFile,
          },
        },
      ),
      (error) => {
        assert.match(error.stderr, /PRODUCTION_CONFIG_KEYS_MISMATCH/u);
        assert.match(error.stderr, /top-level config|broker|pool|policyDelivery\.acknowledgement|runtimeHeartbeat/u);
        return true;
      },
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});
