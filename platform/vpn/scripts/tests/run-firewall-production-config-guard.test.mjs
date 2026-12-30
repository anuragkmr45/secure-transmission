import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-firewall-production-config-guard.mjs', import.meta.url));

test('firewall production config guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-firewall-prod-guard-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          FIREWALL_PRODUCTION_CONFIG_GUARD_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.firewall-production-config-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.mode, 'self-contained-fixtures');
    assert.equal(evidence.accepted.gateway_id, 'vpn-gw-01');
    assert.equal(evidence.accepted.watchdog_interval_ms, 1000);
    assert.equal(evidence.accepted.minimum_policy_epoch, 1);
    assert.equal(evidence.accepted.allow_ipv6_tuples, false);
    assert.equal(evidence.accepted.acknowledgement_signature_algorithm, 'SignedEnvelopeV2');
    assert.equal(evidence.accepted.acknowledgement_key_id, 'vpn-gw-01-firewall-ack-2026-a');
    assert.equal(
      evidence.accepted.acknowledgement_ml_dsa65_key_id,
      'vpn-gw-01-firewall-ack-ml-dsa65-2026-a',
    );
    assert.equal(evidence.accepted.acknowledgement_previous_generation, null);
    assert.equal(evidence.accepted.policy_key_count, 1);
    assert.deepEqual(
      evidence.rejected.map((item) => item.actual_code),
      [
        'ACKNOWLEDGEMENT_REQUIRED',
        'ACK_KEY_ID_OVERLAPS_POLICY_KEYRING',
        'ACK_SIGNED_ENVELOPE_V2_REQUIRED',
        'VALIDATION_ERROR',
        'ACK_PRIVATE_KEY_PATH_REUSED',
        'WATCHDOG_TOO_SLOW',
        'POLICY_EPOCH_FLOOR_REQUIRED',
        'IPV6_TUPLES_NOT_COMMISSIONED',
        'PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH',
      ],
    );
    assert.ok(evidence.rejected.every((item) => item.passed));
    assert.ok(evidence.source_checks.every((item) => item.passed));
    assert.equal(evidence.source_checks.length, 7);
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'firewall lock regression rejects malformed live-PID locks before trusting ownership',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'firewall acknowledgement publisher queue recovers after failed publication',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'firewall conntrack cleanup drops re-authorized tuples from stale retry state',
      ),
    );
    assert.ok(
      evidence.source_checks.some((item) =>
        item.name === 'firewall reserved state rejects unbound retained policy material before acknowledgement',
      ),
    );
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('firewall production config guard source locks the production-only invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /ACKNOWLEDGEMENT_REQUIRED/u);
  assert.match(source, /ACK_SIGNED_ENVELOPE_V2_REQUIRED/u);
  assert.match(source, /acknowledgement_signature_algorithm/u);
  assert.match(source, /acknowledgement_ml_dsa65_key_id/u);
  assert.match(source, /WATCHDOG_TOO_SLOW/u);
  assert.match(source, /POLICY_EPOCH_FLOOR_REQUIRED/u);
  assert.match(source, /minimum_policy_epoch/u);
  assert.match(source, /IPV6_TUPLES_NOT_COMMISSIONED/u);
  assert.match(source, /allow_ipv6_tuples/u);
  assert.match(source, /ACK_KEY_ID_OVERLAPS_POLICY_KEYRING/u);
  assert.match(source, /ACK_PRIVATE_KEY_PATH_REUSED/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH/u);
  assert.match(source, /skipSignatureVerification/u);
  assert.match(source, /firewallRuntimeSourceChecks/u);
  assert.match(source, /firewall state store parses lock schema before PID trust/u);
  assert.match(source, /firewall state store requires canonical lock JSON and real non-future startedAt/u);
  assert.match(source, /firewall lock regression rejects malformed live-PID locks before trusting ownership/u);
  assert.match(source, /firewall acknowledgement publisher queue recovers after failed publication/u);
  assert.match(source, /firewall conntrack cleanup drops re-authorized tuples from stale retry state/u);
  assert.match(source, /firewall reserved state rejects unbound retained policy material before acknowledgement/u);
  assert.match(source, /pendingConntrackDeletesForPolicy/u);
  assert.match(source, /secure-transmission\.firewall-production-config-guard-result\.v1/u);
});

test('firewall production config guard rejects unknown shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-firewall-prod-shortcut-'));
  const configFile = join(directory, 'firewall-shortcut.json');
  const evidenceFile = join(directory, 'evidence.json');
  try {
    await writeFile(
      configFile,
      `${JSON.stringify({
        schemaVersion: 1,
        gatewayId: 'vpn-gw-01',
        keyringFile: join(directory, 'policy-keyring.json'),
        stateDirectory: join(directory, 'state'),
        tableName: 'st_gateway',
        tunnelInterface: 'st-vpn0',
        protectedInterface: 'st-app0',
        nftBinary: '/usr/sbin/nft',
        conntrackBinary: '/usr/sbin/conntrack',
        maximumTuples: 100000,
        maximumLifetimeMs: 900000,
        futureClockSkewMs: 30000,
        minimumPolicyEpoch: 1,
        allowIpv6Tuples: false,
        watchdogIntervalMs: 1000,
        allowDirectBackendRoutes: true,
        acknowledgement: {
          file: join(directory, 'run', 'firewall-apply-ack.json'),
          keyId: 'vpn-gw-01-firewall-ack-2026-a',
          privateKeyFile: join(directory, 'secrets', 'firewall-ack-private-key.pem'),
          skipSignatureVerification: true,
        },
      }, null, 2)}\n`,
      'utf8',
    );

    await assert.rejects(
      execFileAsync(
        process.execPath,
        [scriptPath],
        {
          env: {
            ...process.env,
            FIREWALL_PRODUCTION_CONFIG_FILE: configFile,
            FIREWALL_PRODUCTION_CONFIG_GUARD_EVIDENCE_FILE: evidenceFile,
          },
        },
      ),
      (error) => {
        assert.match(error.stderr, /PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH/u);
        assert.match(error.stderr, /runtime configuration|acknowledgement/u);
        return true;
      },
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});
