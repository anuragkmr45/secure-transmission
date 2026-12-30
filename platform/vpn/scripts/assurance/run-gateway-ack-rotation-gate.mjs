#!/usr/bin/env node
import { execFile } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const testFile = resolve(root, 'gateway-agent', 'test', 'policy-acknowledgement.test.mjs');
const gatewayAgentTestFile = resolve(root, 'gateway-agent', 'test', 'gateway-agent.test.mjs');
const gatewayAgentSourceFile = resolve(root, 'gateway-agent', 'src', 'gateway-agent.mjs');

function assertSourceCoverage(acknowledgementSource, gatewayAgentTestSource, gatewayAgentSource) {
  const required = [
    {
      name: 'planned rotation overlap test',
      pattern: /supports planned acknowledgement key rotation overlap while rejecting retired keys/u,
      source: acknowledgementSource,
    },
    {
      name: 'second Ed25519 keypair',
      pattern: /nextPrivateKey/u,
      source: acknowledgementSource,
    },
    {
      name: 'overlap keyring includes old key',
      pattern: /keyId:\s+'firewall-ack-a'[\s\S]*notAfter:\s+'2026-07-23T06:05:00\.000Z'/u,
      source: acknowledgementSource,
    },
    {
      name: 'overlap keyring includes new key',
      pattern: /keyId:\s+'firewall-ack-b'[\s\S]*notBefore:\s+'2026-07-23T05:55:00\.000Z'/u,
      source: acknowledgementSource,
    },
    {
      name: 'retired key rejection',
      pattern: /not currently trusted/u,
      source: acknowledgementSource,
    },
    {
      name: 'fail-closed acknowledgement generation coverage rejection',
      pattern: /rejects fail-closed acknowledgements that do not cover the delivered generation/u,
      source: acknowledgementSource,
    },
    {
      name: 'fail-closed generation coverage error',
      pattern: /does not cover the delivered policy generation/u,
      source: acknowledgementSource,
    },
    {
      name: 'fail-closed runtime heartbeat unavailable',
      pattern: /fail-closed firewall acknowledgement reports unavailable and denies admission/u,
      source: gatewayAgentTestSource,
    },
    {
      name: 'fail-closed runtime denial reason',
      pattern: /reportedState:\s+'unavailable'[\s\S]*policyEpoch:\s+1[\s\S]*firewallGeneration:\s+0[\s\S]*gateway_not_ready/u,
      source: gatewayAgentTestSource,
    },
    {
      name: 'gateway rejects misbound acknowledgement reader output',
      pattern: /runtime heartbeat and admission reject a fresh acknowledgement with the wrong policy binding[\s\S]*FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH/u,
      source: gatewayAgentTestSource,
    },
    {
      name: 'gateway runtime double-checks acknowledgement policy binding',
      pattern: /acknowledgementBindsExpectedPolicy[\s\S]*FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH/u,
      source: gatewayAgentSource,
    },
    {
      name: 'runtime heartbeat publishes signed policy epoch',
      pattern: /policyEpoch:\s+this\.#expectedPolicy\?\.policyEpoch\s+\?\?\s+0/u,
      source: gatewayAgentSource,
    },
    {
      name: 'runtime heartbeat logs signed policy epoch',
      pattern: /policy_epoch:\s+this\.#expectedPolicy\?\.policyEpoch\s+\?\?\s+0/u,
      source: gatewayAgentSource,
    },
  ];
  return required.map((check) => ({
    name: check.name,
    passed: check.pattern.test(check.source),
  }));
}

async function runTargetedTest() {
  const started = Date.now();
  const { stdout, stderr } = await execFileAsync(
    process.execPath,
    ['--test', testFile, gatewayAgentTestFile],
    {
      cwd: root,
      maxBuffer: 4 * 1024 * 1024,
      env: { ...process.env, FORCE_COLOR: '0', NO_COLOR: '1' },
    },
  );
  return {
    duration_ms: Date.now() - started,
    stdout,
    stderr,
  };
}

const outputPath =
  process.env.GATEWAY_ACK_ROTATION_EVIDENCE_FILE
  ?? resolve(
    root,
    'gateway-agent',
    'test-evidence',
    `gateway-ack-rotation-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

try {
  const acknowledgementSource = await readFile(testFile, 'utf8');
  const gatewayAgentTestSource = await readFile(gatewayAgentTestFile, 'utf8');
  const gatewayAgentSource = await readFile(gatewayAgentSourceFile, 'utf8');
  const sourceChecks = assertSourceCoverage(
    acknowledgementSource,
    gatewayAgentTestSource,
    gatewayAgentSource,
  );
  const testRun = await runTargetedTest();
  const testExitedSuccessfully = true;

  const result = {
    kind: 'secure-transmission.gateway-ack-rotation-result.v1',
    generated_at_utc: new Date().toISOString(),
    test_files: [
      'gateway-agent/test/policy-acknowledgement.test.mjs',
      'gateway-agent/test/gateway-agent.test.mjs',
    ],
    test_name:
      'supports planned acknowledgement key rotation overlap while rejecting retired keys; fail-closed firewall acknowledgement reports unavailable and denies admission',
    old_key_id: 'firewall-ack-a',
    new_key_id: 'firewall-ack-b',
    overlap_not_before_utc: '2026-07-23T05:55:00.000Z',
    overlap_not_after_utc: '2026-07-23T06:05:00.000Z',
    retired_key_status: 'rejected',
    retired_key_error: 'not currently trusted',
    fail_closed_generation_coverage_status: 'rejected',
    fail_closed_generation_coverage_error: 'does not cover the delivered policy generation',
    fail_closed_runtime_heartbeat_status: 'unavailable',
    fail_closed_runtime_firewall_generation: 0,
    runtime_heartbeat_policy_epoch_status: 'reported',
    misbound_acknowledgement_reader_status: 'rejected',
    misbound_acknowledgement_reader_error:
      'FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH',
    fail_closed_runtime_admission_status: 'denied',
    fail_closed_runtime_admission_reason: 'gateway_not_ready',
    duration_ms: testRun.duration_ms,
    source_checks: sourceChecks,
    test_exit: 0,
    result:
      testExitedSuccessfully
      && sourceChecks.every((check) => check.passed)
        ? 'pass'
        : 'fail',
    proof_boundary:
      'Local gateway-agent acknowledgement-key rotation, fail-closed generation-coverage, policy-epoch runtime heartbeat, fail-closed runtime-admission, and gateway-side ACK binding defense evidence. It proves the gateway accepts a new Ed25519 ACK key during a planned overlap window, rejects a retired local ACK key, rejects a fresh signed fail-closed ACK whose high-water generation does not cover the delivered policy generation, reports the delivered signed policy epoch in runtime heartbeat metadata, reports a valid fail-closed firewall ACK as unavailable with firewall generation 0 while denying new client admission, and rejects misbound acknowledgement-reader output before readiness. It does not replace target-host key-distribution, systemd restart/reload, DAC, live firewall acknowledgement rotation, or kernel packet-path evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));
  if (result.result !== 'pass') process.exitCode = 1;
} catch (error) {
  console.error(error?.stdout ?? '');
  console.error(error?.stderr ?? '');
  console.error(`${error?.code ?? error?.name ?? 'ERROR'}: ${error?.message ?? error}`);
  process.exitCode = 1;
}
