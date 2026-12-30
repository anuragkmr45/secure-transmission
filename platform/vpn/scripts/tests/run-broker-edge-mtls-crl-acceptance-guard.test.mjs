import assert from 'node:assert/strict';
import { readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtemp } from 'node:fs/promises';
import { test } from 'node:test';
import { spawn } from 'node:child_process';

const scriptPath = fileURLToPath(new URL('../assurance/run-broker-edge-mtls-crl-acceptance-guard.mjs', import.meta.url));
const contractPath = fileURLToPath(new URL('../../deploy/kubernetes/commissioning/broker-edge-mtls-crl-acceptance.example.json', import.meta.url));

test('broker edge mTLS/CRL acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-broker-edge-'));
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
  assert.equal(evidence.kind, 'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.ok(evidence.contract_summary.sni_load_balancer_requirements >= 8);
  assert.ok(evidence.contract_summary.nginx_mtls_requirements >= 9);
  assert.ok(evidence.contract_summary.revocation_rollover_requirements >= 8);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 16);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 16);
  assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
  assert.ok(evidence.checks.length >= 31);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('broker edge mTLS/CRL guard source locks revocation and proxy trust invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.broker-edge-mtls-crl-acceptance-guard-result\.v1/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /brokerSniDedicated/u);
  assert.match(source, /l4TlsPassthrough/u);
  assert.match(source, /clientCrlConfigured/u);
  assert.match(source, /brokerSessionCacheDisabled/u);
  assert.match(source, /distinct NodePort routing/u);
  assert.match(source, /tunnelBroker\.ingress\.nodePort/u);
  assert.match(source, /secure-transmission-broker/u);
  assert.match(source, /EDGE_PROXY_PROTOCOL_ENABLED:-false/u);
  assert.match(source, /real_ip_header proxy_protocol/u);
  assert.match(source, /forwardedLeafRecomputedByApi/u);
  assert.match(source, /hostileForwardedCertificateHeadersRejected/u);
  assert.match(source, /serverConfig: resolve\(root, 'server', 'src', 'config\.ts'\)/u);
  assert.match(source, /canonical network addresses without host bits/u);
  assert.match(source, /10\\\.244\\\.1\\\.7\\\/16/u);
  assert.match(source, /2001:db8::1\\\/64/u);
  assert.match(source, /revokedSerialRejectedOnEveryReplica/u);
  assert.match(source, /maxUnavailableZeroForBrokerRollout/u);
  assert.match(source, /crlFetchFailureFailsClosedOrWithdraws/u);
  assert.match(source, /brokerEdgeMtlsCrlAcceptanceGuard/u);
  assert.match(source, /brokerEdgeMtlsCrlRolloverReport/u);
  assert.match(source, /broker-edge-mtls-crl-evidence/u);
  assert.match(source, /broker-revoked-serial-rejected-replica-a\.json/u);
  assert.match(source, /broker-revoked-serial-rejected-replica-b\.json/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
  assert.match(source, /function exactStringSet/u);
  assert.match(source, /function recordKeysMatchExactly/u);
  assert.match(source, /contract top-level keys exactly match/u);
  assert.match(source, /site keys exactly match/u);
  assert.match(source, /SNI\/load-balancer keys exactly match/u);
  assert.match(source, /NGINX mTLS keys exactly match/u);
  assert.match(source, /revocation rollout keys exactly match/u);
  assert.match(source, /retained evidence keys exactly match/u);
});

test('broker edge mTLS/CRL guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-broker-edge-site-'));
  const siteContractPath = join(directory, 'broker-edge-mtls-crl-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  let sentinelIndex = 1000;
  const replaceSentinels = (value) => {
    if (typeof value === 'string') {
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
  await rm(directory, { recursive: true, force: true });
});

test('broker edge mTLS/CRL guard rejects duplicate retained evidence artifact values', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-broker-edge-duplicate-'));
  const siteContractPath = join(directory, 'broker-edge-mtls-crl-acceptance.duplicate.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.retainedEvidence.revokedSerialRejectedReplicaBReport = example.retainedEvidence.revokedSerialRejectedReplicaAReport;
  await writeFile(siteContractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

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

  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /retained evidence names every load balancer/u);
  await rm(directory, { recursive: true, force: true });
});

test('broker edge mTLS/CRL guard rejects PFX or password retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-broker-edge-pfx-'));
  const siteContractPath = join(directory, 'broker-edge-mtls-crl-acceptance.pfx.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.retainedEvidence.currentClientCertificateAllowedReport = 'broker-client-pfx-password-bundle-report.json';
  await writeFile(siteContractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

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

  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /retained broker edge mTLS\/CRL evidence does not name PFX/u);
  await rm(directory, { recursive: true, force: true });
});

test('broker edge mTLS/CRL guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-broker-edge-shortcut-'));
  const siteContractPath = join(directory, 'broker-edge-mtls-crl-acceptance.shortcut.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  let sentinelIndex = 2000;
  const replaceSentinels = (value) => {
    if (typeof value === 'string') {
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
  const completed = replaceSentinels(example);
  completed.demoShortcutAccepted = true;
  completed.site.skipSignedAcceptance = true;
  completed.sniLoadBalancerRequired.allowLoadBalancerTlsTermination = true;
  completed.nginxMtlsRequired.trustForwardedCertFromAnyProxy = true;
  completed.revocationRolloverRequired.allowStaleCrlDuringMaintenance = true;
  completed.retainedEvidence.operatorShortcutApproval = 'operator-shortcut-approval.pdf';
  await writeFile(siteContractPath, `${JSON.stringify(completed, null, 2)}\n`, 'utf8');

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

  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /contract top-level keys exactly match/u);
  assert.match(result.stderr, /site keys exactly match/u);
  assert.match(result.stderr, /SNI\/load-balancer keys exactly match/u);
  assert.match(result.stderr, /NGINX mTLS keys exactly match/u);
  assert.match(result.stderr, /revocation rollout keys exactly match/u);
  assert.match(result.stderr, /retained evidence keys exactly match/u);
  await rm(directory, { recursive: true, force: true });
});
