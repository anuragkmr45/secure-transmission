import assert from 'node:assert/strict';
import { readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtemp } from 'node:fs/promises';
import { test } from 'node:test';
import { spawn } from 'node:child_process';

const scriptPath = fileURLToPath(new URL('../assurance/run-entropy-key-rotation-acceptance-guard.mjs', import.meta.url));
const contractPath = fileURLToPath(new URL('../../deploy/kubernetes/commissioning/entropy-key-rotation-acceptance.example.json', import.meta.url));

test('entropy/key-rotation acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-entropy-key-rotation-'));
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
  assert.equal(evidence.kind, 'secure-transmission.entropy-key-rotation-acceptance-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.ok(evidence.contract_summary.crypto_claim_requirements >= 8);
  assert.ok(evidence.contract_summary.entropy_source_requirements >= 9);
  assert.ok(evidence.contract_summary.rotation_rekey_requirements >= 10);
  assert.equal(evidence.contract_summary.retained_evidence_artifacts, 18);
  assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 18);
  assert.equal(evidence.contract_summary.forbidden_key_material_retained_artifacts, 0);
  assert.ok(evidence.checks.length >= 25);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('entropy/key-rotation acceptance guard source locks QRNG, PQ, and rotation invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.entropy-key-rotation-acceptance-guard-result\.v1/u);
  assert.match(source, /productNotMarketedAsQuantumEncrypted/u);
  assert.match(source, /x25519MlKem768RequiredForHybridProfile/u);
  assert.match(source, /dummySeedNeverAllowedInProduction/u);
  assert.match(source, /qrngMixedWithPlatformEntropyBeforeDrbg/u);
  assert.match(source, /gatewayAckKeyRotationOverlapAndRetiredKeyRejectionRequired/u);
  assert.match(source, /brokerCrlRotationAcrossTwoReadyReplicasRequired/u);
  assert.match(source, /run-firewall-gateway-ack-rotation-gate/u);
  assert.match(source, /ca-key-generation-entropy-incident-policy\.pdf/u);
  assert.match(source, /timer-rekey-and-volume-policy-under-load-report\.json/u);
  assert.match(source, /targetStrongSwanIkev2BuildReviewed/u);
  assert.match(source, /targetIpsecXfrmPacketPathRecorded/u);
  assert.match(source, /target-strongswan-ipsec-xfrm-packet-path-report\.json/u);
  assert.match(source, /classical fallback must never be silently labelled PQ/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
  assert.match(source, /forbidden_key_material_retained_artifacts/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /checked file keys exactly match the entropy\/key-rotation source contract/u);
  assert.match(source, /kubernetesReadme/u);
  assert.match(source, /Kubernetes operator README preserves the approved crypto claim boundary/u);
  assert.match(source, /contract top-level keys exactly match the entropy\/key-rotation contract/u);
  assert.match(source, /crypto claim keys exactly match the entropy\/key-rotation contract/u);
  assert.match(source, /entropy source keys exactly match the entropy\/key-rotation contract/u);
  assert.match(source, /rotation and rekey keys exactly match the entropy\/key-rotation contract/u);
});

test('entropy/key-rotation acceptance guard rejects shortcut contract keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-entropy-key-rotation-shortcut-'));
  const siteContractPath = join(directory, 'entropy-key-rotation-acceptance.shortcut.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.allowQuantumEncryptedMarketingDuringDemo = true;
  example.cryptoClaimAcceptanceRequired.allowClassicalOnlyFallbackForDemo = true;
  example.entropySourceAcceptanceRequired.allowDummySeedForDemo = true;
  example.rotationAndRekeyAcceptanceRequired.skipRetiredAckKeyRejectionForDemo = true;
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
  const evidence = JSON.parse(result.stderr);
  assert.equal(
    evidence.checks.find((check) => check.name === 'contract top-level keys exactly match the entropy/key-rotation contract')?.passed,
    false,
  );
  assert.equal(
    evidence.checks.find((check) => check.name === 'crypto claim keys exactly match the entropy/key-rotation contract')?.passed,
    false,
  );
  assert.equal(
    evidence.checks.find((check) => check.name === 'entropy source keys exactly match the entropy/key-rotation contract')?.passed,
    false,
  );
  assert.equal(
    evidence.checks.find((check) => check.name === 'rotation and rekey keys exactly match the entropy/key-rotation contract')?.passed,
    false,
  );
  assert.equal(
    evidence.checks.find((check) => check.name === 'all crypto claim requirements are retained')?.passed,
    true,
  );
  await rm(directory, { recursive: true, force: true });
});

test('entropy/key-rotation acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-entropy-key-rotation-site-'));
  const siteContractPath = join(directory, 'entropy-key-rotation-acceptance.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(contractPath, 'utf8');
  let sentinelIndex = 100;
  const siteContract = example.replace(/CHANGE_ME_[A-Z0-9_]+/gu, () => {
    sentinelIndex += 1;
    return `ACCEPTED-${sentinelIndex}`;
  });
  await writeFile(siteContractPath, siteContract, 'utf8');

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

test('entropy/key-rotation acceptance guard rejects duplicate retained evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-entropy-key-rotation-duplicate-'));
  const siteContractPath = join(directory, 'entropy-key-rotation-acceptance.duplicate.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.retainedEvidenceArtifacts = [
    ...example.retainedEvidenceArtifacts,
    example.retainedEvidenceArtifacts[0],
  ];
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
  assert.match(result.stderr, /retained artifacts name every hybrid PQ/u);
  await rm(directory, { recursive: true, force: true });
});

test('entropy/key-rotation acceptance guard rejects raw QRNG seed or dummy seed use artifact names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-entropy-key-rotation-dummy-'));
  const siteContractPath = join(directory, 'entropy-key-rotation-acceptance.dummy.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(await readFile(contractPath, 'utf8'));
  example.retainedEvidenceArtifacts = example.retainedEvidenceArtifacts.map((artifact) => (
    artifact === 'qrng-health-test-and-fallback-report.json'
      ? 'raw-qrng-seed-material-report.json'
      : artifact
  ));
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
  assert.match(result.stderr, /retained entropy\/key-rotation evidence does not name raw QRNG key\/seed/u);
  await rm(directory, { recursive: true, force: true });
});
