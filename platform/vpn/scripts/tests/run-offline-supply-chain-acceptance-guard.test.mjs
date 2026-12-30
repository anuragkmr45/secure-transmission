import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-offline-supply-chain-acceptance-guard.mjs', import.meta.url));

test('offline supply-chain acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-offline-supply-chain-'));
  const outputPath = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync('node', [scriptPath, '--output', outputPath], { maxBuffer: 1024 * 1024 });
    const evidence = JSON.parse(stdout);
    assert.equal(evidence.kind, 'secure-transmission.offline-supply-chain-acceptance-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.contract_summary.workload_images, 4);
    assert.ok(evidence.contract_summary.offline_bundle_evidence_requirements >= 12);
    assert.ok(evidence.contract_summary.signature_sbom_provenance_requirements >= 10);
    assert.ok(evidence.contract_summary.node_runtime_baseline_requirements >= 8);
    assert.ok(evidence.contract_summary.install_runtime_evidence_requirements >= 8);
    assert.equal(evidence.contract_summary.retained_evidence_artifacts, 16);
    assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 16);
    assert.equal(evidence.contract_summary.forbidden_secret_material_retained_artifacts, 0);
    assert.ok(evidence.checks.length >= 35);

    const retained = JSON.parse(await readFile(outputPath, 'utf8'));
    assert.equal(retained.evidence_file, outputPath);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('offline supply-chain acceptance guard source locks release blockers', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.offline-supply-chain-acceptance-guard-result\.v1/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /contract top-level keys exactly match the offline supply-chain contract/u);
  assert.match(source, /workload image rows contain only the exact offline supply-chain image contract keys/u);
  assert.match(source, /signature\/SBOM\/provenance evidence keys exactly match the release-integrity contract/u);
  assert.match(source, /allArtifactPayloadsSha256Verified/u);
  assert.match(source, /checksumManifestSignedByReleaseKey/u);
  assert.match(source, /sbomGeneratedForEveryProjectImage/u);
  assert.match(source, /provenanceAttestationRetainedForEveryProjectImage/u);
  assert.match(source, /criticalAndHighFindingsResolvedOrExceptionApproved/u);
  assert.match(source, /serverGatewayAndFirewallDeclareNode22OrNewer/u);
  assert.match(source, /chartSchemaRejectsMutableWorkloadImageReferences/u);
  assert.match(source, /imagePullPolicy Never/u);
  assert.match(source, /bundle-chain-of-custody\.pdf/u);
  assert.match(source, /supporting-version-pins\.md/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
  assert.match(source, /forbidden_secret_material_retained_artifacts/u);
});

test('offline supply-chain acceptance guard rejects shortcut contract keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-offline-supply-chain-shortcut-'));
  const contractPath = join(directory, 'offline-supply-chain-acceptance.shortcut.json');
  try {
    const example = JSON.parse(
      await readFile(
        fileURLToPath(new URL('../../deploy/kubernetes/commissioning/offline-supply-chain-acceptance.example.json', import.meta.url)),
        'utf8',
      ),
    );
    example.signatureSbomProvenanceEvidenceRequired.allowUnsignedArtifactsDuringDemo = true;
    example.nodeRuntimeBaselineEvidenceRequired.skipNodeRuntimeMirrorValidation = true;
    example.workloadImagesRequired[0].allowMutableTagDuringDemo = true;
    await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`);

    let error;
    try {
      await execFileAsync('node', [scriptPath, '--contract', contractPath, '--output', join(directory, 'evidence.json')], {
        maxBuffer: 1024 * 1024,
      });
    } catch (caught) {
      error = caught;
    }

    assert.equal(error?.code, 1);
    const evidence = JSON.parse(error.stderr);
    assert.equal(evidence.result, 'fail');
    assert.equal(
      evidence.checks.find((check) => check.name === 'signature/SBOM/provenance evidence keys exactly match the release-integrity contract')?.passed,
      false,
    );
    assert.equal(
      evidence.checks.find((check) => check.name === 'Node runtime baseline evidence keys exactly match the approved runtime contract')?.passed,
      false,
    );
    assert.equal(
      evidence.checks.find((check) => check.name === 'workload image rows contain only the exact offline supply-chain image contract keys')?.passed,
      false,
    );
    assert.equal(
      evidence.checks.find((check) => check.name === 'signature, SBOM, provenance, vulnerability, and release-approval evidence are required')?.passed,
      true,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('offline supply-chain acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-offline-supply-chain-site-'));
  const contractPath = join(directory, 'offline-supply-chain-acceptance.site.json');
  try {
    const example = await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/offline-supply-chain-acceptance.example.json', import.meta.url)),
      'utf8',
    );
    await writeFile(
      contractPath,
      example
        .replaceAll('CHANGE_ME_RELEASE_VERSION', 'secure-transmission-2026.07.23-rc1')
        .replaceAll('CHANGE_ME_SOURCE_REVISION', '0123456789abcdef0123456789abcdef01234567')
        .replaceAll('CHANGE_ME_SIGNED_ACCEPTANCE_EVIDENCE_ID', 'ACCEPTANCE-CHANGE-RECORD-20260723-001')
        .replaceAll('CHANGE_ME_OFFLINE_BUNDLE_ID', 'OFFLINE-BUNDLE-20260723-001')
        .replaceAll('CHANGE_ME_REGISTRY', 'registry.secure-transmission.example')
        .replaceAll('CHANGE_ME_64_HEX', '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'),
    );

    const { stdout } = await execFileAsync('node', [scriptPath, '--contract', contractPath, '--require-no-sentinels', '--output', join(directory, 'evidence.json')], {
      maxBuffer: 1024 * 1024,
    });
    const evidence = JSON.parse(stdout);
    assert.equal(evidence.result, 'pass');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('offline supply-chain acceptance guard rejects duplicate retained evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-offline-supply-chain-duplicate-'));
  const contractPath = join(directory, 'offline-supply-chain-acceptance.duplicate.json');
  try {
    const example = JSON.parse(
      await readFile(
        fileURLToPath(new URL('../../deploy/kubernetes/commissioning/offline-supply-chain-acceptance.example.json', import.meta.url)),
        'utf8',
      ),
    );
    example.retainedEvidenceArtifacts = [
      ...example.retainedEvidenceArtifacts,
      example.retainedEvidenceArtifacts[0],
    ];
    await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`);

    await assert.rejects(
      execFileAsync('node', [scriptPath, '--contract', contractPath, '--require-no-sentinels', '--output', join(directory, 'evidence.json')], {
        maxBuffer: 1024 * 1024,
      }),
      /retained evidence names every lock/u,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('offline supply-chain acceptance guard rejects secret-material retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-offline-supply-chain-secret-'));
  const contractPath = join(directory, 'offline-supply-chain-acceptance.secret.json');
  try {
    const example = JSON.parse(
      await readFile(
        fileURLToPath(new URL('../../deploy/kubernetes/commissioning/offline-supply-chain-acceptance.example.json', import.meta.url)),
        'utf8',
      ),
    );
    example.retainedEvidenceArtifacts = example.retainedEvidenceArtifacts.map((artifact) => (
      artifact === 'project-image-signature-verification.txt'
        ? 'project-image-signing-key-secret-dump.txt'
        : artifact
    ));
    await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`);

    await assert.rejects(
      execFileAsync('node', [scriptPath, '--contract', contractPath, '--require-no-sentinels', '--output', join(directory, 'evidence.json')], {
        maxBuffer: 1024 * 1024,
      }),
      /retained offline supply-chain evidence does not name PFX/u,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
