import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url));
const examplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-acceptance-dossier.example.json', import.meta.url),
);

function sha256(content) {
  return createHash('sha256').update(content).digest('hex');
}

async function writeArtifact(root, relativePath, content) {
  const path = join(root, ...relativePath.split('/'));
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, content);
  return { path, sha256: sha256(content) };
}

async function makeCompletedDossier(options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'st-dossier-custody-'));
  const artifactRoot = join(root, 'artifacts');
  await mkdir(artifactRoot, { recursive: true });
  const dossier = JSON.parse(await readFile(examplePath, 'utf8'));

  dossier.site.siteId = 'site-prod-001';
  dossier.site.acceptanceEvidenceId = 'signed-acceptance-20260724-001';
  dossier.site.acceptanceEvidenceManifestSha256 = 'a'.repeat(64);
  dossier.site.customerChangeRecordId = 'change-20260724-001';
  dossier.site.acceptedAtUtc = '2026-07-24T00:00:00Z';
  dossier.releaseCandidate.releaseVersion = '2026.07.24-prod-candidate';
  dossier.releaseCandidate.sourceRevision = 'abcdef1234567890';
  dossier.releaseCandidate.chartPackageSha256 = 'b'.repeat(64);
  dossier.releaseCandidate.offlineBundleId = 'offline-bundle-20260724';
  dossier.releaseCandidate.offlineBundleSha256 = 'c'.repeat(64);
  dossier.releaseCandidate.demoEvidenceManifestSha256 = 'd'.repeat(64);

  for (const key of Object.keys(dossier.staticGuardEvidenceRequired)) {
    const relativePath = `static/${key}.json`;
    await writeArtifact(artifactRoot, relativePath, `static evidence ${key}`);
    dossier.staticGuardEvidenceRequired[key] = relativePath;
  }
  if (options.deleteStaticGuardEvidence) {
    delete dossier.staticGuardEvidenceRequired.windowsClientProductionPromotionGuard;
  }
  if (options.extraStaticGuardEvidence) {
    const relativePath = 'static/unapprovedGuard.json';
    await writeArtifact(artifactRoot, relativePath, 'unapproved static evidence');
    dossier.staticGuardEvidenceRequired.unapprovedGuard = relativePath;
  }

  for (const [key, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired)) {
    const relativePath = `live/${key}.json`;
    const shouldApplySemanticDowngrade = options.semanticLiveReportName === key;
    const semanticArtifactPath =
      shouldApplySemanticDowngrade && options.selfReferentialSemanticEvidenceArtifact
        ? relativePath
        : shouldApplySemanticDowngrade && options.staticOrDemoSemanticEvidenceArtifact
        ? `test-evidence/${key}-semantic-evidence.json`
        : `semantic-evidence/${key}/retained-report-evidence.json`;
    const semanticArtifact = await writeArtifact(
      artifactRoot,
      semanticArtifactPath,
      `${JSON.stringify({ kind: 'secure-transmission.semantic-evidence-artifact.v1', result: 'pass', key }, null, 2)}\n`,
    );
    const evidenceArtifactSha256 = {
      retainedReportEvidence: semanticArtifact.sha256,
    };
    if (options.extraSemanticEvidenceArtifactSha256 === key) {
      evidenceArtifactSha256.staleRetainedEvidence = 'a'.repeat(64);
    }
    if (options.missingSemanticEvidenceArtifactSha256 === key) {
      delete evidenceArtifactSha256.retainedReportEvidence;
    }
    if (options.mismatchedSemanticEvidenceArtifactSha256 === key) {
      evidenceArtifactSha256.retainedReportEvidence = '0'.repeat(64);
    }
    const content = `${JSON.stringify({
      kind: `secure-transmission.${key}.v1`,
      result: 'pass',
      evidenceArtifacts: {
        retainedReportEvidence: semanticArtifactPath,
      },
      evidenceArtifactSha256,
    }, null, 2)}\n`;
    const artifact = await writeArtifact(artifactRoot, relativePath, content);
    const signaturePath = `signatures/${key}.sig`;
    await writeArtifact(artifactRoot, signaturePath, `signature ${key}`);
    evidence.id = `signed-report-${key}`;
    evidence.artifact = relativePath;
    evidence.sha256 = options.corruptLiveEvidence === key ? '0'.repeat(64) : artifact.sha256;
    evidence.signature = signaturePath;
    evidence.signedBy = `owner-${key}`;
    evidence.acceptedAtUtc = '2026-07-24T00:00:00Z';
    evidence.result = 'pass';
  }
  if (options.deleteLiveAcceptanceEvidence) {
    delete dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport;
  }
  if (options.extraLiveAcceptanceEvidence) {
    const relativePath = 'live/unapprovedLiveReport.tar.zst';
    const artifact = await writeArtifact(artifactRoot, relativePath, 'unapproved live evidence');
    const signaturePath = 'signatures/unapprovedLiveReport.sig';
    await writeArtifact(artifactRoot, signaturePath, 'unapproved signature');
    dossier.liveAcceptanceEvidenceRequired.unapprovedLiveReport = {
      id: 'signed-report-unapprovedLiveReport',
      artifact: relativePath,
      sha256: artifact.sha256,
      signature: signaturePath,
      signedBy: 'owner-unapprovedLiveReport',
      acceptedAtUtc: '2026-07-24T00:00:00Z',
      result: 'pass',
    };
  }

  const sourceEvidence = dossier.liveAcceptanceEvidenceRequired.vpnHa300UserFailoverSoakReport;
  const duplicateEvidence = dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport;
  if (options.duplicateLiveEvidenceId) {
    duplicateEvidence.id = sourceEvidence.id;
  }
  if (options.duplicateLiveEvidenceArtifact) {
    duplicateEvidence.artifact = sourceEvidence.artifact;
    duplicateEvidence.sha256 = sourceEvidence.sha256;
  }
  if (options.duplicateLiveEvidenceSignature) {
    duplicateEvidence.signature = sourceEvidence.signature;
  }
  if (options.secretLikeLiveEvidenceArtifact) {
    duplicateEvidence.artifact = 'live/windows-client-private-key-client-bundle.pfx';
    const artifact = await writeArtifact(artifactRoot, duplicateEvidence.artifact, 'secret-like live evidence artifact');
    duplicateEvidence.sha256 = artifact.sha256;
  }
  if (options.secretLikeLiveEvidenceSignature) {
    duplicateEvidence.signature = 'signatures/windows-client-private-key-client-bundle.pfx';
    await writeArtifact(artifactRoot, duplicateEvidence.signature, 'secret-like live evidence signature');
  }
  if (options.staticOrDemoLiveEvidenceSignature) {
    duplicateEvidence.signature = 'test-evidence/windows-client-production-promotion-signature-report.json';
  }
  if (options.staticOrDemoLiveEvidenceArtifact) {
    duplicateEvidence.artifact = 'test-evidence/windows-client-production-promotion-guard.json';
    const artifact = await writeArtifact(artifactRoot, duplicateEvidence.artifact, 'static guard evidence in live slot');
    duplicateEvidence.sha256 = artifact.sha256;
  }
  if (options.duplicateRetainedArtifact) {
    dossier.retainedProductionDossierArtifacts[dossier.retainedProductionDossierArtifacts.length - 1] =
      dossier.retainedProductionDossierArtifacts[0];
  }
  if (options.secretLikeRetainedArtifact) {
    dossier.retainedProductionDossierArtifacts[dossier.retainedProductionDossierArtifacts.length - 1] =
      'production-client-bundle-private-key-export.pfx';
  }
  if (options.deleteRetainedArtifact) {
    dossier.retainedProductionDossierArtifacts = dossier.retainedProductionDossierArtifacts.filter(
      (artifact) => artifact !== 'rollback-and-break-glass-drill-evidence.tar.zst',
    );
  }
  if (options.extraRetainedArtifact) {
    dossier.retainedProductionDossierArtifacts.push('unapproved-retained-artifact.json');
  }

  for (const relativePath of dossier.retainedProductionDossierArtifacts) {
    await writeArtifact(artifactRoot, relativePath, `retained artifact ${relativePath}`);
  }

  const dossierPath = join(root, 'production-acceptance-dossier.site.json');
  await writeFile(dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  return { root, artifactRoot, dossierPath };
}

test('production dossier artifact custody verifier accepts completed local artifact set', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier();
  const { stdout } = await execFileAsync('powershell.exe', [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    scriptPath,
    '-DossierPath',
    dossierPath,
    '-ArtifactRoot',
    artifactRoot,
  ]);

  const result = JSON.parse(stdout);
  assert.equal(result.kind, 'secure-transmission.production-dossier-artifact-custody.verified.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.static_guard_evidence_count, 26);
  assert.equal(result.live_acceptance_evidence_count, 24);
  assert.equal(result.retained_dossier_artifact_count, 52);
  assert.equal(result.signature_artifact_count, 24);
  assert.equal(result.semantic_evidence_artifact_count, 24);
  assert.ok(result.unique_artifact_path_count >= 114);
  assert.equal(result.unique_static_guard_artifact_path_count, 26);
  assert.equal(result.unique_live_evidence_id_count, 24);
  assert.equal(result.unique_live_evidence_artifact_path_count, 24);
  assert.equal(result.unique_live_evidence_signature_reference_count, 24);
  assert.equal(result.unique_retained_dossier_artifact_name_count, 52);
  assert.equal(result.unique_retained_dossier_artifact_path_count, 52);
  assert.equal(result.forbidden_secret_bundle_live_evidence_artifact_name_count, 0);
  assert.equal(result.forbidden_secret_bundle_live_evidence_signature_reference_count, 0);
  assert.equal(result.forbidden_secret_bundle_retained_dossier_artifact_name_count, 0);
  assert.equal(result.forbidden_static_or_demo_live_evidence_artifact_count, 0);
  assert.equal(result.forbidden_static_or_demo_live_evidence_signature_reference_count, 0);
  assert.equal(result.forbidden_secret_bundle_semantic_evidence_artifact_name_count, 0);
  assert.equal(result.forbidden_static_or_demo_semantic_evidence_artifact_count, 0);
});

test('production dossier artifact custody verifier retains semantic evidence artifacts referenced inside live report JSON', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    semanticLiveReportName: 'strongSwanIpsecTargetPacketPathReport',
  });
  const { stdout } = await execFileAsync('powershell.exe', [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    scriptPath,
    '-DossierPath',
    dossierPath,
    '-ArtifactRoot',
    artifactRoot,
  ]);

  const result = JSON.parse(stdout);
  assert.equal(result.result, 'pass');
  assert.equal(result.semantic_evidence_artifact_count, 24);
  assert.equal(result.unique_semantic_evidence_artifact_path_count, 24);
  assert.equal(result.forbidden_static_or_demo_semantic_evidence_artifact_count, 0);
  assert.equal(
    result.live_acceptance_evidence.find((item) => item.name === 'strongSwanIpsecTargetPacketPathReport')
      .semantic_evidence_artifacts.length,
    1,
  );
});

test('production dossier artifact custody verifier rejects live evidence hash mismatch', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    corruptLiveEvidence: 'windowsClientProductionPromotionReport',
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /sha256 does not match artifact/u,
  );
});

test('production dossier artifact custody verifier rejects missing required static guard evidence', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    deleteStaticGuardEvidence: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /missing static guard evidence 'windowsClientProductionPromotionGuard'/u,
  );
});

test('production dossier artifact custody verifier rejects unknown static guard evidence', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    extraStaticGuardEvidence: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /contains unknown static guard evidence 'unapprovedGuard'/u,
  );
});

test('production dossier artifact custody verifier rejects missing required live acceptance evidence', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    deleteLiveAcceptanceEvidence: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /missing live acceptance evidence 'windowsClientProductionPromotionReport'/u,
  );
});

test('production dossier artifact custody verifier rejects unknown live acceptance evidence', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    extraLiveAcceptanceEvidence: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /contains unknown live acceptance evidence 'unapprovedLiveReport'/u,
  );
});

test('production dossier artifact custody verifier rejects missing required retained artifact', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    deleteRetainedArtifact: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /missing retained production dossier artifact 'rollback-and-break-glass-drill-evidence\.tar\.zst'/u,
  );
});

test('production dossier artifact custody verifier rejects unknown retained artifact', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    extraRetainedArtifact: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /contains unknown retained production dossier artifact 'unapproved-retained-artifact\.json'/u,
  );
});

test('production dossier artifact custody verifier rejects duplicate live evidence IDs', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    duplicateLiveEvidenceId: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /duplicate live evidence id/u,
  );
});

test('production dossier artifact custody verifier rejects duplicate live evidence artifact paths', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    duplicateLiveEvidenceArtifact: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /duplicate live evidence artifact path/u,
  );
});

test('production dossier artifact custody verifier rejects duplicate live evidence signature references', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    duplicateLiveEvidenceSignature: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /duplicate live evidence signature reference/u,
  );
});

test('production dossier artifact custody verifier rejects secret-like live evidence artifact names', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    secretLikeLiveEvidenceArtifact: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /live evidence artifact name implies PFX[\s\S]*exported-key material/u,
  );
});

test('production dossier artifact custody verifier rejects secret-like live evidence signature references', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    secretLikeLiveEvidenceSignature: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /live evidence signature reference implies PFX[\s\S]*exported-key material/u,
  );
});

test('production dossier artifact custody verifier rejects static, demo, proof-pack, commissioning, or test-evidence artifacts in live evidence slots', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    staticOrDemoLiveEvidenceArtifact: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
});

test('production dossier artifact custody verifier rejects static, demo, proof-pack, commissioning, or test-evidence live evidence signature references', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    staticOrDemoLiveEvidenceSignature: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /live evidence signature reference 'windowsClientProductionPromotionReport' appears to reference static guard, demo,\s+proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
});

test('production dossier artifact custody verifier rejects static or demo semantic evidence artifacts inside live report JSON', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    semanticLiveReportName: 'strongSwanIpsecTargetPacketPathReport',
    staticOrDemoSemanticEvidenceArtifact: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /semantic evidence artifact 'strongSwanIpsecTargetPacketPathReport\.retainedReportEvidence' appears to reference static\s+guard, demo, proof-pack/u,
  );
});

test('production dossier artifact custody verifier rejects self-referential semantic evidence artifacts inside live report JSON', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    semanticLiveReportName: 'strongSwanIpsecTargetPacketPathReport',
    selfReferentialSemanticEvidenceArtifact: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /semantic evidence artifact 'strongSwanIpsecTargetPacketPathReport\.retainedReportEvidence' must not reference the live\s+report artifact itself/u,
  );
});

test('production dossier artifact custody verifier rejects semantic evidence artifacts without SHA-256 bindings', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    missingSemanticEvidenceArtifactSha256: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /live evidence 'strongSwanIpsecTargetPacketPathReport' evidenceArtifactSha256 is missing semantic artifact\s+'retainedReportEvidence'/u,
  );
});

test('production dossier artifact custody verifier rejects semantic evidence artifact SHA-256 drift', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    mismatchedSemanticEvidenceArtifactSha256: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /semantic evidence artifact 'strongSwanIpsecTargetPacketPathReport\.retainedReportEvidence' sha256 does not match\s+evidenceArtifactSha256/u,
  );
});

test('production dossier artifact custody verifier rejects stale semantic evidence artifact SHA-256 keys', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    extraSemanticEvidenceArtifactSha256: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /live evidence 'strongSwanIpsecTargetPacketPathReport' evidenceArtifactSha256 contains unknown semantic artifact\s+'staleRetainedEvidence'/u,
  );
});

test('production dossier artifact custody verifier rejects duplicate retained artifacts', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    duplicateRetainedArtifact: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /duplicate retained production dossier artifact name/u,
  );
});

test('production dossier artifact custody verifier rejects secret-like retained artifacts', async () => {
  const { artifactRoot, dossierPath } = await makeCompletedDossier({
    secretLikeRetainedArtifact: true,
  });

  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-DossierPath',
      dossierPath,
      '-ArtifactRoot',
      artifactRoot,
    ]),
    /retained production dossier artifact name implies PFX[\s\S]*exported-key material/u,
  );
});

test('production dossier artifact custody verifier source locks local root and placeholder rejection', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /CHANGE_ME/u);
  assert.match(source, /PENDING_ACCEPTANCE/u);
  assert.match(source, /escapes ArtifactRoot/u);
  assert.match(source, /Get-FileHash -Algorithm SHA256/u);
  assert.match(source, /expectedStaticGuardEvidence/u);
  assert.match(source, /expectedLiveAcceptanceEvidence/u);
  assert.match(source, /expectedRetainedProductionDossierArtifacts/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /Assert-ExactStringArray/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /list must exactly match the shared production dossier contract/u);
  assert.match(source, /contains unknown \$Label/u);
  assert.match(source, /duplicate live evidence id/u);
  assert.match(source, /duplicate live evidence artifact path/u);
  assert.match(source, /duplicate live evidence signature reference/u);
  assert.match(source, /duplicate retained production dossier artifact name/u);
  assert.match(source, /duplicate retained production dossier artifact path/u);
  assert.match(source, /Test-RetainedDossierArtifactSecretBundleName/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /live evidence artifact name implies PFX/u);
  assert.match(source, /live evidence signature reference implies PFX/u);
  assert.match(source, /forbidden_secret_bundle_live_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_live_evidence_signature_reference_count/u);
  assert.match(source, /forbidden_secret_bundle_retained_dossier_artifact_name_count/u);
  assert.match(source, /Test-LiveEvidenceArtifactLooksStaticOrDemo/u);
  assert.match(source, /forbidden_static_or_demo_live_evidence_artifact_count/u);
  assert.match(source, /forbidden_static_or_demo_live_evidence_signature_reference_count/u);
  assert.match(source, /evidenceArtifacts/u);
  assert.match(source, /evidenceArtifactSha256/u);
  assert.match(source, /evidenceArtifactSha256 contains unknown semantic artifact/u);
  assert.match(source, /evidenceArtifactSha256 keys must exactly match evidenceArtifacts keys/u);
  assert.match(source, /SHA-256-bound/u);
  assert.match(source, /semantic_evidence_artifact_count/u);
  assert.match(source, /unique_semantic_evidence_artifact_path_count/u);
  assert.match(source, /must not reference the live report artifact itself/u);
  assert.match(source, /non-self-referential/u);
  assert.match(source, /forbidden_secret_bundle_semantic_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_semantic_evidence_artifact_count/u);
  assert.match(source, /semantic evidence artifact/u);
  assert.match(source, /static guard, demo, proof-pack, commissioning, example, or test-evidence/u);
  assert.match(source, /client-bundle, password-bundle, secret-bundle, raw-key\/seed\/secret, or exported-key/u);
  assert.match(source, /live_acceptance_evidence_count/u);
  assert.match(source, /retained_dossier_artifact_count/u);
  assert.match(source, /unique_retained_dossier_artifact_path_count/u);
});
