import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import {
  assembleProductionDossierArtifactSet,
  writeAssemblyResult,
} from '../assurance/assemble-production-dossier-artifact-set.mjs';

const execFileAsync = promisify(execFile);
const examplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-acceptance-dossier.example.json', import.meta.url),
);
const sourceText = await readFile(new URL('../assurance/assemble-production-dossier-artifact-set.mjs', import.meta.url), 'utf8');

function sha256(content) {
  return createHash('sha256').update(content).digest('hex');
}

async function writeArtifact(root, relativePath, content) {
  const path = join(root, ...relativePath.split('/'));
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, content);
  return { path, sha256: sha256(content) };
}

async function makeCompletedDossierFixture(options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'st-prod-dossier-assembly-'));
  const sourceRoot = join(root, options.sourceRootRelativePath ?? 'sources');
  const outputDirectory = join(root, 'assembled');
  await mkdir(sourceRoot, { recursive: true });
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
    await writeArtifact(sourceRoot, relativePath, `static evidence ${key}`);
    dossier.staticGuardEvidenceRequired[key] = relativePath;
  }

  for (const [key, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired)) {
    const isJsonLiveReport = options.bundleLiveReportName !== key;
    const isSelectedSemanticLiveReport = !options.semanticLiveReportName || options.semanticLiveReportName === key;
    const relativePath = isJsonLiveReport ? `live/${key}.json` : `live/${key}.tar.zst`;
    const semanticArtifactPath = options.selfReferentialSemanticEvidenceArtifact && isSelectedSemanticLiveReport
      ? relativePath
      : options.staticOrDemoSemanticEvidenceArtifactLiveReportName === key
        ? `test-evidence/${key}-semantic-guard.json`
        : `semantic-evidence/${key}/retained-report-evidence.json`;
    const omitEvidenceArtifacts = options.omitEvidenceArtifactsLiveReportName === key;
    const emptyEvidenceArtifacts = options.emptyEvidenceArtifactsLiveReportName === key;
    const omitSemanticEvidenceArtifactSha256 =
      options.omitSemanticEvidenceArtifactSha256LiveReportName === key;
    const semanticArtifactContent =
      `${JSON.stringify({ kind: 'secure-transmission.semantic-evidence-artifact.v1', result: 'pass', key }, null, 2)}\n`;
    let semanticArtifactSha256 = sha256(semanticArtifactContent);
    if (isJsonLiveReport && !omitEvidenceArtifacts) {
      await writeArtifact(
        sourceRoot,
        semanticArtifactPath,
        semanticArtifactContent,
      );
      if (options.mismatchedSemanticEvidenceArtifactSha256LiveReportName === key) {
        semanticArtifactSha256 = '0'.repeat(64);
      }
    }
    const evidenceArtifactSha256 = omitSemanticEvidenceArtifactSha256
      ? undefined
      : { retainedReportEvidence: semanticArtifactSha256 };
    if (
      evidenceArtifactSha256 &&
      options.extraSemanticEvidenceArtifactSha256LiveReportName === key
    ) {
      evidenceArtifactSha256.staleRetainedEvidence = '1'.repeat(64);
    }
    if (
      evidenceArtifactSha256 &&
      options.missingSemanticEvidenceArtifactSha256NameLiveReportName === key
    ) {
      delete evidenceArtifactSha256.retainedReportEvidence;
    }
    const liveContent = isJsonLiveReport
      ? `${JSON.stringify({
        kind: `secure-transmission.${key}.v1`,
        result: 'pass',
        ...(omitEvidenceArtifacts
          ? {}
          : {
              evidenceArtifacts: emptyEvidenceArtifacts ? {} : { retainedReportEvidence: semanticArtifactPath },
              ...(evidenceArtifactSha256 ? { evidenceArtifactSha256 } : {}),
            }),
      }, null, 2)}\n`
      : `live evidence ${key}`;
    const artifact = await writeArtifact(sourceRoot, relativePath, liveContent);
    const signaturePath = `signatures/${key}.sig`;
    await writeArtifact(sourceRoot, signaturePath, `signature ${key}`);
    evidence.id = `signed-report-${key}`;
    evidence.artifact = relativePath;
    evidence.sha256 = artifact.sha256;
    evidence.signature = signaturePath;
    evidence.signedBy = `owner-${key}`;
    evidence.acceptedAtUtc = '2026-07-24T00:00:00Z';
    evidence.result = 'pass';
  }

  for (const relativePath of dossier.retainedProductionDossierArtifacts) {
    if (relativePath === 'production-acceptance-dossier.json') continue;
    if (options.missingRetainedArtifact === relativePath) continue;
    await writeArtifact(sourceRoot, relativePath, `retained artifact ${relativePath}`);
  }
  if (options.duplicateRetainedArtifactSource) {
    await writeArtifact(join(sourceRoot, 'duplicate-source'), options.duplicateRetainedArtifactSource, 'duplicate source');
  }
  if (options.deleteLiveAcceptanceEvidence) {
    delete dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport;
  }
  if (options.extraLiveAcceptanceEvidence) {
    dossier.liveAcceptanceEvidenceRequired.unapprovedLiveReport = {
      id: 'signed-report-unapprovedLiveReport',
      artifact: 'live/unapprovedLiveReport.tar.zst',
      sha256: sha256('live evidence unapprovedLiveReport'),
      signature: 'signatures/unapprovedLiveReport.sig',
      signedBy: 'owner-unapprovedLiveReport',
      acceptedAtUtc: '2026-07-24T00:00:00Z',
      result: 'pass',
    };
  }
  if (options.deleteRetainedProductionDossierArtifact) {
    dossier.retainedProductionDossierArtifacts = dossier.retainedProductionDossierArtifacts.filter(
      (artifact) => artifact !== 'packet-path-and-ipsec-evidence.tar.zst',
    );
  }
  if (options.extraRetainedProductionDossierArtifact) {
    dossier.retainedProductionDossierArtifacts.push('unapproved-retained-evidence.tar.zst');
  }

  const dossierPath = join(root, 'production-acceptance-dossier.site.json');
  await writeFile(dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  return { root, sourceRoot, outputDirectory, dossierPath, dossier };
}

test('production dossier artifact-set assembler source-locks custody orchestration and secret-name rejection', () => {
  assert.match(sourceText, /secure-transmission\.production-dossier-artifact-set-assembly\.v1/u);
  assert.match(sourceText, /verify-production-dossier-artifact-custody\.ps1/u);
  assert.match(sourceText, /retainedProductionDossierArtifacts/u);
  assert.match(sourceText, /production-dossier-contract\.mjs/u);
  assert.match(sourceText, /requiredStaticGuardEvidence/u);
  assert.match(sourceText, /requiredLiveEvidence/u);
  assert.match(sourceText, /requiredRetainedProductionDossierArtifacts/u);
  assert.match(sourceText, /assertExactProductionDossierArtifactContract/u);
  assert.match(sourceText, /keys must exactly match the shared production dossier contract/u);
  assert.match(sourceText, /list must exactly match the shared production dossier contract/u);
  assert.match(sourceText, /staticGuardEvidenceRequired/u);
  assert.match(sourceText, /liveAcceptanceEvidenceRequired/u);
  assert.match(sourceText, /duplicate source matches for required production dossier artifact/u);
  assert.match(sourceText, /forbiddenSecretBundlePattern/u);
  assert.match(sourceText, /--allow-non-production-source-directories/u);
  assert.match(sourceText, /nonProductionSourceDirectoryPattern/u);
  assert.match(sourceText, /local-proof-pack-\[\^\/\]\+/u);
  assert.match(sourceText, /commissioned production artifact staging directories/u);
  assert.match(sourceText, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(sourceText, /\(\?!\[a-z0-9\]\)/u);
  assert.match(sourceText, /secure-transmission\.signature-verification-report\.v1/u);
  assert.match(sourceText, /signatureVerificationReport/u);
  assert.match(sourceText, /collectSemanticEvidenceArtifactsFromLiveReports/u);
  assert.match(sourceText, /evidenceArtifacts/u);
  assert.match(sourceText, /must be a JSON report retaining evidenceArtifacts/u);
  assert.match(sourceText, /evidenceArtifacts must be an object/u);
  assert.match(sourceText, /evidenceArtifacts must retain at least one semantic artifact/u);
  assert.match(sourceText, /evidenceArtifactSha256/u);
  assert.match(sourceText, /evidenceArtifactSha256 keys must exactly match evidenceArtifacts keys/u);
  assert.match(sourceText, /nonProductionSemanticArtifactReferencePattern/u);
  assert.match(sourceText, /derived production dossier artifact '\$\{artifact\.path\}' sha256 does not match live report evidenceArtifactSha256/u);
  assert.match(sourceText, /must not reference the live report artifact itself/u);
  assert.match(sourceText, /liveEvidenceSemanticArtifact/u);
  assert.match(sourceText, /derived_semantic_evidence_artifact_count/u);
  assert.match(sourceText, /Production dossier artifact-set assembly and custody-verifier orchestration only/u);
});

test('production dossier artifact-set assembler rejects missing shared-contract live evidence before copying', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    deleteLiveAcceptanceEvidence: true,
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /missing live acceptance evidence: windowsClientProductionPromotionReport/u,
  );
});

test('production dossier artifact-set assembler rejects unknown shared-contract live evidence before copying', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    extraLiveAcceptanceEvidence: true,
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /contains unknown live acceptance evidence: unapprovedLiveReport/u,
  );
});

test('production dossier artifact-set assembler rejects retained artifact contract drift before copying', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    deleteRetainedProductionDossierArtifact: true,
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /missing retained production dossier artifact: packet-path-and-ipsec-evidence\.tar\.zst/u,
  );
});

test('production dossier artifact-set assembler rejects unknown retained artifact contract entries before copying', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    extraRetainedProductionDossierArtifact: true,
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /contains unknown retained production dossier artifact: unapproved-retained-evidence\.tar\.zst/u,
  );
});

test('production dossier artifact-set assembler copies every referenced artifact and runs custody verification', async () => {
  const { sourceRoot, outputDirectory, dossierPath, dossier } = await makeCompletedDossierFixture();
  const result = await assembleProductionDossierArtifactSet({
    dossierPath,
    sourceDirectories: [sourceRoot],
    outputDirectory,
    custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
    custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
    requireNoSentinels: true,
  });

  assert.equal(result.kind, 'secure-transmission.production-dossier-artifact-set-assembly.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.custody_verification.result, 'pass');
  assert.equal(result.custody_verification.static_guard_evidence_count, 26);
  assert.equal(result.custody_verification.live_acceptance_evidence_count, 24);
  assert.equal(result.custody_verification.retained_dossier_artifact_count, 52);
  assert.equal(result.custody_verification.signature_artifact_count, 24);
  assert.ok(result.copied_artifact_count >= 100);
  assert.equal(result.expected_artifact_count, result.copied_artifact_count);
  assert.ok(result.copied_artifacts.some((artifact) => artifact.artifact === 'production-acceptance-dossier.json'));
  assert.equal(dossier.retainedProductionDossierArtifacts.length, 52);

  const outputPath = join(outputDirectory, 'production-dossier-artifact-set-assembly.json');
  await writeAssemblyResult(outputPath, result);
  const written = JSON.parse(await readFile(outputPath, 'utf8'));
  assert.equal(written.custody_verification.retained_dossier_artifact_count, 52);
});

test('production dossier artifact-set assembler copies semantic evidence artifacts referenced by live report JSON', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    semanticLiveReportName: 'strongSwanIpsecTargetPacketPathReport',
  });
  const result = await assembleProductionDossierArtifactSet({
    dossierPath,
    sourceDirectories: [sourceRoot],
    outputDirectory,
    custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
    custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
    requireNoSentinels: true,
  });

  assert.equal(result.result, 'pass');
  assert.equal(result.derived_semantic_evidence_artifact_count, 24);
  assert.ok(
    result.copied_artifacts.some(
      (artifact) =>
        artifact.artifact ===
        'semantic-evidence/strongSwanIpsecTargetPacketPathReport/retained-report-evidence.json',
    ),
  );
});

test('production dossier artifact-set assembler rejects live reports without evidenceArtifacts', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    omitEvidenceArtifactsLiveReportName: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /live evidence report 'live\/strongSwanIpsecTargetPacketPathReport\.json' evidenceArtifacts must be an object/u,
  );
});

test('production dossier artifact-set assembler rejects live reports without evidenceArtifactSha256', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    omitSemanticEvidenceArtifactSha256LiveReportName: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /live evidence report 'live\/strongSwanIpsecTargetPacketPathReport\.json' evidenceArtifactSha256 must be an object/u,
  );
});

test('production dossier artifact-set assembler rejects stale semantic evidenceArtifactSha256 keys', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    extraSemanticEvidenceArtifactSha256LiveReportName: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /live evidence report 'live\/strongSwanIpsecTargetPacketPathReport\.json' evidenceArtifactSha256 contains unknown semantic artifact 'staleRetainedEvidence'/u,
  );
});

test('production dossier artifact-set assembler rejects missing semantic evidenceArtifactSha256 keys', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    missingSemanticEvidenceArtifactSha256NameLiveReportName: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /live evidence report 'live\/strongSwanIpsecTargetPacketPathReport\.json' evidenceArtifactSha256 is missing semantic artifact 'retainedReportEvidence'/u,
  );
});

test('production dossier artifact-set assembler rejects semantic evidence artifact SHA-256 drift', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    mismatchedSemanticEvidenceArtifactSha256LiveReportName: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /derived production dossier artifact 'semantic-evidence\/strongSwanIpsecTargetPacketPathReport\/retained-report-evidence\.json' sha256 does not match live report evidenceArtifactSha256/u,
  );
});

test('production dossier artifact-set assembler rejects static or demo semantic evidence artifacts', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    staticOrDemoSemanticEvidenceArtifactLiveReportName: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /appears to reference static guard, demo, proof-pack, commissioning, example, spike, or test-evidence material/u,
  );
});

test('production dossier artifact-set assembler rejects non-JSON live reports that cannot retain semantic evidenceArtifacts', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    bundleLiveReportName: 'strongSwanIpsecTargetPacketPathReport',
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /live evidence report 'live\/strongSwanIpsecTargetPacketPathReport\.tar\.zst' must be a JSON report retaining evidenceArtifacts/u,
  );
});

test('production dossier artifact-set assembler rejects semantic evidence artifacts that reference the live report itself', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    semanticLiveReportName: 'strongSwanIpsecTargetPacketPathReport',
    selfReferentialSemanticEvidenceArtifact: true,
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /live evidence report 'live\/strongSwanIpsecTargetPacketPathReport\.json' semantic evidenceArtifacts\.retainedReportEvidence must not reference the live report artifact itself/u,
  );
});

test('production dossier artifact-set assembler fails when a referenced artifact is missing', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    missingRetainedArtifact: 'packet-path-and-ipsec-evidence.tar.zst',
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /missing required production dossier artifact 'packet-path-and-ipsec-evidence\.tar\.zst'/u,
  );
});

test('production dossier artifact-set assembler fails on duplicate exact source matches', async () => {
  const { root, sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture();
  const duplicateSourceRoot = join(root, 'duplicate-source-root');
  await writeArtifact(duplicateSourceRoot, 'packet-path-and-ipsec-evidence.tar.zst', 'duplicate exact source');

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot, duplicateSourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /duplicate source matches for required production dossier artifact 'packet-path-and-ipsec-evidence\.tar\.zst'/u,
  );
});

test('production dossier artifact-set assembler rejects non-production source directories by default', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    sourceRootRelativePath: 'local-proof-pack-20260725T000000Z',
  });

  await assert.rejects(
    assembleProductionDossierArtifactSet({
      dossierPath,
      sourceDirectories: [sourceRoot],
      outputDirectory,
      custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
      custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
      requireNoSentinels: true,
    }),
    /source directories must be commissioned production artifact staging directories/u,
  );
});

test('production dossier artifact-set assembler allows non-production source directories only with explicit override', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture({
    sourceRootRelativePath: 'test-evidence',
  });

  const result = await assembleProductionDossierArtifactSet({
    dossierPath,
    sourceDirectories: [sourceRoot],
    outputDirectory,
    custodyVerifierPath: fileURLToPath(new URL('../assurance/verify-production-dossier-artifact-custody.ps1', import.meta.url)),
    custodyOutputPath: join(outputDirectory, 'custody-verification.json'),
    requireNoSentinels: true,
    allowNonProductionSourceDirectories: true,
  });

  assert.equal(result.result, 'pass');
  assert.equal(result.custody_verification.result, 'pass');
});

test('production dossier artifact-set assembler CLI writes an assembly report', async () => {
  const { sourceRoot, outputDirectory, dossierPath } = await makeCompletedDossierFixture();
  const scriptPath = fileURLToPath(new URL('../assurance/assemble-production-dossier-artifact-set.mjs', import.meta.url));
  const assemblyOutputPath = join(outputDirectory, 'assembly-result.json');
  const { stdout } = await execFileAsync('node', [
    scriptPath,
    '--dossier',
    dossierPath,
    '--source-directory',
    sourceRoot,
    '--output-directory',
    outputDirectory,
    '--custody-output',
    join(outputDirectory, 'custody-result.json'),
    '--assembly-output',
    assemblyOutputPath,
    '--require-no-sentinels',
  ]);
  const result = JSON.parse(stdout);
  assert.equal(result.result, 'pass');
  const written = JSON.parse(await readFile(assemblyOutputPath, 'utf8'));
  assert.equal(written.kind, 'secure-transmission.production-dossier-artifact-set-assembly.v1');
});
