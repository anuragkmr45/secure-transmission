import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/write-production-dossier-signature-report-set.ps1', import.meta.url));
const dossierExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-acceptance-dossier.example.json', import.meta.url),
);
const generationExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-dossier-signature-report-generation.example.json', import.meta.url),
);

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

function semanticArtifactRelativePath(name, options = {}) {
  if (options.staticOrDemoSemanticArtifactFor === name) return `test-evidence/${name}-semantic.json`;
  if (options.secretLikeSemanticArtifactFor === name) return `semantic-evidence/${name}/client-bundle-private-key.pfx`;
  if (options.selfReferentialSemanticArtifactFor === name) return `live/${name}.json`;
  return `semantic-evidence/${name}/retained-report-evidence.json`;
}

function semanticArtifactContent(name) {
  return `semantic evidence artifact-ok ${name}`;
}

async function writeFakeVerifier(root) {
  const verifier = join(root, 'fake-verifier.mjs');
  await writeFile(
    verifier,
    `import { readFileSync } from 'node:fs';
const [artifact, signature, keyId] = process.argv.slice(2);
if (!artifact || !signature || !keyId) process.exit(10);
if (!readFileSync(artifact, 'utf8').includes('artifact-ok')) process.exit(11);
if (!readFileSync(signature, 'utf8').includes(keyId)) process.exit(12);
process.stdout.write('verified');
`,
  );
  return verifier;
}

async function writeMismatchedReportWriter(root, fieldName, fieldValue) {
  const writer = join(root, 'mismatched-report-writer.ps1');
  await writeFile(
    writer,
    `[CmdletBinding()]
param(
  [string]$ArtifactRoot,
  [string]$ArtifactPath,
  [string]$SignatureArtifactPath,
  [string]$OutputPath,
  [string]$SiteId,
  [string]$EvidenceName,
  [string]$EvidenceId,
  [string]$SignedBy,
  [string]$KeyId,
  [string]$VerificationTool,
  [string]$VerifierPath,
  [int]$VerifierTimeoutSeconds = 120,
  [string]$ExpectedArtifactSha256,
  [string]$ExpectedSignatureSha256,
  [string]$VerifierArgumentsJson = '[]'
)
$ErrorActionPreference = 'Stop'
function Convert-RelativeArtifactPath([string]$Path, [string]$Root) {
  $rootFullPath = [IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
  $fullPath = [IO.Path]::GetFullPath($Path)
  return $fullPath.Substring($rootFullPath.Length).TrimStart([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar).Replace([IO.Path]::DirectorySeparatorChar, '/')
}
$signatureSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $SignatureArtifactPath).Hash.ToLowerInvariant()
$report = [pscustomobject]@{
  kind = 'secure-transmission.signature-verification-report.v1'
  siteId = $SiteId
  evidenceName = $EvidenceName
  evidenceId = $EvidenceId
  artifact = Convert-RelativeArtifactPath $ArtifactPath $ArtifactRoot
  artifactSha256 = $ExpectedArtifactSha256.ToLowerInvariant()
  signatureArtifact = Convert-RelativeArtifactPath $SignatureArtifactPath $ArtifactRoot
  signatureSha256 = $signatureSha256
  signedBy = $SignedBy
  keyId = $KeyId
  verificationTool = $VerificationTool
  verifiedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
  verifier = [pscustomobject]@{
    executable = $VerifierPath
    arguments = @()
    exitCode = 0
    stdoutSha256 = '${'0'.repeat(64)}'
    stderrSha256 = '${'0'.repeat(64)}'
  }
  result = 'pass'
}
$report.${fieldName} = '${fieldValue}'
$parent = Split-Path -Parent $OutputPath
if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
$json = $report | ConvertTo-Json -Depth 20
$json | Set-Content -LiteralPath $OutputPath -Encoding UTF8
$report | ConvertTo-Json -Depth 20 -Compress
`,
  );
  return writer;
}

async function writeArtifact(root, relativePath, content) {
  const fullPath = join(root, relativePath);
  await mkdir(join(fullPath, '..'), { recursive: true });
  await writeFile(fullPath, content);
  return digest(content);
}

function liveReportContent(name, options = {}) {
  const semanticRelativePath = semanticArtifactRelativePath(name, options);
  const semanticSha256 = options.mismatchedEvidenceArtifactSha256
    ? 'f'.repeat(64)
    : digest(semanticArtifactContent(name));
  return `${JSON.stringify({
    kind: `secure-transmission.${name}.v1`,
    result: 'pass',
    verifierMarker: `artifact-ok ${name}`,
    ...(options.omitEvidenceArtifacts
      ? {}
      : { evidenceArtifacts: options.emptyEvidenceArtifacts ? {} : { retainedReportEvidence: semanticRelativePath } }),
    ...(options.omitEvidenceArtifactSha256 || options.omitEvidenceArtifacts || options.emptyEvidenceArtifacts
      ? {}
      : {
          evidenceArtifactSha256: {
            retainedReportEvidence: semanticSha256,
            ...(options.extraEvidenceArtifactSha256 ? { staleRetainedEvidence: 'a'.repeat(64) } : {}),
          },
        }),
  }, null, 2)}\n`;
}

async function makeCompletedInputs(options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'st-signature-report-set-'));
  const artifactRoot = join(root, 'artifacts');
  await mkdir(artifactRoot, { recursive: true });
  const dossier = JSON.parse(await readFile(dossierExamplePath, 'utf8'));
  const generation = JSON.parse(await readFile(generationExamplePath, 'utf8'));
  const verifier = await writeFakeVerifier(root);
  const now = new Date().toISOString();

  dossier.site.siteId = 'site-prod-001';
  dossier.site.acceptanceEvidenceId = 'signed-acceptance-20260724-001';
  dossier.site.acceptanceEvidenceManifestSha256 = 'a'.repeat(64);
  dossier.site.customerChangeRecordId = 'change-20260724-001';
  dossier.site.acceptedAtUtc = now;
  dossier.releaseCandidate.releaseVersion = '2026.07.24-prod-candidate';
  dossier.releaseCandidate.sourceRevision = 'abcdef1234567890';
  dossier.releaseCandidate.chartPackageSha256 = 'b'.repeat(64);
  dossier.releaseCandidate.offlineBundleId = 'offline-bundle-20260724';
  dossier.releaseCandidate.offlineBundleSha256 = 'c'.repeat(64);
  dossier.releaseCandidate.demoEvidenceManifestSha256 = 'd'.repeat(64);

  generation.siteId = dossier.site.siteId;
  generation.verifierDefaults = {
    verificationTool: 'node-test-verifier',
    verifierPath: options.staticOrDemoVerifierPath
      ? 'C:\\site\\test-evidence\\signature-verifier.exe'
      : options.secretLikeVerifierPath
        ? 'C:\\site\\verifiers\\private-key-export-verifier.exe'
        : process.execPath,
    verifierArgumentsJson: options.staticOrDemoVerifierArgument
      ? JSON.stringify([verifier, '--policy', 'test-evidence/signature-verifier-policy.json', '{artifact}', '{signature}', '{keyId}'])
      : options.secretLikeVerifierArgument
        ? JSON.stringify([verifier, '--key', 'site-private-key-export.pem', '{artifact}', '{signature}', '{keyId}'])
        : JSON.stringify([verifier, '{artifact}', '{signature}', '{keyId}']),
    verifierTimeoutSeconds: 60,
  };

  for (const key of Object.keys(dossier.staticGuardEvidenceRequired)) {
    dossier.staticGuardEvidenceRequired[key] = `static/${key}.json`;
  }

  for (const [name, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired)) {
    const keyId = `key-${name}`;
    const artifact =
      options.duplicateArtifactFor === name
        ? 'live/vpnHa300UserFailoverSoakReport.json'
        : options.bundleArtifactFor === name
          ? `live/${name}.tar.zst`
        : options.staticOrDemoArtifactFor === name
          ? `test-evidence/${name}-guard.json`
        : options.secretLikeArtifactFor === name
          ? `live/${name}-client-bundle-private-key.pfx`
          : `live/${name}.json`;
    const signatureArtifact =
      options.duplicateSignatureArtifactFor === name
        ? 'detached-signatures/vpnHa300UserFailoverSoakReport.sig'
        : options.staticOrDemoSignatureArtifactFor === name
          ? `test-evidence/${name}.sig`
        : options.secretLikeSignatureArtifactFor === name
          ? `detached-signatures/${name}-client-bundle-private-key.pfx`
          : `detached-signatures/${name}.sig`;
    const reportArtifact =
      options.duplicateReportOutputFor === name
        ? 'signature-reports/vpnHa300UserFailoverSoakReport.json'
        : options.staticOrDemoReportOutputFor === name
          ? `test-evidence/${name}-signature-report.json`
        : options.secretLikeReportOutputFor === name
          ? `signature-reports/${name}-client-bundle-private-key.pfx`
          : `signature-reports/${name}.json`;
    if (
      options.duplicateArtifactFor !== name &&
      options.bundleArtifactFor !== name &&
      options.omitEvidenceArtifactsFor !== name &&
      options.emptyEvidenceArtifactsFor !== name &&
      options.selfReferentialSemanticArtifactFor !== name
    ) {
      await writeArtifact(
        artifactRoot,
        semanticArtifactRelativePath(name, {
          staticOrDemoSemanticArtifactFor: options.staticOrDemoSemanticArtifactFor,
          secretLikeSemanticArtifactFor: options.secretLikeSemanticArtifactFor,
        }),
        semanticArtifactContent(name),
      );
    }
    const artifactSha256 =
      options.duplicateArtifactFor === name
        ? digest(liveReportContent('vpnHa300UserFailoverSoakReport'))
        : await writeArtifact(
            artifactRoot,
            artifact,
            options.bundleArtifactFor === name
              ? `artifact-ok ${name}`
              : liveReportContent(name, {
                  omitEvidenceArtifacts: options.omitEvidenceArtifactsFor === name,
                  emptyEvidenceArtifacts: options.emptyEvidenceArtifactsFor === name,
                  omitEvidenceArtifactSha256: options.omitEvidenceArtifactSha256For === name,
                  mismatchedEvidenceArtifactSha256: options.mismatchedEvidenceArtifactSha256For === name,
                  extraEvidenceArtifactSha256: options.extraEvidenceArtifactSha256For === name,
                  staticOrDemoSemanticArtifactFor: options.staticOrDemoSemanticArtifactFor,
                  secretLikeSemanticArtifactFor: options.secretLikeSemanticArtifactFor,
                  selfReferentialSemanticArtifactFor: options.selfReferentialSemanticArtifactFor,
                }),
          );
    if (options.duplicateSignatureArtifactFor !== name) {
      await writeArtifact(
        artifactRoot,
        signatureArtifact,
        options.badSignatureFor === name ? `wrong-key ${name}` : `detached signature ${keyId}`,
      );
    }
    evidence.id = `signed-report-${name}`;
    evidence.artifact = artifact;
    evidence.sha256 = artifactSha256;
    evidence.signature = reportArtifact;
    evidence.signedBy = `${name}@example.invalid`;
    evidence.acceptedAtUtc = now;
    evidence.result = 'pass';
    generation.reports[name] = {
      signatureArtifact,
      keyId,
    };
  }

  if (options.missingReportFor) {
    delete generation.reports[options.missingReportFor];
  }
  if (options.extraReport) {
    generation.reports.unknownLiveEvidenceReport = {
      signatureArtifact: 'detached-signatures/unknown.sig',
      keyId: 'key-unknown',
    };
  }
  if (options.deleteLiveEvidenceAndManifest) {
    delete dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport;
    delete generation.reports.windowsClientProductionPromotionReport;
  }
  if (options.extraLiveEvidenceAndManifest) {
    dossier.liveAcceptanceEvidenceRequired.unapprovedLiveReport = {
      id: 'signed-report-unapprovedLiveReport',
      artifact: 'live/unapprovedLiveReport.json',
      sha256: digest('artifact-ok unapprovedLiveReport'),
      signature: 'signature-reports/unapprovedLiveReport.json',
      signedBy: 'unapprovedLiveReport@example.invalid',
      acceptedAtUtc: now,
      result: 'pass',
    };
    generation.reports.unapprovedLiveReport = {
      signatureArtifact: 'detached-signatures/unapprovedLiveReport.sig',
      keyId: 'key-unapprovedLiveReport',
    };
  }

  const dossierPath = join(root, 'production-acceptance-dossier.site.json');
  const generationManifestPath = join(root, 'production-dossier-signature-report-generation.site.json');
  const outputPath = join(root, 'batch-result.json');
  await writeFile(dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  await writeFile(generationManifestPath, `${JSON.stringify(generation, null, 2)}\n`);
  return { root, artifactRoot, dossierPath, generationManifestPath, outputPath };
}

async function runBatch(inputs, options = {}) {
  const args = [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    scriptPath,
    '-DossierPath',
    inputs.dossierPath,
    '-GenerationManifestPath',
    inputs.generationManifestPath,
    '-ArtifactRoot',
    inputs.artifactRoot,
    '-OutputPath',
    inputs.outputPath,
  ];
  if (options.writerPath) {
    args.push('-WriterPath', options.writerPath);
  }
  const { stdout } = await execFileAsync('powershell.exe', args);
  return JSON.parse(stdout);
}

test('signature report set writer generates one retained report for every live dossier evidence record', async () => {
  const inputs = await makeCompletedInputs();
  const result = await runBatch(inputs);
  assert.equal(result.kind, 'secure-transmission.production-dossier-signature-report-set.generated.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.site_id, 'site-prod-001');
  assert.equal(result.live_acceptance_evidence_count, 24);
  assert.equal(result.generated_signature_report_count, 24);
  assert.equal(result.unique_live_evidence_artifact_paths, true);
  assert.equal(result.unique_detached_signature_artifact_paths, true);
  assert.equal(result.unique_signature_report_output_paths, true);
  assert.equal(result.duplicate_live_evidence_artifact_path_count, 0);
  assert.equal(result.duplicate_detached_signature_artifact_path_count, 0);
  assert.equal(result.duplicate_signature_report_output_path_count, 0);
  assert.equal(result.forbidden_secret_bundle_live_evidence_artifact_name_count, 0);
  assert.equal(result.forbidden_secret_bundle_detached_signature_artifact_name_count, 0);
  assert.equal(result.forbidden_secret_bundle_signature_report_output_name_count, 0);
  assert.equal(result.forbidden_static_or_demo_live_evidence_artifact_name_count, 0);
  assert.equal(result.forbidden_static_or_demo_detached_signature_artifact_name_count, 0);
  assert.equal(result.forbidden_static_or_demo_signature_report_output_name_count, 0);
  assert.equal(result.forbidden_secret_bundle_verifier_input_count, 0);
  assert.equal(result.forbidden_static_or_demo_verifier_input_count, 0);
  assert.ok(result.generated_signature_reports.every((report) => report.report.sha256.match(/^[a-f0-9]{64}$/u)));

  const retainedReport = JSON.parse(
    (await readFile(join(inputs.artifactRoot, 'signature-reports', 'vpnHa300UserFailoverSoakReport.json'), 'utf8')).replace(
      /^\uFEFF/u,
      '',
    ),
  );
  assert.equal(retainedReport.kind, 'secure-transmission.signature-verification-report.v1');
  assert.equal(retainedReport.evidenceName, 'vpnHa300UserFailoverSoakReport');
});

test('signature report set writer rejects missing live evidence manifest entries', async () => {
  const inputs = await makeCompletedInputs({ missingReportFor: 'windowsClientProductionPromotionReport' });
  await assert.rejects(
    runBatch(inputs),
    /missing signature report generation manifest live evidence\s+'windowsClientProductionPromotionReport'/u,
  );
});

test('signature report set writer rejects extra unknown manifest entries', async () => {
  const inputs = await makeCompletedInputs({ extraReport: true });
  await assert.rejects(
    runBatch(inputs),
    /contains unknown signature report generation manifest live evidence\s+'unknownLiveEvidenceReport'/u,
  );
});

test('signature report set writer rejects shared-contract live evidence removed from both inputs', async () => {
  const inputs = await makeCompletedInputs({ deleteLiveEvidenceAndManifest: true });
  await assert.rejects(
    runBatch(inputs),
    /missing live acceptance evidence 'windowsClientProductionPromotionReport'/u,
  );
});

test('signature report set writer rejects shared-contract live evidence added to both inputs', async () => {
  const inputs = await makeCompletedInputs({ extraLiveEvidenceAndManifest: true });
  await assert.rejects(
    runBatch(inputs),
    /contains unknown live acceptance evidence 'unapprovedLiveReport'/u,
  );
});

test('signature report set writer rejects verifier failure for any report', async () => {
  const inputs = await makeCompletedInputs({ badSignatureFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(runBatch(inputs), /signature report writer failed for 'vpnHa300UserFailoverSoakReport'/u);
});

test('signature report set writer rejects child writer report metadata drift', async () => {
  const inputs = await makeCompletedInputs();
  const writerPath = await writeMismatchedReportWriter(inputs.root, 'keyId', 'wrong-key-from-child-writer');
  await assert.rejects(
    runBatch(inputs, { writerPath }),
    /signature report writer returned keyId mismatch for 'threeControlPlaneApiFailoverReport'/u,
  );
});

test('signature report set writer rejects duplicate live evidence artifact paths before writing reports', async () => {
  const inputs = await makeCompletedInputs({ duplicateArtifactFor: 'externalPostgresHaRestoreReport' });
  await assert.rejects(
    runBatch(inputs),
    /duplicate live evidence artifact path: live\/vpnHa300UserFailoverSoakReport\.json/u,
  );
});

test('signature report set writer rejects non-JSON live evidence artifacts before writing reports', async () => {
  const inputs = await makeCompletedInputs({ bundleArtifactFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' must be a JSON report retaining evidenceArtifacts/u,
  );
});

test('signature report set writer rejects live evidence reports without semantic evidenceArtifacts before writing reports', async () => {
  const inputs = await makeCompletedInputs({ omitEvidenceArtifactsFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' must retain evidenceArtifacts/u,
  );
});

test('signature report set writer rejects live evidence reports without semantic evidenceArtifactSha256 before writing reports', async () => {
  const inputs = await makeCompletedInputs({ omitEvidenceArtifactSha256For: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' must retain evidenceArtifactSha256/u,
  );
});

test('signature report set writer rejects semantic evidence artifact SHA-256 drift before writing reports', async () => {
  const inputs = await makeCompletedInputs({ mismatchedEvidenceArtifactSha256For: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' semantic evidence artifact 'retainedReportEvidence' sha256\s+does not match evidenceArtifactSha256/u,
  );
});

test('signature report set writer rejects stale semantic evidenceArtifactSha256 keys before writing reports', async () => {
  const inputs = await makeCompletedInputs({ extraEvidenceArtifactSha256For: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' evidenceArtifactSha256 contains unknown semantic artifact\s+'staleRetainedEvidence'/u,
  );
});

test('signature report set writer rejects static or demo semantic evidence artifact paths before writing reports', async () => {
  const inputs = await makeCompletedInputs({ staticOrDemoSemanticArtifactFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /semantic evidence artifact 'vpnHa300UserFailoverSoakReport\/retainedReportEvidence' appears to reference static guard,[\s\S]*demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
});

test('signature report set writer rejects self-referential semantic evidence artifact paths before writing reports', async () => {
  const inputs = await makeCompletedInputs({ selfReferentialSemanticArtifactFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' semantic evidence artifact 'retainedReportEvidence' must not\s+point back to the live report itself/u,
  );
});

test('signature report set writer rejects duplicate detached signature artifact paths before writing reports', async () => {
  const inputs = await makeCompletedInputs({ duplicateSignatureArtifactFor: 'externalPostgresHaRestoreReport' });
  await assert.rejects(
    runBatch(inputs),
    /duplicate detached signature artifact path: detached-signatures\/vpnHa300UserFailoverSoakReport\.sig/u,
  );
});

test('signature report set writer rejects duplicate report output paths before writing reports', async () => {
  const inputs = await makeCompletedInputs({ duplicateReportOutputFor: 'externalPostgresHaRestoreReport' });
  await assert.rejects(
    runBatch(inputs),
    /duplicate signature report output path: signature-reports\/vpnHa300UserFailoverSoakReport\.json/u,
  );
});

test('signature report set writer rejects secret-like live evidence artifact names before writing reports', async () => {
  const inputs = await makeCompletedInputs({ secretLikeArtifactFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u,
  );
});

test('signature report set writer rejects static, demo, proof-pack, commissioning, or test-evidence live artifact names before writing reports', async () => {
  const inputs = await makeCompletedInputs({ staticOrDemoArtifactFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
});

test('signature report set writer rejects secret-like detached signature artifact names before writing reports', async () => {
  const inputs = await makeCompletedInputs({ secretLikeSignatureArtifactFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /detached signature artifact 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u,
  );
});

test('signature report set writer rejects static, demo, proof-pack, commissioning, or test-evidence detached signature artifact names before writing reports', async () => {
  const inputs = await makeCompletedInputs({ staticOrDemoSignatureArtifactFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /detached signature artifact 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
});

test('signature report set writer rejects secret-like report output names before writing reports', async () => {
  const inputs = await makeCompletedInputs({ secretLikeReportOutputFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /signature report output 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u,
  );
});

test('signature report set writer rejects static, demo, proof-pack, commissioning, or test-evidence report output names before writing reports', async () => {
  const inputs = await makeCompletedInputs({ staticOrDemoReportOutputFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(
    runBatch(inputs),
    /signature report output 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
});

test('signature report set writer rejects secret-like verifier paths before writing reports', async () => {
  const inputs = await makeCompletedInputs({ secretLikeVerifierPath: true });
  await assert.rejects(
    runBatch(inputs),
    /verifier path 'threeControlPlaneApiFailoverReport' implies PFX[\s\S]*exported-key material/u,
  );
  await assert.rejects(
    readFile(join(inputs.artifactRoot, 'signature-reports', 'threeControlPlaneApiFailoverReport.json'), 'utf8'),
    /ENOENT/u,
  );
});

test('signature report set writer rejects static, demo, proof-pack, commissioning, or test-evidence verifier paths before writing reports', async () => {
  const inputs = await makeCompletedInputs({ staticOrDemoVerifierPath: true });
  await assert.rejects(
    runBatch(inputs),
    /verifier path 'threeControlPlaneApiFailoverReport' appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
  await assert.rejects(
    readFile(join(inputs.artifactRoot, 'signature-reports', 'threeControlPlaneApiFailoverReport.json'), 'utf8'),
    /ENOENT/u,
  );
});

test('signature report set writer rejects secret-like verifier arguments before writing reports', async () => {
  const inputs = await makeCompletedInputs({ secretLikeVerifierArgument: true });
  await assert.rejects(
    runBatch(inputs),
    /verifier arguments 'threeControlPlaneApiFailoverReport' implies PFX[\s\S]*exported-key material/u,
  );
  await assert.rejects(
    readFile(join(inputs.artifactRoot, 'signature-reports', 'threeControlPlaneApiFailoverReport.json'), 'utf8'),
    /ENOENT/u,
  );
});

test('signature report set writer rejects static, demo, proof-pack, commissioning, or test-evidence verifier arguments before writing reports', async () => {
  const inputs = await makeCompletedInputs({ staticOrDemoVerifierArgument: true });
  await assert.rejects(
    runBatch(inputs),
    /verifier arguments 'threeControlPlaneApiFailoverReport' appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or[\s\S]*test-evidence material/u,
  );
  await assert.rejects(
    readFile(join(inputs.artifactRoot, 'signature-reports', 'threeControlPlaneApiFailoverReport.json'), 'utf8'),
    /ENOENT/u,
  );
});

test('signature report set writer source locks all-evidence generation controls', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.production-dossier-signature-report-set\.generated\.v1/u);
  assert.match(source, /production-dossier-signature-report-generation-manifest\.v1/u);
  assert.match(source, /write-production-dossier-signature-report\.ps1/u);
  assert.match(source, /expectedLiveAcceptanceEvidence/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /signature report generation manifest live evidence/u);
  assert.match(source, /ExpectedArtifactSha256/u);
  assert.match(source, /signature report writer returned evidenceName mismatch/u);
  assert.match(source, /signature report writer returned keyId mismatch/u);
  assert.match(source, /signature report writer returned signatureArtifact mismatch/u);
  assert.match(source, /pendingReports/u);
  assert.match(source, /Assert-LiveEvidenceReportHasSemanticArtifacts/u);
  assert.match(source, /must be a JSON report retaining evidenceArtifacts/u);
  assert.match(source, /must retain evidenceArtifacts/u);
  assert.match(source, /evidenceArtifacts must be an object/u);
  assert.match(source, /evidenceArtifacts must retain at least one semantic artifact/u);
  assert.match(source, /must retain evidenceArtifactSha256/u);
  assert.match(source, /evidenceArtifactSha256 must be an object/u);
  assert.match(source, /evidenceArtifactSha256 contains unknown semantic artifact/u);
  assert.match(source, /evidenceArtifactSha256 keys must exactly match evidenceArtifacts keys/u);
  assert.match(source, /has no valid evidenceArtifactSha256 binding/u);
  assert.match(source, /sha256 does not match evidenceArtifactSha256/u);
  assert.match(source, /must not point back to the live report itself/u);
  assert.match(source, /SHA-256-matched evidenceArtifactSha256 semantic artifact bindings/u);
  assert.match(source, /duplicate signature report output path/u);
  assert.match(source, /unique_signature_report_output_paths/u);
  assert.match(source, /forbidden_secret_bundle_signature_report_output_name_count/u);
  assert.match(source, /Test-SignatureReportSetSecretBundleName/u);
  assert.match(source, /Test-SignatureReportSetArtifactLooksStaticOrDemo/u);
  assert.match(source, /forbidden_static_or_demo_live_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_detached_signature_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_signature_report_output_name_count/u);
  assert.match(source, /forbidden_secret_bundle_verifier_input_count/u);
  assert.match(source, /forbidden_static_or_demo_verifier_input_count/u);
  assert.match(source, /Assert-NotStaticOrDemoVerifierInput/u);
  assert.match(source, /retained production verifier input/u);
  assert.match(source, /static guard, demo, proof-pack, commissioning, example, or test-evidence/u);
  assert.match(source, /Trust still depends on the site-approved verifier binaries/u);
});
