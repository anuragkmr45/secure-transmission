import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/verify-production-dossier-static-guard-evidence.ps1', import.meta.url));
const examplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-acceptance-dossier.example.json', import.meta.url),
);

async function writeArtifact(root, relativePath, content) {
  const fullPath = join(root, ...relativePath.split('/'));
  await mkdir(dirname(fullPath), { recursive: true });
  await writeFile(fullPath, content);
  return fullPath;
}

function completeTopLevelDossierFields(dossier) {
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

  for (const [key, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired)) {
    evidence.id = `signed-report-${key}`;
    evidence.artifact = `live/${key}.json`;
    evidence.sha256 = 'e'.repeat(64);
    evidence.signature = `signature-reports/${key}.json`;
    evidence.signedBy = `owner-${key}`;
    evidence.acceptedAtUtc = '2026-07-24T00:00:00Z';
    evidence.result = 'pass';
  }
}

async function makeCompletedDossier(options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'st-static-guard-evidence-'));
  const artifactRoot = join(root, 'artifacts');
  await mkdir(artifactRoot, { recursive: true });
  const dossier = JSON.parse(await readFile(examplePath, 'utf8'));
  completeTopLevelDossierFields(dossier);

  for (const key of Object.keys(dossier.staticGuardEvidenceRequired)) {
    const relativePath = `static/${key}.json`;
    let payload;
    if (key === 'localProofPackSummary') {
      payload = {
        kind: 'secure-transmission.local-proof-pack.v1',
        result: 'success',
      };
    } else if (key === 'demoEvidenceManifest') {
      payload = {
        kind: 'secure-transmission.demo-evidence-manifest.v1',
        artifacts: [],
      };
    } else {
      payload = {
        kind: `secure-transmission.${key}.evidence.v1`,
        result: options.failedStaticGuard === key ? 'fail' : 'pass',
        checks: [{ name: 'fixture guard passed', passed: options.failedStaticGuard !== key }],
      };
    }

    await writeArtifact(artifactRoot, relativePath, `${JSON.stringify(payload, null, 2)}\n`);
    dossier.staticGuardEvidenceRequired[key] = relativePath;
  }

  if (options.deleteStaticGuard) {
    delete dossier.staticGuardEvidenceRequired[options.deleteStaticGuard];
  }
  if (options.extraStaticGuard) {
    dossier.staticGuardEvidenceRequired[options.extraStaticGuard] = `static/${options.extraStaticGuard}.json`;
  }
  if (options.duplicateStaticGuardPathFor) {
    dossier.staticGuardEvidenceRequired[options.duplicateStaticGuardPathFor] =
      dossier.staticGuardEvidenceRequired.localProofPackSummary;
  }
  if (options.secretLikeStaticGuardPathFor) {
    const relativePath = `static/${options.secretLikeStaticGuardPathFor}-client-bundle-private-key.pfx`;
    await writeArtifact(
      artifactRoot,
      relativePath,
      `${JSON.stringify(
        {
          kind: `secure-transmission.${options.secretLikeStaticGuardPathFor}.evidence.v1`,
          result: 'pass',
          checks: [{ name: 'fixture guard passed', passed: true }],
        },
        null,
        2,
      )}\n`,
    );
    dossier.staticGuardEvidenceRequired[options.secretLikeStaticGuardPathFor] = relativePath;
  }

  const dossierPath = join(root, 'production-acceptance-dossier.site.json');
  await writeFile(dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  return { artifactRoot, dossierPath };
}

async function runVerifier(inputs) {
  const { stdout } = await execFileAsync('powershell.exe', [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    scriptPath,
    '-DossierPath',
    inputs.dossierPath,
    '-ArtifactRoot',
    inputs.artifactRoot,
  ]);
  return JSON.parse(stdout);
}

test('production dossier static guard evidence verifier accepts all completed static guard artifacts', async () => {
  const inputs = await makeCompletedDossier();
  const result = await runVerifier(inputs);
  assert.equal(result.kind, 'secure-transmission.production-dossier-static-guard-evidence.verified.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.static_guard_evidence_count, 26);
  assert.equal(result.unique_static_guard_evidence_artifact_paths, true);
  assert.equal(result.duplicate_static_guard_evidence_artifact_path_count, 0);
  assert.equal(result.forbidden_secret_bundle_static_guard_evidence_artifact_name_count, 0);
  assert.equal(result.static_guard_evidence.find((item) => item.name === 'localProofPackSummary').result, 'success');
  assert.equal(result.static_guard_evidence.find((item) => item.name === 'demoEvidenceManifest').result, 'recognized');
});

test('production dossier static guard evidence verifier rejects a failed static guard artifact', async () => {
  const inputs = await makeCompletedDossier({ failedStaticGuard: 'vpnHaTrafficAcceptanceGuard' });
  await assert.rejects(
    runVerifier(inputs),
    /static guard evidence 'vpnHaTrafficAcceptanceGuard' does not report pass or success/u,
  );
});

test('production dossier static guard evidence verifier rejects missing required static guard evidence', async () => {
  const inputs = await makeCompletedDossier({ deleteStaticGuard: 'windowsClientProductionPromotionGuard' });
  await assert.rejects(
    runVerifier(inputs),
    /missing static guard evidence 'windowsClientProductionPromotionGuard'/u,
  );
});

test('production dossier static guard evidence verifier rejects unknown static guard evidence', async () => {
  const inputs = await makeCompletedDossier({ extraStaticGuard: 'unapprovedStaticGuardEvidence' });
  await assert.rejects(
    runVerifier(inputs),
    /contains unknown static guard evidence 'unapprovedStaticGuardEvidence'/u,
  );
});

test('production dossier static guard evidence verifier rejects duplicate static guard artifact paths', async () => {
  const inputs = await makeCompletedDossier({ duplicateStaticGuardPathFor: 'vpnHaTrafficAcceptanceGuard' });
  await assert.rejects(
    runVerifier(inputs),
    /duplicate static guard evidence artifact path: static\/localProofPackSummary\.json/u,
  );
});

test('production dossier static guard evidence verifier rejects secret-like static guard artifact names', async () => {
  const inputs = await makeCompletedDossier({ secretLikeStaticGuardPathFor: 'vpnHaTrafficAcceptanceGuard' });
  await assert.rejects(
    runVerifier(inputs),
    /static guard evidence 'vpnHaTrafficAcceptanceGuard' artifact name implies PFX[\s\S]*exported-key material/u,
  );
});

test('production dossier static guard evidence verifier source locks local JSON pass checks and artifact custody controls', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.production-dossier-static-guard-evidence\.verified\.v1/u);
  assert.match(source, /expectedStaticGuardEvidence/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /targetPacketPathEvidenceBundleVerification/u);
  assert.match(source, /escapes ArtifactRoot/u);
  assert.match(source, /ConvertFrom-Json/u);
  assert.match(source, /CHANGE_ME/u);
  assert.match(source, /PENDING_ACCEPTANCE/u);
  assert.match(source, /does not report pass or success/u);
  assert.match(source, /Get-FileHash -Algorithm SHA256/u);
  assert.match(source, /Test-StaticGuardEvidenceSecretBundleName/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /duplicate_static_guard_evidence_artifact_path_count/u);
  assert.match(source, /forbidden_secret_bundle_static_guard_evidence_artifact_name_count/u);
  assert.match(source, /free of secret-bundle-like artifact names/u);
});
