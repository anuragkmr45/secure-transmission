import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/verify-production-dossier-signer-policy.ps1', import.meta.url));
const dossierExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-acceptance-dossier.example.json', import.meta.url),
);
const policyExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-dossier-signer-policy.example.json', import.meta.url),
);

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

function principalForRole(role) {
  return `${role}@example.invalid`;
}

async function makeCompletedInputs(options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'st-dossier-signer-policy-'));
  const dossier = JSON.parse(await readFile(dossierExamplePath, 'utf8'));
  const policy = JSON.parse(await readFile(policyExamplePath, 'utf8'));
  const now = new Date();
  const acceptedAt = options.staleEvidence
    ? new Date(now.getTime() - 90 * 24 * 60 * 60 * 1000).toISOString()
    : now.toISOString();

  dossier.site.siteId = 'site-prod-001';
  dossier.site.acceptanceEvidenceId = 'signed-acceptance-20260724-001';
  dossier.site.acceptanceEvidenceManifestSha256 = 'a'.repeat(64);
  dossier.site.customerChangeRecordId = 'change-20260724-001';
  dossier.site.acceptedAtUtc = now.toISOString();
  dossier.releaseCandidate.releaseVersion = '2026.07.24-prod-candidate';
  dossier.releaseCandidate.sourceRevision = 'abcdef1234567890';
  dossier.releaseCandidate.chartPackageSha256 = 'b'.repeat(64);
  dossier.releaseCandidate.offlineBundleId = 'offline-bundle-20260724';
  dossier.releaseCandidate.offlineBundleSha256 = 'c'.repeat(64);
  dossier.releaseCandidate.demoEvidenceManifestSha256 = 'd'.repeat(64);

  policy.siteId = dossier.site.siteId;
  policy.maximumEvidenceAgeDays = 45;
  for (const role of Object.keys(policy.ownerPrincipalsByRole)) {
    policy.ownerPrincipalsByRole[role] = [principalForRole(role)];
  }
  if (options.duplicatePrincipalWithinRole) {
    policy.ownerPrincipalsByRole.customerOwner = [principalForRole('customerOwner'), principalForRole('customerOwner')];
  }
  if (options.duplicatePrincipalAcrossRoles) {
    policy.ownerPrincipalsByRole.securityOwner = [principalForRole('customerOwner')];
  }

  for (const [name, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired)) {
    const roles = policy.liveEvidenceSignerRoles[name];
    assert.ok(roles, `missing mapping for ${name}`);
    evidence.id =
      options.missingIdFor === name
        ? ''
        : options.duplicateIdFor === name
          ? 'signed-report-vpnHa300UserFailoverSoakReport'
          : `signed-report-${name}`;
    evidence.artifact =
      options.missingArtifactFor === name
        ? ''
        : options.duplicateArtifactFor === name
          ? 'live/vpnHa300UserFailoverSoakReport.json'
        : options.nonJsonArtifactFor === name
          ? `live/${name}.tar.zst`
        : options.staticOrDemoArtifactFor === name
          ? `test-evidence/${name}-guard.json`
        : options.secretLikeArtifactFor === name
          ? `live/${name}-client-bundle-private-key.pfx`
            : `live/${name}.json`;
    evidence.sha256 = digest(`live evidence ${name}`);
    evidence.signature =
      options.duplicateSignatureFor === name
        ? 'signatures/vpnHa300UserFailoverSoakReport.sig'
        : options.secretLikeSignatureFor === name
        ? `signatures/${name}-client-bundle-private-key.pfx`
        : options.staticOrDemoSignatureFor === name
        ? `test-evidence/${name}-signature-report.json`
        : `signatures/${name}.sig`;
    evidence.signedBy =
      options.wrongSignerFor === name ? 'unapproved@example.invalid' : principalForRole(roles[0]);
    evidence.acceptedAtUtc = options.staleEvidence === name ? acceptedAt : now.toISOString();
    evidence.result = 'pass';
  }

  for (const key of Object.keys(dossier.staticGuardEvidenceRequired)) {
    dossier.staticGuardEvidenceRequired[key] = `static/${key}.json`;
  }

  if (options.deleteLiveAcceptanceEvidence) {
    delete dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport;
  }
  if (options.extraLiveAcceptanceEvidence) {
    dossier.liveAcceptanceEvidenceRequired.unapprovedLiveReport = {
      id: 'signed-report-unapprovedLiveReport',
      artifact: 'live/unapprovedLiveReport.json',
      sha256: digest('live evidence unapprovedLiveReport'),
      signature: 'signatures/unapprovedLiveReport.sig',
      signedBy: principalForRole('securityOwner'),
      acceptedAtUtc: now.toISOString(),
      result: 'pass',
    };
  }
  if (options.deleteSignerPolicyLiveEvidenceMapping) {
    delete policy.liveEvidenceSignerRoles.windowsClientProductionPromotionReport;
  }
  if (options.extraSignerPolicyLiveEvidenceMapping) {
    policy.liveEvidenceSignerRoles.unapprovedLiveReport = ['securityOwner'];
  }

  const dossierPath = join(root, 'production-acceptance-dossier.site.json');
  const policyPath = join(root, 'production-dossier-signer-policy.site.json');
  await writeFile(dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  await writeFile(policyPath, `${JSON.stringify(policy, null, 2)}\n`);
  return { dossierPath, policyPath };
}

test('production dossier signer-policy verifier accepts approved report signers', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs();
  const { stdout } = await execFileAsync('powershell.exe', [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    scriptPath,
    '-DossierPath',
    dossierPath,
    '-SignerPolicyPath',
    policyPath,
  ]);

  const result = JSON.parse(stdout);
  assert.equal(result.kind, 'secure-transmission.production-dossier-signer-policy.verified.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.site_id, 'site-prod-001');
  assert.equal(result.owner_role_count, 8);
  assert.equal(result.approved_principal_count, 8);
  assert.equal(result.live_acceptance_evidence_count, 24);
  assert.equal(result.unique_live_evidence_ids, true);
  assert.equal(result.unique_live_evidence_artifact_names, true);
  assert.equal(result.unique_live_evidence_signature_references, true);
  assert.equal(result.duplicate_live_evidence_id_count, 0);
  assert.equal(result.duplicate_live_evidence_artifact_name_count, 0);
  assert.equal(result.duplicate_live_evidence_signature_reference_count, 0);
  assert.equal(result.forbidden_secret_bundle_live_evidence_artifact_name_count, 0);
  assert.equal(result.forbidden_secret_bundle_live_evidence_signature_reference_count, 0);
  assert.equal(result.forbidden_static_or_demo_live_evidence_artifact_name_count, 0);
  assert.equal(result.forbidden_static_or_demo_live_evidence_signature_reference_count, 0);
});

test('production dossier signer-policy verifier rejects unapproved signer', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    wrongSignerFor: 'windowsClientProductionPromotionReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /not permitted for roles/u,
  );
});

test('production dossier signer-policy verifier rejects stale evidence', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    staleEvidence: 'vpnHa300UserFailoverSoakReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /older than maximumEvidenceAgeDays/u,
  );
});

test('production dossier signer-policy verifier rejects duplicate principal inside a role', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    duplicatePrincipalWithinRole: true,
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /contains duplicate principal/u,
  );
});

test('production dossier signer-policy verifier rejects principal assigned to multiple roles', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    duplicatePrincipalAcrossRoles: true,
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /assigned to multiple owner roles/u,
  );
});

test('production dossier signer-policy verifier rejects secret-like live evidence artifact names', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    secretLikeArtifactFor: 'vpnHa300UserFailoverSoakReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u,
  );
});

test('production dossier signer-policy verifier rejects secret-like live evidence signature references', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    secretLikeSignatureFor: 'vpnHa300UserFailoverSoakReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /live evidence signature reference 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u,
  );
});

test('production dossier signer-policy verifier rejects static, demo, proof-pack, commissioning, or test-evidence artifacts in live evidence slots', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    staticOrDemoArtifactFor: 'vpnHa300UserFailoverSoakReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
});

test('production dossier signer-policy verifier rejects static, demo, proof-pack, commissioning, or test-evidence live evidence signature references', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    staticOrDemoSignatureFor: 'vpnHa300UserFailoverSoakReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /live evidence signature reference 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo,\s+proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
});

test('production dossier signer-policy verifier rejects missing live evidence ids', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    missingIdFor: 'vpnHa300UserFailoverSoakReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /live evidence 'vpnHa300UserFailoverSoakReport' has no id/u,
  );
});

test('production dossier signer-policy verifier rejects missing live evidence artifacts', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    missingArtifactFor: 'vpnHa300UserFailoverSoakReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /live evidence 'vpnHa300UserFailoverSoakReport' has no artifact/u,
  );
});

test('production dossier signer-policy verifier rejects non-JSON live evidence artifacts', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    nonJsonArtifactFor: 'vpnHa300UserFailoverSoakReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' must be a JSON report retaining evidenceArtifacts/u,
  );
});

test('production dossier signer-policy verifier rejects missing shared-contract live evidence entries', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /missing live acceptance evidence 'windowsClientProductionPromotionReport'/u,
  );
});

test('production dossier signer-policy verifier rejects unknown shared-contract live evidence entries', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /contains unknown live acceptance evidence 'unapprovedLiveReport'/u,
  );
});

test('production dossier signer-policy verifier rejects missing shared-contract signer mappings', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    deleteSignerPolicyLiveEvidenceMapping: true,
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /missing signer policy live evidence mapping 'windowsClientProductionPromotionReport'/u,
  );
});

test('production dossier signer-policy verifier rejects unknown shared-contract signer mappings', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    extraSignerPolicyLiveEvidenceMapping: true,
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /contains unknown signer policy live evidence mapping 'unapprovedLiveReport'/u,
  );
});

test('production dossier signer-policy verifier rejects duplicate live evidence ids', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    duplicateIdFor: 'externalPostgresHaRestoreReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /duplicate live evidence id: signed-report-vpnHa300UserFailoverSoakReport/u,
  );
});

test('production dossier signer-policy verifier rejects duplicate live evidence artifacts', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    duplicateArtifactFor: 'externalPostgresHaRestoreReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /duplicate live evidence artifact name: live\/vpnHa300UserFailoverSoakReport\.json/u,
  );
});

test('production dossier signer-policy verifier rejects duplicate live evidence signature references', async () => {
  const { dossierPath, policyPath } = await makeCompletedInputs({
    duplicateSignatureFor: 'externalPostgresHaRestoreReport',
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
      '-SignerPolicyPath',
      policyPath,
    ]),
    /duplicate live evidence signature reference: signatures\/vpnHa300UserFailoverSoakReport\.sig/u,
  );
});

test('production dossier signer-policy verifier source locks report-role mapping, placeholder rejection, uniqueness, and secret-name custody', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.production-dossier-signer-policy\.verified\.v1/u);
  assert.match(source, /maximumEvidenceAgeDays/u);
  assert.match(source, /CHANGE_ME/u);
  assert.match(source, /PENDING_ACCEPTANCE/u);
  assert.match(source, /not permitted for roles/u);
  assert.match(source, /contains duplicate principal/u);
  assert.match(source, /assigned to multiple owner roles/u);
  assert.match(source, /signedApprovalsRequired/u);
  assert.match(source, /expectedLiveAcceptanceEvidence/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /signer policy live evidence mapping/u);
  assert.match(source, /duplicate live evidence id/u);
  assert.match(source, /duplicate_live_evidence_artifact_name_count/u);
  assert.match(source, /unique_live_evidence_signature_references/u);
  assert.match(source, /Test-SignerPolicyEvidenceSecretBundleName/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /forbidden_secret_bundle_live_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_live_evidence_signature_reference_count/u);
  assert.match(source, /Test-SignerPolicyEvidenceLooksStaticOrDemo/u);
  assert.match(source, /forbidden_static_or_demo_live_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_live_evidence_signature_reference_count/u);
  assert.match(source, /static guard, demo, proof-pack, commissioning, example, or test-evidence/u);
  assert.match(source, /Assert-LiveEvidenceArtifactNameIsJsonReport/u);
  assert.match(source, /must be a JSON report retaining evidenceArtifacts/u);
  assert.match(source, /non-empty unique report id, JSON report artifact name, and signature reference/u);
});
