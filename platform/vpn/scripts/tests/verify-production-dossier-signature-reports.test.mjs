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
const scriptPath = fileURLToPath(new URL('../assurance/verify-production-dossier-signature-reports.ps1', import.meta.url));
const dossierExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-acceptance-dossier.example.json', import.meta.url),
);
const signerPolicyExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-dossier-signer-policy.example.json', import.meta.url),
);
const signaturePolicyExamplePath = fileURLToPath(
  new URL('../../deploy/kubernetes/commissioning/production-dossier-signature-report-policy.example.json', import.meta.url),
);

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

function principalForRole(role) {
  return `${role}@example.invalid`;
}

function keyIdForPrincipal(principal) {
  return `key-${principal.replaceAll(/[^a-z0-9]+/giu, '-').replaceAll(/^-|-$/gu, '').toLowerCase()}`;
}

function semanticArtifactPathFor(name, options = {}) {
  if (options.selfReferentialSemanticArtifactFor === name) return `live/${name}.json`;
  if (options.staticOrDemoSemanticArtifactFor === name) return `test-evidence/${name}-semantic-guard.json`;
  if (options.secretLikeSemanticArtifactFor === name) return `semantic-evidence/${name}/client-bundle-private-key.pfx`;
  return `semantic-evidence/${name}/retained-report-evidence.json`;
}

async function writeArtifact(root, relativePath, content) {
  const path = join(root, relativePath);
  await mkdir(join(path, '..'), { recursive: true });
  await writeFile(path, content);
  return digest(content);
}

function liveReportContent(name, options = {}) {
  const semanticArtifactPath = semanticArtifactPathFor(name, options);
  const semanticArtifactSha256 = options.semanticArtifactSha256 ?? digest(`semantic evidence ${name}`);
  return `${JSON.stringify({
    kind: `secure-transmission.${name}.v1`,
    result: 'pass',
    ...(options.omitEvidenceArtifacts
      ? {}
      : { evidenceArtifacts: options.emptyEvidenceArtifacts ? {} : { retainedReportEvidence: semanticArtifactPath } }),
    ...(options.omitEvidenceArtifacts
      ? {}
      : {
          evidenceArtifactSha256: options.emptyEvidenceArtifacts
            ? {}
            : {
                ...(options.omitEvidenceArtifactSha256 ? {} : { retainedReportEvidence: semanticArtifactSha256 }),
                ...(options.extraEvidenceArtifactSha256 ? { staleRetainedEvidence: 'a'.repeat(64) } : {}),
              },
        }),
  }, null, 2)}\n`;
}

async function makeCompletedInputs(options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'st-dossier-signature-reports-'));
  const artifactRoot = join(root, 'artifacts');
  await mkdir(artifactRoot, { recursive: true });
  const dossier = JSON.parse(await readFile(dossierExamplePath, 'utf8'));
  const signerPolicy = JSON.parse(await readFile(signerPolicyExamplePath, 'utf8'));
  const signaturePolicy = JSON.parse(await readFile(signaturePolicyExamplePath, 'utf8'));
  const now = new Date();
  const staleAt = new Date(now.getTime() - 21 * 24 * 60 * 60 * 1000).toISOString();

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

  signerPolicy.siteId = dossier.site.siteId;
  signerPolicy.maximumEvidenceAgeDays = 45;
  signaturePolicy.siteId = dossier.site.siteId;
  signaturePolicy.maximumSignatureReportAgeDays = 7;
  signaturePolicy.acceptedVerificationTools = ['cosign', 'minisign', 'gpg', 'openssl-cms'];
  signaturePolicy.acceptedSignerKeyIds = {};

  for (const role of Object.keys(signerPolicy.ownerPrincipalsByRole)) {
    const principal = principalForRole(role);
    signerPolicy.ownerPrincipalsByRole[role] = [principal];
    signaturePolicy.acceptedSignerKeyIds[principal] = [keyIdForPrincipal(principal)];
  }
  if (options.duplicateKeyWithinPrincipal) {
    const principal = principalForRole('customerOwner');
    signaturePolicy.acceptedSignerKeyIds[principal] = [keyIdForPrincipal(principal), keyIdForPrincipal(principal)];
  }
  if (options.duplicateKeyAcrossPrincipals) {
    signaturePolicy.acceptedSignerKeyIds[principalForRole('securityOwner')] = [
      keyIdForPrincipal(principalForRole('customerOwner')),
    ];
  }

  for (const key of Object.keys(dossier.staticGuardEvidenceRequired)) {
    dossier.staticGuardEvidenceRequired[key] = `static/${key}.json`;
  }

  for (const [name, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired)) {
    const duplicateSourceName = 'threeControlPlaneApiFailoverReport';
    const roles = signerPolicy.liveEvidenceSignerRoles[name];
    assert.ok(roles, `missing mapping for ${name}`);
    const signedBy = principalForRole(roles[0]);
    let artifact = `live/${name}.json`;
    let signatureArtifact = `detached-signatures/${name}.sig`;
    let reportArtifact = `signature-reports/${name}.json`;
    let evidenceId = `signed-report-${name}`;
    if (options.duplicateLiveEvidenceIdFor === name) {
      evidenceId = `signed-report-${duplicateSourceName}`;
    }
    if (options.duplicateLiveEvidenceArtifactPathFor === name) {
      artifact = `live/${duplicateSourceName}.json`;
    }
    if (options.bundleLiveEvidenceArtifactFor === name) {
      artifact = `live/${name}.tar.zst`;
    }
    if (options.duplicateSignatureReportPathFor === name) {
      reportArtifact = `signature-reports/${duplicateSourceName}.json`;
    }
    if (options.duplicateDetachedSignatureArtifactPathFor === name) {
      signatureArtifact = `detached-signatures/${duplicateSourceName}.sig`;
    }
    if (options.secretLikeLiveEvidenceArtifactFor === name) {
      artifact = `live/${name}-client-bundle-private-key.pfx`;
    }
    if (options.staticOrDemoLiveEvidenceArtifactFor === name) {
      artifact = `test-evidence/${name}-guard.json`;
    }
    if (options.secretLikeDetachedSignatureArtifactFor === name) {
      signatureArtifact = `detached-signatures/${name}-client-bundle-private-key.pfx`;
    }
    if (options.staticOrDemoDetachedSignatureArtifactFor === name) {
      signatureArtifact = `test-evidence/${name}-detached-guard.sig`;
    }
    if (options.secretLikeSignatureReportReferenceFor === name) {
      reportArtifact = `signature-reports/${name}-client-bundle-private-key.pfx`;
    }
    if (options.staticOrDemoSignatureReportReferenceFor === name) {
      reportArtifact = `test-evidence/${name}-signature-guard.json`;
    }
    if (
      options.bundleLiveEvidenceArtifactFor !== name &&
      options.omitEvidenceArtifactsFor !== name &&
      options.emptyEvidenceArtifactsFor !== name &&
      options.selfReferentialSemanticArtifactFor !== name
    ) {
      await writeArtifact(
        artifactRoot,
        semanticArtifactPathFor(name, options),
        `semantic evidence ${name}`,
      );
    }
    const artifactSha256 =
      options.duplicateLiveEvidenceArtifactPathFor === name
        ? digest(liveReportContent(duplicateSourceName, {
            semanticArtifactSha256: digest(`semantic evidence ${duplicateSourceName}`),
          }))
        : await writeArtifact(
            artifactRoot,
            artifact,
            options.bundleLiveEvidenceArtifactFor === name
              ? `live evidence ${name}`
              : liveReportContent(name, {
                  omitEvidenceArtifacts: options.omitEvidenceArtifactsFor === name,
                  emptyEvidenceArtifacts: options.emptyEvidenceArtifactsFor === name,
                  omitEvidenceArtifactSha256: options.omitEvidenceArtifactSha256For === name,
                  semanticArtifactSha256:
                    options.mismatchedEvidenceArtifactSha256For === name
                      ? '0'.repeat(64)
                      : digest(`semantic evidence ${name}`),
                  extraEvidenceArtifactSha256: options.extraEvidenceArtifactSha256For === name,
                  selfReferentialSemanticArtifactFor: options.selfReferentialSemanticArtifactFor,
                  staticOrDemoSemanticArtifactFor: options.staticOrDemoSemanticArtifactFor,
                  secretLikeSemanticArtifactFor: options.secretLikeSemanticArtifactFor,
                }),
          );
    const signatureSha256 =
      options.duplicateDetachedSignatureArtifactPathFor === name
        ? digest(`detached signature ${duplicateSourceName}`)
        : await writeArtifact(artifactRoot, signatureArtifact, `detached signature ${name}`);
    const keyId =
      options.unacceptedKeyFor === name ? `unaccepted-${keyIdForPrincipal(signedBy)}` : keyIdForPrincipal(signedBy);
    const report = {
      kind: 'secure-transmission.signature-verification-report.v1',
      siteId: dossier.site.siteId,
      evidenceName: name,
      evidenceId,
      artifact: options.secretLikeReportedArtifactFor === name ? `live/${name}-reported-client-bundle-private-key.pfx` : artifact,
      artifactSha256: options.corruptArtifactShaFor === name ? 'e'.repeat(64) : artifactSha256,
      signatureArtifact,
      signatureSha256,
      signedBy,
      keyId,
      verificationTool: options.unacceptedToolFor === name ? 'unchecked-local-script' : 'cosign',
      verifiedAtUtc: options.staleReportFor === name ? staleAt : now.toISOString(),
      verifier: {
        executable:
          options.secretLikeVerifierExecutableFor === name
            ? 'C:\\site\\verifiers\\private-key-export-verifier.exe'
            : options.staticOrDemoVerifierExecutableFor === name
              ? 'C:\\site\\test-evidence\\signature-verifier.exe'
              : 'C:\\site\\verifiers\\site-approved-cosign.exe',
        arguments:
          options.secretLikeVerifierArgumentFor === name
            ? ['verify-blob', '--key', 'site-private-key-export.pem', artifact, signatureArtifact, keyId]
            : options.staticOrDemoVerifierArgumentFor === name
              ? ['verify-blob', '--policy', 'test-evidence/signature-verifier-policy.json', artifact, signatureArtifact, keyId]
              : ['verify-blob', artifact, signatureArtifact, keyId],
        exitCode: 0,
        stdoutSha256: '0'.repeat(64),
        stderrSha256: '0'.repeat(64),
      },
      result: 'pass',
    };
    if (options.staticOrDemoReportedArtifactFor === name) {
      report.artifact = `test-evidence/${name}-reported-guard.json`;
    }
    if (options.secretLikeReportedArtifactFor === name) {
      await writeArtifact(artifactRoot, report.artifact, `reported live evidence ${name}`);
    }
    if (options.staticOrDemoReportedArtifactFor === name) {
      await writeArtifact(artifactRoot, report.artifact, `reported static guard evidence ${name}`);
      report.artifactSha256 = digest(`reported static guard evidence ${name}`);
    }
    if (options.duplicateSignatureReportPathFor !== name) {
      await writeArtifact(artifactRoot, reportArtifact, `${JSON.stringify(report, null, 2)}\n`);
    }
    evidence.id = evidenceId;
    evidence.artifact = artifact;
    evidence.sha256 = artifactSha256;
    evidence.signature = options.escapingReportFor === name ? '../outside-report.json' : reportArtifact;
    evidence.signedBy = signedBy;
    evidence.acceptedAtUtc = now.toISOString();
    evidence.result = 'pass';
  }
  if (options.deleteLiveAcceptanceEvidence) {
    delete dossier.liveAcceptanceEvidenceRequired.windowsClientProductionPromotionReport;
  }
  if (options.extraLiveAcceptanceEvidence) {
    const name = 'unapprovedLiveReport';
    const signedBy = principalForRole('securityOwner');
    const artifact = `live/${name}.json`;
    const signatureArtifact = `detached-signatures/${name}.sig`;
    const reportArtifact = `signature-reports/${name}.json`;
    const artifactSha256 = await writeArtifact(artifactRoot, artifact, `live evidence ${name}`);
    const signatureSha256 = await writeArtifact(artifactRoot, signatureArtifact, `detached signature ${name}`);
    const report = {
      kind: 'secure-transmission.signature-verification-report.v1',
      siteId: dossier.site.siteId,
      evidenceName: name,
      evidenceId: `signed-report-${name}`,
      artifact,
      artifactSha256,
      signatureArtifact,
      signatureSha256,
      signedBy,
      keyId: keyIdForPrincipal(signedBy),
      verificationTool: 'cosign',
      verifiedAtUtc: now.toISOString(),
      result: 'pass',
    };
    await writeArtifact(artifactRoot, reportArtifact, `${JSON.stringify(report, null, 2)}\n`);
    dossier.liveAcceptanceEvidenceRequired[name] = {
      id: report.evidenceId,
      artifact,
      sha256: artifactSha256,
      signature: reportArtifact,
      signedBy,
      acceptedAtUtc: now.toISOString(),
      result: 'pass',
    };
  }

  const dossierPath = join(root, 'production-acceptance-dossier.site.json');
  const signerPolicyPath = join(root, 'production-dossier-signer-policy.site.json');
  const signaturePolicyPath = join(root, 'production-dossier-signature-report-policy.site.json');
  await writeFile(dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  await writeFile(signerPolicyPath, `${JSON.stringify(signerPolicy, null, 2)}\n`);
  await writeFile(signaturePolicyPath, `${JSON.stringify(signaturePolicy, null, 2)}\n`);
  return { artifactRoot, dossierPath, signerPolicyPath, signaturePolicyPath };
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
    '-SignerPolicyPath',
    inputs.signerPolicyPath,
    '-SignatureReportPolicyPath',
    inputs.signaturePolicyPath,
    '-ArtifactRoot',
    inputs.artifactRoot,
  ]);
  return JSON.parse(stdout);
}

test('production dossier signature-report verifier accepts retained reports, signatures, tools, and keys', async () => {
  const result = await runVerifier(await makeCompletedInputs());
  assert.equal(result.kind, 'secure-transmission.production-dossier-signature-reports.verified.v1');
  assert.equal(result.result, 'pass');
  assert.equal(result.site_id, 'site-prod-001');
  assert.equal(result.live_acceptance_evidence_count, 24);
  assert.equal(result.signature_report_count, 24);
  assert.equal(result.signature_artifact_count, 24);
  assert.equal(result.unique_live_evidence_id_count, 24);
  assert.equal(result.unique_live_evidence_artifact_path_count, 24);
  assert.equal(result.unique_signature_report_path_count, 24);
  assert.equal(result.unique_detached_signature_artifact_path_count, 24);
  assert.equal(result.accepted_signer_key_id_count, 8);
  assert.equal(result.forbidden_secret_bundle_live_evidence_artifact_name_count, 0);
  assert.equal(result.forbidden_secret_bundle_signature_report_reference_count, 0);
  assert.equal(result.forbidden_secret_bundle_reported_artifact_name_count, 0);
  assert.equal(result.forbidden_secret_bundle_detached_signature_artifact_name_count, 0);
  assert.equal(result.forbidden_static_or_demo_live_evidence_artifact_name_count, 0);
  assert.equal(result.forbidden_static_or_demo_signature_report_reference_count, 0);
  assert.equal(result.forbidden_static_or_demo_reported_artifact_name_count, 0);
  assert.equal(result.forbidden_static_or_demo_detached_signature_artifact_name_count, 0);
  assert.equal(result.forbidden_secret_bundle_verifier_input_count, 0);
  assert.equal(result.forbidden_static_or_demo_verifier_input_count, 0);
  assert.match(result.proof_boundary, /does not itself execute/u);
});

test('production dossier signature-report verifier rejects artifact hash drift', async () => {
  const inputs = await makeCompletedInputs({ corruptArtifactShaFor: 'vpnHa300UserFailoverSoakReport' });
  await assert.rejects(runVerifier(inputs), /artifactSha256 mismatch/u);
});

test('production dossier signature-report verifier rejects missing required live acceptance evidence', async () => {
  const inputs = await makeCompletedInputs({ deleteLiveAcceptanceEvidence: true });
  await assert.rejects(
    runVerifier(inputs),
    /missing live acceptance evidence 'windowsClientProductionPromotionReport'/u,
  );
});

test('production dossier signature-report verifier rejects unknown live acceptance evidence', async () => {
  const inputs = await makeCompletedInputs({ extraLiveAcceptanceEvidence: true });
  await assert.rejects(runVerifier(inputs), /contains unknown live acceptance evidence 'unapprovedLiveReport'/u);
});

test('production dossier signature-report verifier rejects unaccepted signer key IDs', async () => {
  const inputs = await makeCompletedInputs({ unacceptedKeyFor: 'windowsClientProductionPromotionReport' });
  await assert.rejects(runVerifier(inputs), /unaccepted keyId/u);
});

test('production dossier signature-report verifier rejects stale verification reports', async () => {
  const inputs = await makeCompletedInputs({ staleReportFor: 'securityAssuranceKeyCeremonyFailureDrillReport' });
  await assert.rejects(runVerifier(inputs), /older than\s+maximumSignatureReportAgeDays/u);
});

test('production dossier signature-report verifier rejects duplicate key IDs for one principal', async () => {
  const inputs = await makeCompletedInputs({ duplicateKeyWithinPrincipal: true });
  await assert.rejects(runVerifier(inputs), /contains duplicate key ID/u);
});

test('production dossier signature-report verifier rejects signer key IDs shared across principals', async () => {
  const inputs = await makeCompletedInputs({ duplicateKeyAcrossPrincipals: true });
  await assert.rejects(runVerifier(inputs), /assigned to multiple principals/u);
});

test('production dossier signature-report verifier rejects report paths outside the artifact root', async () => {
  const inputs = await makeCompletedInputs({ escapingReportFor: 'offlineSupplyChainSignatureSbomReport' });
  await assert.rejects(runVerifier(inputs), /escapes ArtifactRoot/u);
});

test('production dossier signature-report verifier rejects duplicate live evidence IDs', async () => {
  const inputs = await makeCompletedInputs({
    duplicateLiveEvidenceIdFor: 'externalPostgresHaRestoreReport',
  });
  await assert.rejects(runVerifier(inputs), /live evidence id 'signed-report-threeControlPlaneApiFailoverReport' is reused/u);
});

test('production dossier signature-report verifier rejects duplicate live evidence artifact paths', async () => {
  const inputs = await makeCompletedInputs({
    duplicateLiveEvidenceArtifactPathFor: 'externalPostgresHaRestoreReport',
  });
  await assert.rejects(runVerifier(inputs), /live evidence artifact path is reused/u);
});

test('production dossier signature-report verifier rejects non-JSON live evidence artifacts', async () => {
  const inputs = await makeCompletedInputs({
    bundleLiveEvidenceArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(
    runVerifier(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' must be a JSON report retaining evidenceArtifacts/u,
  );
});

test('production dossier signature-report verifier rejects live evidence reports without semantic evidenceArtifacts', async () => {
  const inputs = await makeCompletedInputs({
    omitEvidenceArtifactsFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(
    runVerifier(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' must retain evidenceArtifacts/u,
  );
});

test('production dossier signature-report verifier rejects live evidence reports without semantic SHA-256 bindings', async () => {
  const inputs = await makeCompletedInputs({
    omitEvidenceArtifactSha256For: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(
    runVerifier(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' evidenceArtifactSha256 is missing semantic artifact\s+'retainedReportEvidence'/u,
  );
});

test('production dossier signature-report verifier rejects semantic evidence artifact SHA-256 drift', async () => {
  const inputs = await makeCompletedInputs({
    mismatchedEvidenceArtifactSha256For: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(
    runVerifier(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' semantic evidence artifact 'retainedReportEvidence' sha256\s+does not match evidenceArtifactSha256/u,
  );
});

test('production dossier signature-report verifier rejects stale semantic evidenceArtifactSha256 keys', async () => {
  const inputs = await makeCompletedInputs({
    extraEvidenceArtifactSha256For: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(
    runVerifier(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' evidenceArtifactSha256 contains unknown semantic artifact\s+'staleRetainedEvidence'/u,
  );
});

test('production dossier signature-report verifier rejects secret-like semantic evidence artifact names', async () => {
  const inputs = await makeCompletedInputs({
    secretLikeSemanticArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(
    runVerifier(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' semantic evidence artifact 'retainedReportEvidence' implies[\s\S]*PFX[\s\S]*exported-key[\s\S]*material/u,
  );
});

test('production dossier signature-report verifier rejects static, demo, proof-pack, commissioning, or test-evidence semantic artifacts', async () => {
  const inputs = await makeCompletedInputs({
    staticOrDemoSemanticArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(
    runVerifier(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' semantic evidence artifact 'retainedReportEvidence' appears to[\s\S]*reference static guard,[\s\S]*test-evidence[\s\S]*material/u,
  );
});

test('production dossier signature-report verifier rejects self-referential semantic evidence artifacts', async () => {
  const inputs = await makeCompletedInputs({
    selfReferentialSemanticArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(
    runVerifier(inputs),
    /live evidence artifact 'vpnHa300UserFailoverSoakReport' semantic evidence artifact 'retainedReportEvidence' must not\s+point back to the live report itself/u,
  );
});

test('production dossier signature-report verifier rejects duplicate signature verification report paths', async () => {
  const inputs = await makeCompletedInputs({
    duplicateSignatureReportPathFor: 'externalPostgresHaRestoreReport',
  });
  await assert.rejects(runVerifier(inputs), /signature verification report path is reused/u);
});

test('production dossier signature-report verifier rejects duplicate detached signature artifact paths', async () => {
  const inputs = await makeCompletedInputs({
    duplicateDetachedSignatureArtifactPathFor: 'externalPostgresHaRestoreReport',
  });
  await assert.rejects(runVerifier(inputs), /detached signature artifact path is reused/u);
});

test('production dossier signature-report verifier rejects secret-like live evidence artifact names', async () => {
  const inputs = await makeCompletedInputs({
    secretLikeLiveEvidenceArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /live evidence artifact 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u);
});

test('production dossier signature-report verifier rejects static, demo, proof-pack, commissioning, or test-evidence artifacts in live evidence slots', async () => {
  const inputs = await makeCompletedInputs({
    staticOrDemoLiveEvidenceArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /live evidence artifact 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u);
});

test('production dossier signature-report verifier rejects secret-like signature report references', async () => {
  const inputs = await makeCompletedInputs({
    secretLikeSignatureReportReferenceFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /signature verification report 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u);
});

test('production dossier signature-report verifier rejects static, demo, proof-pack, commissioning, or test-evidence signature report references', async () => {
  const inputs = await makeCompletedInputs({
    staticOrDemoSignatureReportReferenceFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /signature verification report 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u);
});

test('production dossier signature-report verifier rejects secret-like reported artifact names', async () => {
  const inputs = await makeCompletedInputs({
    secretLikeReportedArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /signature report artifact 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u);
});

test('production dossier signature-report verifier rejects static, demo, proof-pack, commissioning, or test-evidence artifacts in reported artifact slots', async () => {
  const inputs = await makeCompletedInputs({
    staticOrDemoReportedArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /signature report artifact 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u);
});

test('production dossier signature-report verifier rejects secret-like detached signature artifact names', async () => {
  const inputs = await makeCompletedInputs({
    secretLikeDetachedSignatureArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /detached signature artifact 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u);
});

test('production dossier signature-report verifier rejects static, demo, proof-pack, commissioning, or test-evidence detached signature artifact names', async () => {
  const inputs = await makeCompletedInputs({
    staticOrDemoDetachedSignatureArtifactFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /detached signature artifact 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u);
});

test('production dossier signature-report verifier rejects secret-like retained verifier executables', async () => {
  const inputs = await makeCompletedInputs({
    secretLikeVerifierExecutableFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /signature report verifier executable 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u);
});

test('production dossier signature-report verifier rejects static, demo, proof-pack, commissioning, or test-evidence retained verifier executables', async () => {
  const inputs = await makeCompletedInputs({
    staticOrDemoVerifierExecutableFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /signature report verifier executable 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo,[\s\S]*proof-pack,[\s\S]*commissioning, example, or test-evidence material/u);
});

test('production dossier signature-report verifier rejects secret-like retained verifier arguments', async () => {
  const inputs = await makeCompletedInputs({
    secretLikeVerifierArgumentFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /signature report verifier argument 'vpnHa300UserFailoverSoakReport' implies PFX[\s\S]*exported-key material/u);
});

test('production dossier signature-report verifier rejects static, demo, proof-pack, commissioning, or test-evidence retained verifier arguments', async () => {
  const inputs = await makeCompletedInputs({
    staticOrDemoVerifierArgumentFor: 'vpnHa300UserFailoverSoakReport',
  });
  await assert.rejects(runVerifier(inputs), /signature report verifier argument 'vpnHa300UserFailoverSoakReport' appears to reference static guard, demo,[\s\S]*proof-pack,[\s\S]*commissioning, example, or[\s\S]*test-evidence material/u);
});

test('production dossier signature-report verifier source locks the production proof boundary', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.production-dossier-signature-reports\.verified\.v1/u);
  assert.match(source, /secure-transmission\.signature-verification-report\.v1/u);
  assert.match(source, /acceptedVerificationTools/u);
  assert.match(source, /acceptedSignerKeyIds/u);
  assert.match(source, /expectedLiveAcceptanceEvidence/u);
  assert.match(source, /Assert-ExactPropertyNames/u);
  assert.match(source, /keys must exactly match the shared production dossier contract/u);
  assert.match(source, /contains unknown \$Label/u);
  assert.match(source, /contains duplicate key ID/u);
  assert.match(source, /assigned to multiple principals/u);
  assert.match(source, /maximumSignatureReportAgeDays/u);
  assert.match(source, /escapes ArtifactRoot/u);
  assert.match(source, /Get-FileHash -Algorithm SHA256/u);
  assert.match(source, /Assert-LiveEvidenceReportHasSemanticArtifacts/u);
  assert.match(source, /must be a JSON report retaining evidenceArtifacts/u);
  assert.match(source, /must retain evidenceArtifacts/u);
  assert.match(source, /evidenceArtifacts must be an object/u);
  assert.match(source, /evidenceArtifacts must retain at least one semantic artifact/u);
  assert.match(source, /must retain evidenceArtifactSha256/u);
  assert.match(source, /evidenceArtifactSha256 must be an object/u);
  assert.match(source, /evidenceArtifactSha256 contains unknown semantic artifact/u);
  assert.match(source, /evidenceArtifactSha256 keys must exactly match evidenceArtifacts keys/u);
  assert.match(source, /semantic evidence artifact '\$\(\$property\.Name\)'/u);
  assert.match(source, /must not point back to the live report itself/u);
  assert.match(source, /sha256 does not match evidenceArtifactSha256/u);
  assert.match(source, /Test-SignatureReportArtifactSecretBundleName/u);
  assert.match(source, /Assert-NotSecretBundleArtifactName/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /forbidden_secret_bundle_live_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_signature_report_reference_count/u);
  assert.match(source, /forbidden_secret_bundle_reported_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_detached_signature_artifact_name_count/u);
  assert.match(source, /Test-SignatureReportArtifactLooksStaticOrDemo/u);
  assert.match(source, /forbidden_static_or_demo_live_evidence_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_signature_report_reference_count/u);
  assert.match(source, /forbidden_static_or_demo_reported_artifact_name_count/u);
  assert.match(source, /forbidden_static_or_demo_detached_signature_artifact_name_count/u);
  assert.match(source, /forbidden_secret_bundle_verifier_input_count/u);
  assert.match(source, /forbidden_static_or_demo_verifier_input_count/u);
  assert.match(source, /Assert-NotStaticOrDemoVerifierInput/u);
  assert.match(source, /retained production verifier input/u);
  assert.match(source, /unique_live_evidence_id_count/u);
  assert.match(source, /unique_live_evidence_artifact_path_count/u);
  assert.match(source, /unique_signature_report_path_count/u);
  assert.match(source, /unique_detached_signature_artifact_path_count/u);
  assert.match(source, /static guard, demo, proof-pack, commissioning, example, or test-evidence/u);
  assert.match(source, /does not name secret-bundle-like evidence\/report\/signature\/verifier inputs/u);
  assert.match(source, /verifier-executable, or verifier-argument values/u);
  assert.match(source, /unique evidence ID, JSON live artifact path with non-empty evidenceArtifacts and evidenceArtifactSha256 maps, signature-report path, and detached-signature artifact path/u);
  assert.match(source, /does not itself execute or replace the cryptographic verifier/u);
});
