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
const scriptPath = fileURLToPath(new URL('../assurance/write-production-dossier-signature-report.ps1', import.meta.url));

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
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

async function makeInputs(options = {}) {
  const root = await mkdtemp(join(tmpdir(), options.parentPathContainsPfx ? 'st-signature-report-writer-xpfxparent-' : 'st-signature-report-writer-'));
  const artifactRoot = join(root, 'artifacts');
  await mkdir(join(artifactRoot, 'live'), { recursive: true });
  await mkdir(join(artifactRoot, 'detached-signatures'), { recursive: true });
  const artifactPath = join(artifactRoot, 'live', 'vpnHa300UserFailoverSoakReport.json');
  const staticOrDemoArtifactPath = join(artifactRoot, 'test-evidence', 'vpnHa300UserFailoverSoakReport-guard.json');
  const signaturePath = join(artifactRoot, 'detached-signatures', 'vpnHa300UserFailoverSoakReport.sig');
  const staticOrDemoSignaturePath = join(artifactRoot, 'test-evidence', 'vpnHa300UserFailoverSoakReport.sig');
  const secretArtifactPath = join(artifactRoot, 'live', 'vpn-client-bundle-private-key.pfx');
  const secretSignaturePath = join(artifactRoot, 'detached-signatures', 'vpn-client-bundle-private-key.pfx');
  const keyId = 'key-network-owner';
  const artifactContent = 'artifact-ok production evidence';
  const signatureContent = options.badSignature ? 'wrong key' : `detached signature for ${keyId}`;
  await writeFile(artifactPath, artifactContent);
  if (options.staticOrDemoArtifactPath) {
    await mkdir(join(staticOrDemoArtifactPath, '..'), { recursive: true });
    await writeFile(staticOrDemoArtifactPath, artifactContent);
  }
  await writeFile(signaturePath, signatureContent);
  if (options.secretLikeArtifactPath) {
    await writeFile(secretArtifactPath, artifactContent);
  }
  if (options.secretLikeSignaturePath) {
    await writeFile(secretSignaturePath, signatureContent);
  }
  if (options.staticOrDemoSignaturePath) {
    await mkdir(join(staticOrDemoSignaturePath, '..'), { recursive: true });
    await writeFile(staticOrDemoSignaturePath, signatureContent);
  }
  const verifier = await writeFakeVerifier(root);
  return {
    artifactRoot,
    artifactPath: options.staticOrDemoArtifactPath
      ? staticOrDemoArtifactPath
      : options.secretLikeArtifactPath
        ? secretArtifactPath
        : artifactPath,
    signaturePath: options.secretLikeSignaturePath
      ? secretSignaturePath
      : options.staticOrDemoSignaturePath
        ? staticOrDemoSignaturePath
        : signaturePath,
    outputPath: options.secretLikeOutput
      ? join(artifactRoot, 'signature-reports', 'vpn-client-bundle-private-key.pfx')
      : options.staticOrDemoOutput
        ? join(artifactRoot, 'test-evidence', 'vpnHa300UserFailoverSoakReport-signature-report.json')
      : options.escapingOutput
        ? join(root, 'outside.json')
        : join(artifactRoot, 'signature-reports', 'vpnHa300UserFailoverSoakReport.json'),
    verifier,
    verifierArgumentsJson: options.secretLikeVerifierArgument
      ? JSON.stringify([verifier, '--key', 'site-private-key-export.pem', '{artifact}', '{signature}', '{keyId}'])
      : options.staticOrDemoVerifierArgument
        ? JSON.stringify([verifier, '--policy', 'test-evidence/signature-verifier-policy.json', '{artifact}', '{signature}', '{keyId}'])
      : options.missingRequiredVerifierToken
        ? JSON.stringify([verifier, '{artifact}', '{signature}'])
      : options.unknownVerifierToken
        ? JSON.stringify([verifier, '{artifact}', '{signature}', '{keyId}', '{privateKeyPath}'])
      : JSON.stringify([verifier, '{artifact}', '{signature}', '{keyId}']),
    keyId,
    artifactSha256: digest(artifactContent),
    signatureSha256: digest(signatureContent),
  };
}

async function runWriter(inputs, extra = []) {
  const { stdout } = await execFileAsync('powershell.exe', [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    scriptPath,
    '-ArtifactRoot',
    inputs.artifactRoot,
    '-ArtifactPath',
    inputs.artifactPath,
    '-SignatureArtifactPath',
    inputs.signaturePath,
    '-OutputPath',
    inputs.outputPath,
    '-SiteId',
    'site-prod-001',
    '-EvidenceName',
    'vpnHa300UserFailoverSoakReport',
    '-EvidenceId',
    'signed-report-vpn-ha-300',
    '-SignedBy',
    'networkOwner@example.invalid',
    '-KeyId',
    inputs.keyId,
    '-VerificationTool',
    'node-test-verifier',
    '-VerifierPath',
    process.execPath,
    '-ExpectedArtifactSha256',
    inputs.artifactSha256,
    '-ExpectedSignatureSha256',
    inputs.signatureSha256,
    '-VerifierArgumentsJson',
    inputs.verifierArgumentsJson,
    ...extra,
  ]);
  return JSON.parse(stdout);
}

test('signature report writer executes verifier and writes retained report JSON', async () => {
  const inputs = await makeInputs();
  const report = await runWriter(inputs);
  assert.equal(report.kind, 'secure-transmission.signature-verification-report.v1');
  assert.equal(report.siteId, 'site-prod-001');
  assert.equal(report.evidenceName, 'vpnHa300UserFailoverSoakReport');
  assert.equal(report.artifact, 'live/vpnHa300UserFailoverSoakReport.json');
  assert.equal(report.artifactSha256, inputs.artifactSha256);
  assert.equal(report.signatureArtifact, 'detached-signatures/vpnHa300UserFailoverSoakReport.sig');
  assert.equal(report.signatureSha256, inputs.signatureSha256);
  assert.equal(report.keyId, inputs.keyId);
  assert.equal(report.verificationTool, 'node-test-verifier');
  assert.equal(report.verifier.exitCode, 0);
  assert.equal(report.result, 'pass');

  const retained = JSON.parse((await readFile(inputs.outputPath, 'utf8')).replace(/^\uFEFF/u, ''));
  assert.equal(retained.verifier.stdoutSha256, digest('verified'));
});

test('signature report writer rejects failed verifier execution', async () => {
  const inputs = await makeInputs({ badSignature: true });
  await assert.rejects(runWriter(inputs), /signature verifier failed with exit code 12/u);
});

test('signature report writer accepts non-secret evidence under parent paths containing embedded pfx-like text', async () => {
  const inputs = await makeInputs({ parentPathContainsPfx: true });
  const report = await runWriter(inputs);
  assert.equal(report.result, 'pass');
  assert.match(inputs.artifactRoot, /xpfxparent/u);
  assert.equal(report.artifact, 'live/vpnHa300UserFailoverSoakReport.json');
});

test('signature report writer rejects output paths outside artifact root', async () => {
  const inputs = await makeInputs({ escapingOutput: true });
  await assert.rejects(runWriter(inputs), /OutputPath escapes ArtifactRoot/u);
});

test('signature report writer rejects secret-like artifact paths', async () => {
  const inputs = await makeInputs({ secretLikeArtifactPath: true });
  await assert.rejects(runWriter(inputs), /ArtifactPath implies PFX[\s\S]*exported-key material/u);
});

test('signature report writer rejects static, demo, proof-pack, commissioning, or test-evidence artifact paths', async () => {
  const inputs = await makeInputs({ staticOrDemoArtifactPath: true });
  await assert.rejects(runWriter(inputs), /ArtifactPath appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u);
});

test('signature report writer rejects secret-like signature artifact paths', async () => {
  const inputs = await makeInputs({ secretLikeSignaturePath: true });
  await assert.rejects(runWriter(inputs), /SignatureArtifactPath implies PFX[\s\S]*exported-key material/u);
});

test('signature report writer rejects static, demo, proof-pack, commissioning, or test-evidence detached signature paths', async () => {
  const inputs = await makeInputs({ staticOrDemoSignaturePath: true });
  await assert.rejects(runWriter(inputs), /SignatureArtifactPath appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence[\s\S]*material/u);
});

test('signature report writer rejects secret-like output paths', async () => {
  const inputs = await makeInputs({ secretLikeOutput: true });
  await assert.rejects(runWriter(inputs), /OutputPath implies PFX[\s\S]*exported-key material/u);
});

test('signature report writer rejects static, demo, proof-pack, commissioning, or test-evidence output paths', async () => {
  const inputs = await makeInputs({ staticOrDemoOutput: true });
  await assert.rejects(runWriter(inputs), /OutputPath appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u);
});

test('signature report writer rejects secret-like verifier paths', async () => {
  const inputs = await makeInputs();
  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ArtifactRoot',
      inputs.artifactRoot,
      '-ArtifactPath',
      inputs.artifactPath,
      '-SignatureArtifactPath',
      inputs.signaturePath,
      '-OutputPath',
      inputs.outputPath,
      '-SiteId',
      'site-prod-001',
      '-EvidenceName',
      'vpnHa300UserFailoverSoakReport',
      '-EvidenceId',
      'signed-report-vpn-ha-300',
      '-SignedBy',
      'networkOwner@example.invalid',
      '-KeyId',
      inputs.keyId,
      '-VerificationTool',
      'node-test-verifier',
      '-VerifierPath',
      'C:\\site\\verifiers\\private-key-export-verifier.exe',
      '-ExpectedArtifactSha256',
      inputs.artifactSha256,
      '-ExpectedSignatureSha256',
      inputs.signatureSha256,
      '-VerifierArgumentsJson',
      inputs.verifierArgumentsJson,
    ]),
    /VerifierPath implies PFX[\s\S]*exported-key material/u,
  );
});

test('signature report writer rejects static, demo, proof-pack, commissioning, or test-evidence verifier paths', async () => {
  const inputs = await makeInputs();
  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ArtifactRoot',
      inputs.artifactRoot,
      '-ArtifactPath',
      inputs.artifactPath,
      '-SignatureArtifactPath',
      inputs.signaturePath,
      '-OutputPath',
      inputs.outputPath,
      '-SiteId',
      'site-prod-001',
      '-EvidenceName',
      'vpnHa300UserFailoverSoakReport',
      '-EvidenceId',
      'signed-report-vpn-ha-300',
      '-SignedBy',
      'networkOwner@example.invalid',
      '-KeyId',
      inputs.keyId,
      '-VerificationTool',
      'node-test-verifier',
      '-VerifierPath',
      'C:\\site\\test-evidence\\signature-verifier.exe',
      '-ExpectedArtifactSha256',
      inputs.artifactSha256,
      '-ExpectedSignatureSha256',
      inputs.signatureSha256,
      '-VerifierArgumentsJson',
      inputs.verifierArgumentsJson,
    ]),
    /VerifierPath appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or test-evidence material/u,
  );
});

test('signature report writer rejects verifier arguments that reference secret material', async () => {
  const inputs = await makeInputs({ secretLikeVerifierArgument: true });
  await assert.rejects(
    runWriter(inputs),
    /VerifierArgumentsJson argument 2 implies PFX[\s\S]*exported-key material/u,
  );
});

test('signature report writer rejects verifier arguments that reference static, demo, proof-pack, commissioning, or test-evidence material', async () => {
  const inputs = await makeInputs({ staticOrDemoVerifierArgument: true });
  await assert.rejects(
    runWriter(inputs),
    /VerifierArgumentsJson argument 2 appears to reference static guard, demo, proof-pack,[\s\S]*commissioning, example, or[\s\S]*test-evidence material/u,
  );
});

test('signature report writer rejects verifier arguments that do not bind required evidence tokens', async () => {
  const inputs = await makeInputs({ missingRequiredVerifierToken: true });
  await assert.rejects(
    runWriter(inputs),
    /VerifierArgumentsJson must include \{keyId\} so the verifier is bound to the live artifact, detached signature,[\s\S]*signer key/u,
  );
});

test('signature report writer rejects unsupported verifier argument tokens', async () => {
  const inputs = await makeInputs({ unknownVerifierToken: true });
  await assert.rejects(
    runWriter(inputs),
    /VerifierArgumentsJson argument 4 contains unsupported token '\{privateKeyPath\}'/u,
  );
});

test('signature report writer rejects placeholder signer material', async () => {
  const inputs = await makeInputs();
  await assert.rejects(
    execFileAsync('powershell.exe', [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scriptPath,
      '-ArtifactRoot',
      inputs.artifactRoot,
      '-ArtifactPath',
      inputs.artifactPath,
      '-SignatureArtifactPath',
      inputs.signaturePath,
      '-OutputPath',
      inputs.outputPath,
      '-SiteId',
      'site-prod-001',
      '-EvidenceName',
      'vpnHa300UserFailoverSoakReport',
      '-EvidenceId',
      'signed-report-vpn-ha-300',
      '-SignedBy',
      'CHANGE_ME_OWNER',
      '-KeyId',
      inputs.keyId,
      '-VerificationTool',
      'node-test-verifier',
      '-VerifierPath',
      process.execPath,
      '-VerifierArgumentsJson',
      JSON.stringify([inputs.verifier, '{artifact}', '{signature}', '{keyId}']),
    ]),
    /SignedBy contains CHANGE_ME or PENDING_ACCEPTANCE/u,
  );
});

test('signature report writer source locks verifier execution and custody controls', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.signature-verification-report\.v1/u);
  assert.match(source, /ProcessStartInfo/u);
  assert.match(source, /VerifierArgumentsJson/u);
  assert.match(source, /VerifierTimeoutSeconds/u);
  assert.match(source, /escapes ArtifactRoot/u);
  assert.match(source, /Get-FileHash -Algorithm SHA256/u);
  assert.match(source, /Test-SignatureReportArtifactSecretBundleName/u);
  assert.match(source, /Test-SignatureReportArtifactLooksStaticOrDemo/u);
  assert.match(source, /Assert-NotSecretBundleArtifactName/u);
  assert.match(source, /Assert-NotStaticOrDemoArtifactName/u);
  assert.match(source, /Assert-NotStaticOrDemoLiveArtifactName/u);
  assert.match(source, /Assert-VerifierInvocationDoesNotReferenceSecretBundleMaterial/u);
  assert.match(source, /Assert-VerifierArgumentsBindRequiredEvidence/u);
  assert.match(source, /VerifierArgumentsJson must include \{\$requiredToken\}/u);
  assert.match(source, /unsupported token/u);
  assert.match(source, /static guard, demo, proof-pack, commissioning, example, or test-evidence/u);
  assert.match(source, /VerifierArgumentsJson argument/u);
  assert.match(source, /retained production verifier input/u);
  assert.match(source, /Label 'SignatureArtifactPath'/u);
  assert.match(source, /Label 'OutputPath'/u);
  assert.match(source, /implies PFX/u);
  assert.match(source, /artifactSha256/u);
  assert.match(source, /signatureSha256/u);
  assert.match(source, /Trust still depends on the site-approved verifier binary/u);
});
