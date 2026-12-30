import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { access, copyFile, mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  requiredLiveEvidence,
  requiredRetainedProductionDossierArtifacts,
  requiredStaticGuardEvidence,
} from './production-dossier-contract.mjs';

const execFileAsync = promisify(execFile);
const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const defaultCustodyVerifierPath = resolve(root, 'scripts', 'assurance', 'verify-production-dossier-artifact-custody.ps1');
const defaultDossierPath = resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json');
const forbiddenSecretBundlePattern =
  /(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|password[-_]?bundle|secret[-_]?(?:material|bundle)|raw[-_]?(?:key|seed|secret)|exported[-_]?key)(?![a-z0-9])/iu;
const nonProductionSourceDirectoryPattern =
  /(?:^|\/)(?:local-proof-pack-[^/]+|demo-evidence-manifest(?:-[^/]+)?|demo-acceptance-[^/]+|test-evidence|spikes|examples?|commissioning)(?:\/|$)/iu;
const nonProductionSemanticArtifactReferencePattern =
  /(?:^|\/)(?:local-proof-pack-[^/]+|demo-evidence-manifest(?:-[^/]+)?|demo-acceptance-[^/]+|test-evidence|spikes|examples?|commissioning)(?:\/|$)|(?:^|\/)(?:run-|verify-|write-).*(?:guard|gate|manifest|proof-pack|verifier)|(?:guard|gate|proof-pack|demo-acceptance|demo-evidence-manifest|summary-verification|commissioning)\.json$/iu;

function parseArgs(argv) {
  const options = {
    dossierPath: defaultDossierPath,
    sourceDirectories: [],
    outputDirectory: undefined,
    custodyVerifierPath: defaultCustodyVerifierPath,
    custodyOutputPath: undefined,
    assemblyOutputPath: undefined,
    requireNoSentinels: false,
    allowNonProductionSourceDirectories: false,
    allowOverwrite: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--dossier') {
      index += 1;
      if (!argv[index]) throw new Error('--dossier requires a path');
      options.dossierPath = resolve(argv[index]);
    } else if (arg === '--source-directory' || arg === '--source-root' || arg === '--evidence-directory') {
      index += 1;
      if (!argv[index]) throw new Error(`${arg} requires a path`);
      options.sourceDirectories.push(resolve(argv[index]));
    } else if (arg === '--output-directory' || arg === '--artifact-root') {
      index += 1;
      if (!argv[index]) throw new Error(`${arg} requires a path`);
      options.outputDirectory = resolve(argv[index]);
    } else if (arg === '--custody-verifier') {
      index += 1;
      if (!argv[index]) throw new Error('--custody-verifier requires a path');
      options.custodyVerifierPath = resolve(argv[index]);
    } else if (arg === '--custody-output') {
      index += 1;
      if (!argv[index]) throw new Error('--custody-output requires a path');
      options.custodyOutputPath = resolve(argv[index]);
    } else if (arg === '--assembly-output') {
      index += 1;
      if (!argv[index]) throw new Error('--assembly-output requires a path');
      options.assemblyOutputPath = resolve(argv[index]);
    } else if (arg === '--require-no-sentinels') {
      options.requireNoSentinels = true;
    } else if (arg === '--allow-non-production-source-directories') {
      options.allowNonProductionSourceDirectories = true;
    } else if (arg === '--allow-overwrite') {
      options.allowOverwrite = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  if (!options.outputDirectory) {
    throw new Error('--output-directory is required');
  }
  if (options.sourceDirectories.length === 0) {
    throw new Error('at least one --source-directory is required');
  }
  options.custodyOutputPath ??= resolve(options.outputDirectory, 'production-dossier-artifact-custody-assembly-verification.json');
  options.assemblyOutputPath ??= resolve(options.outputDirectory, 'production-dossier-artifact-set-assembly.json');
  return options;
}

function assertSafeRelativeArtifactPath(value, label) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`${label} is empty`);
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//u.test(value)) {
    throw new Error(`${label} must be a local relative artifact path, not a URI: ${value}`);
  }
  if (isAbsolute(value)) {
    throw new Error(`${label} must be relative to the production artifact root: ${value}`);
  }
  const normalized = value.replaceAll('\\', '/');
  if (normalized.split('/').some((part) => part === '..' || part === '.' || part.length === 0)) {
    throw new Error(`${label} contains an unsafe path segment: ${value}`);
  }
  if (forbiddenSecretBundlePattern.test(normalized)) {
    throw new Error(
      `${label} implies PFX, PKCS#12, private-key, client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material: ${value}`,
    );
  }
  return normalized;
}

function isSignaturePathLike(value) {
  return (
    typeof value === 'string' &&
    (value.includes('/') ||
      value.includes('\\') ||
      value.endsWith('.sig') ||
      value.endsWith('.p7s') ||
      value.endsWith('.cms') ||
      value.endsWith('.minisig') ||
      value.endsWith('.json'))
  );
}

function hasSentinel(value) {
  if (value === null || value === undefined) return false;
  if (typeof value === 'string') {
    return value.includes('CHANGE_ME') || value.includes('PENDING_ACCEPTANCE') || value.includes('REPLACE_WITH_');
  }
  if (Array.isArray(value)) return value.some(hasSentinel);
  if (typeof value === 'object') return Object.values(value).some(hasSentinel);
  return false;
}

function addExpected(expected, path, category, source = undefined) {
  const normalized = assertSafeRelativeArtifactPath(path, category);
  const record = expected.get(normalized) ?? { path: normalized, categories: new Set(), source };
  record.categories.add(category);
  record.source ??= source;
  expected.set(normalized, record);
}

function assertExactPropertyNames(recordObject, expectedNames, label) {
  const actualNames = Object.keys(recordObject ?? {});
  const missing = expectedNames.filter((name) => !actualNames.includes(name));
  const unknown = actualNames.filter((name) => !expectedNames.includes(name));
  if (missing.length > 0) {
    throw new Error(`production dossier is missing ${label}: ${missing.join(', ')}`);
  }
  if (unknown.length > 0) {
    throw new Error(`production dossier contains unknown ${label}: ${unknown.join(', ')}`);
  }
  if (actualNames.length !== expectedNames.length) {
    throw new Error(`production dossier ${label} keys must exactly match the shared production dossier contract`);
  }
}

function assertExactStringList(values, expectedValues, label) {
  const actualValues = Array.isArray(values) ? values.map((value) => String(value)) : [];
  const missing = expectedValues.filter((value) => !actualValues.includes(value));
  const unknown = actualValues.filter((value) => !expectedValues.includes(value));
  if (missing.length > 0) {
    throw new Error(`production dossier is missing ${label}: ${missing.join(', ')}`);
  }
  if (unknown.length > 0) {
    throw new Error(`production dossier contains unknown ${label}: ${unknown.join(', ')}`);
  }
  if (actualValues.length !== expectedValues.length) {
    throw new Error(`production dossier ${label} list must exactly match the shared production dossier contract`);
  }
}

function assertExactProductionDossierArtifactContract(dossier) {
  assertExactPropertyNames(dossier.staticGuardEvidenceRequired, requiredStaticGuardEvidence, 'static guard evidence');
  assertExactPropertyNames(dossier.liveAcceptanceEvidenceRequired, requiredLiveEvidence, 'live acceptance evidence');
  assertExactStringList(
    dossier.retainedProductionDossierArtifacts,
    requiredRetainedProductionDossierArtifacts,
    'retained production dossier artifact',
  );
}

function findNonProductionSourceDirectories(sourceDirectories) {
  return sourceDirectories.filter((directory) => nonProductionSourceDirectoryPattern.test(directory.replaceAll('\\', '/')));
}

function collectExpectedArtifacts(dossier, dossierPath) {
  if (dossier.kind !== 'secure-transmission.production-acceptance-dossier.v1') {
    throw new Error('production dossier kind mismatch');
  }
  assertExactProductionDossierArtifactContract(dossier);

  const expected = new Map();
  for (const [name, value] of Object.entries(dossier.staticGuardEvidenceRequired ?? {})) {
    addExpected(expected, String(value), `staticGuardEvidenceRequired.${name}`);
  }
  for (const [name, evidence] of Object.entries(dossier.liveAcceptanceEvidenceRequired ?? {})) {
    addExpected(expected, String(evidence.artifact), `liveAcceptanceEvidenceRequired.${name}.artifact`);
    if (isSignaturePathLike(evidence.signature)) {
      addExpected(expected, String(evidence.signature), `liveAcceptanceEvidenceRequired.${name}.signature`);
    }
  }
  for (const value of dossier.retainedProductionDossierArtifacts ?? []) {
    addExpected(expected, String(value), 'retainedProductionDossierArtifacts');
  }
  const dossierRecord = expected.get('production-acceptance-dossier.json');
  if (dossierRecord) {
    dossierRecord.source = dossierPath;
    dossierRecord.categories.add('completed production dossier copy');
  }
  return [...expected.values()].map((record) => ({
    path: record.path,
    categories: [...record.categories].sort(),
    source: record.source,
  }));
}

async function pathExists(path) {
  try {
    await access(path, fsConstants.F_OK);
    return true;
  } catch {
    return false;
  }
}

async function sha256File(path) {
  return createHash('sha256').update(await readFile(path)).digest('hex');
}

async function listFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await listFiles(path)));
    } else if (entry.isFile()) {
      files.push(path);
    }
  }
  return files;
}

async function indexSourceDirectories(sourceDirectories) {
  const exact = new Map();
  const byBasename = new Map();
  for (const sourceDirectory of sourceDirectories) {
    const rootStat = await stat(sourceDirectory);
    if (!rootStat.isDirectory()) {
      throw new Error(`source directory is not a directory: ${sourceDirectory}`);
    }
    for (const file of await listFiles(sourceDirectory)) {
      const rel = relative(sourceDirectory, file).split(sep).join('/');
      const base = basename(file);
      const exactMatches = exact.get(rel) ?? [];
      exactMatches.push(file);
      exact.set(rel, exactMatches);
      const basenameMatches = byBasename.get(base) ?? [];
      basenameMatches.push(file);
      byBasename.set(base, basenameMatches);
    }
  }
  return { exact, byBasename };
}

function findSourceForArtifact(artifact, sourceIndex) {
  if (artifact.source) return artifact.source;
  const exactMatches = sourceIndex.exact.get(artifact.path) ?? [];
  const matches = exactMatches.length > 0 ? exactMatches : (sourceIndex.byBasename.get(basename(artifact.path)) ?? []);
  const unique = [...new Set(matches)];
  if (unique.length === 0) {
    throw new Error(`missing required production dossier artifact '${artifact.path}'`);
  }
  if (unique.length > 1) {
    throw new Error(`duplicate source matches for required production dossier artifact '${artifact.path}': ${unique.join(', ')}`);
  }
  return unique[0];
}

async function assertNoOutputConflict(path, allowOverwrite) {
  if (allowOverwrite) return;
  if (await pathExists(path)) {
    throw new Error(`output artifact already exists; rerun with --allow-overwrite only after reviewing it: ${path}`);
  }
}

async function collectDetachedSignatureArtifactsFromReports(copiedArtifacts) {
  const discovered = [];
  for (const copied of copiedArtifacts) {
    if (!copied.artifact.endsWith('.json')) continue;
    let report;
    try {
      report = JSON.parse((await readFile(copied.destination, 'utf8')).replace(/^\uFEFF/u, ''));
    } catch {
      continue;
    }
    if (report.kind !== 'secure-transmission.signature-verification-report.v1') continue;
    if (typeof report.signatureArtifact !== 'string' || report.signatureArtifact.length === 0) {
      throw new Error(`signature verification report '${copied.artifact}' does not name signatureArtifact`);
    }
    discovered.push({
      path: assertSafeRelativeArtifactPath(
        report.signatureArtifact,
        `signature verification report '${copied.artifact}' signatureArtifact`,
      ),
      categories: [`signatureVerificationReport.${copied.artifact}.signatureArtifact`],
    });
  }
  return discovered;
}

async function collectSemanticEvidenceArtifactsFromLiveReports(copiedArtifacts) {
  const discovered = [];
  for (const copied of copiedArtifacts) {
    if (!copied.categories.some((category) => category.includes('.artifact'))) continue;
    if (!copied.artifact.endsWith('.json')) {
      throw new Error(`live evidence report '${copied.artifact}' must be a JSON report retaining evidenceArtifacts`);
    }
    let report;
    try {
      report = JSON.parse((await readFile(copied.destination, 'utf8')).replace(/^\uFEFF/u, ''));
    } catch (error) {
      throw new Error(`live evidence report '${copied.artifact}' must parse as JSON before semantic evidenceArtifacts discovery: ${error.message}`);
    }
    if (typeof report.kind !== 'string' || !report.kind.startsWith('secure-transmission.')) {
      throw new Error(`live evidence report '${copied.artifact}' must have a secure-transmission kind before semantic evidenceArtifacts discovery`);
    }
    const evidenceArtifacts = report.evidenceArtifacts;
    if (evidenceArtifacts === null || typeof evidenceArtifacts !== 'object' || Array.isArray(evidenceArtifacts)) {
      throw new Error(`live evidence report '${copied.artifact}' evidenceArtifacts must be an object`);
    }
    if (Object.keys(evidenceArtifacts).length === 0) {
      throw new Error(`live evidence report '${copied.artifact}' evidenceArtifacts must retain at least one semantic artifact`);
    }
    const evidenceArtifactSha256 = report.evidenceArtifactSha256;
    if (evidenceArtifactSha256 === null || typeof evidenceArtifactSha256 !== 'object' || Array.isArray(evidenceArtifactSha256)) {
      throw new Error(`live evidence report '${copied.artifact}' evidenceArtifactSha256 must be an object`);
    }
    const evidenceArtifactNames = Object.keys(evidenceArtifacts);
    const evidenceArtifactSha256Names = Object.keys(evidenceArtifactSha256);
    const unknownHashNames = evidenceArtifactSha256Names.filter((hashName) => !evidenceArtifactNames.includes(hashName));
    if (unknownHashNames.length > 0) {
      throw new Error(`live evidence report '${copied.artifact}' evidenceArtifactSha256 contains unknown semantic artifact '${unknownHashNames[0]}'`);
    }
    const missingHashNames = evidenceArtifactNames.filter((artifactName) => !evidenceArtifactSha256Names.includes(artifactName));
    if (missingHashNames.length > 0) {
      throw new Error(`live evidence report '${copied.artifact}' evidenceArtifactSha256 is missing semantic artifact '${missingHashNames[0]}'`);
    }
    if (evidenceArtifactSha256Names.length !== evidenceArtifactNames.length) {
      throw new Error(`live evidence report '${copied.artifact}' evidenceArtifactSha256 keys must exactly match evidenceArtifacts keys`);
    }
    for (const [name, value] of Object.entries(evidenceArtifacts)) {
      if (typeof value !== 'string' || value.length === 0) {
        throw new Error(`live evidence report '${copied.artifact}' semantic evidenceArtifacts.${name} is empty`);
      }
      const expectedSha256 = evidenceArtifactSha256[name];
      if (!/^[a-f0-9]{64}$/iu.test(String(expectedSha256 ?? ''))) {
        throw new Error(`live evidence report '${copied.artifact}' semantic evidenceArtifactSha256.${name} is missing or malformed`);
      }
      const semanticPath = assertSafeRelativeArtifactPath(
        value,
        `live evidence report '${copied.artifact}' semantic evidenceArtifacts.${name}`,
      );
      if (nonProductionSemanticArtifactReferencePattern.test(semanticPath)) {
        throw new Error(`live evidence report '${copied.artifact}' semantic evidenceArtifacts.${name} appears to reference static guard, demo, proof-pack, commissioning, example, spike, or test-evidence material instead of retained live target evidence: ${semanticPath}`);
      }
      if (semanticPath.toLowerCase() === copied.artifact.toLowerCase()) {
        throw new Error(`live evidence report '${copied.artifact}' semantic evidenceArtifacts.${name} must not reference the live report artifact itself`);
      }
      discovered.push({
        path: semanticPath,
        sha256: String(expectedSha256).toLowerCase(),
        categories: [`liveEvidenceSemanticArtifact.${copied.artifact}.${name}`],
      });
    }
  }
  return discovered;
}

async function runCustodyVerifier(options) {
  const powershell = process.platform === 'win32' ? 'powershell.exe' : 'pwsh';
  const { stdout } = await execFileAsync(
    powershell,
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      options.custodyVerifierPath,
      '-DossierPath',
      options.dossierPath,
      '-ArtifactRoot',
      options.outputDirectory,
      '-OutputPath',
      options.custodyOutputPath,
    ],
    { maxBuffer: 1024 * 1024 * 10 },
  );
  return JSON.parse(stdout);
}

export async function assembleProductionDossierArtifactSet(options) {
  const dossierSource = await readFile(options.dossierPath, 'utf8');
  const dossier = JSON.parse(dossierSource);
  if (options.requireNoSentinels && hasSentinel(dossier)) {
    throw new Error('production dossier still contains CHANGE_ME, PENDING_ACCEPTANCE, or REPLACE_WITH_ sentinels');
  }

  const nonProductionSourceDirectories = findNonProductionSourceDirectories(options.sourceDirectories);
  if (!options.allowNonProductionSourceDirectories && nonProductionSourceDirectories.length > 0) {
    throw new Error(
      `production dossier artifact-set source directories must be commissioned production artifact staging directories, not local proof-pack, demo, commissioning, example, spike, or test-evidence paths: ${nonProductionSourceDirectories.join(', ')}`,
    );
  }

  const expectedArtifacts = collectExpectedArtifacts(dossier, options.dossierPath);
  const expectedArtifactPathSet = new Set(expectedArtifacts.map((artifact) => artifact.path));
  const sourceIndex = await indexSourceDirectories(options.sourceDirectories);
  await mkdir(options.outputDirectory, { recursive: true });

  const copied = [];
  const copiedArtifactPaths = new Set();
  for (const artifact of expectedArtifacts) {
    const source = findSourceForArtifact(artifact, sourceIndex);
    const destination = resolve(options.outputDirectory, ...artifact.path.split('/'));
    const relativeToOutput = relative(options.outputDirectory, destination);
    if (relativeToOutput.startsWith('..') || isAbsolute(relativeToOutput)) {
      throw new Error(`output artifact escapes production artifact root: ${artifact.path}`);
    }
    await mkdir(dirname(destination), { recursive: true });
    await assertNoOutputConflict(destination, options.allowOverwrite);
    await copyFile(source, destination);
    if (typeof artifact.sha256 === 'string') {
      const actualSha256 = await sha256File(destination);
      if (actualSha256 !== artifact.sha256) {
        throw new Error(`derived production dossier artifact '${artifact.path}' sha256 does not match live report evidenceArtifactSha256`);
      }
    }
    copied.push({ artifact: artifact.path, source, destination, categories: artifact.categories });
    copiedArtifactPaths.add(artifact.path);
  }

  const detachedSignatureArtifacts = await collectDetachedSignatureArtifactsFromReports(copied);
  const semanticEvidenceArtifacts = await collectSemanticEvidenceArtifactsFromLiveReports(copied);
  const derivedArtifacts = [...detachedSignatureArtifacts, ...semanticEvidenceArtifacts];
  for (const artifact of derivedArtifacts) {
    if (copiedArtifactPaths.has(artifact.path)) continue;
    const source = findSourceForArtifact(artifact, sourceIndex);
    const destination = resolve(options.outputDirectory, ...artifact.path.split('/'));
    const relativeToOutput = relative(options.outputDirectory, destination);
    if (relativeToOutput.startsWith('..') || isAbsolute(relativeToOutput)) {
      throw new Error(`output artifact escapes production artifact root: ${artifact.path}`);
    }
    await mkdir(dirname(destination), { recursive: true });
    await assertNoOutputConflict(destination, options.allowOverwrite);
    await copyFile(source, destination);
    if (typeof artifact.sha256 === 'string') {
      const actualSha256 = await sha256File(destination);
      if (actualSha256 !== artifact.sha256) {
        throw new Error(`derived production dossier artifact '${artifact.path}' sha256 does not match live report evidenceArtifactSha256`);
      }
    }
    copied.push({ artifact: artifact.path, source, destination, categories: artifact.categories });
    copiedArtifactPaths.add(artifact.path);
  }

  const custody = await runCustodyVerifier(options);
  if (custody.result !== 'pass') {
    throw new Error(`production dossier artifact custody verification failed with result '${custody.result}'`);
  }

  return {
    kind: 'secure-transmission.production-dossier-artifact-set-assembly.v1',
    generated_at_utc: new Date().toISOString(),
    dossier: options.dossierPath,
    source_directories: options.sourceDirectories,
    output_directory: options.outputDirectory,
    copied_artifact_count: copied.length,
    expected_artifact_count:
      expectedArtifacts.length +
      new Set(derivedArtifacts.map((artifact) => artifact.path).filter((artifactPath) => !expectedArtifactPathSet.has(artifactPath))).size,
    derived_detached_signature_artifact_count: detachedSignatureArtifacts.length,
    derived_semantic_evidence_artifact_count: semanticEvidenceArtifacts.length,
    custody_verification: {
      path: options.custodyOutputPath,
      kind: custody.kind,
      result: custody.result,
      static_guard_evidence_count: custody.static_guard_evidence_count,
      live_acceptance_evidence_count: custody.live_acceptance_evidence_count,
      retained_dossier_artifact_count: custody.retained_dossier_artifact_count,
      signature_artifact_count: custody.signature_artifact_count,
      unique_artifact_path_count: custody.unique_artifact_path_count,
    },
    copied_artifacts: copied,
    result: 'pass',
    proof_boundary:
      'Production dossier artifact-set assembly and custody-verifier orchestration only. It proves every artifact path referenced by the completed production dossier was copied from operator-supplied source directories into one local artifact root and passed the custody verifier. It does not execute live acceptance tests, create detached signatures, validate signer authority, or replace owner/customer acceptance.',
  };
}

export async function writeAssemblyResult(outputPath, result) {
  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`);
}

if (import.meta.url === `file://${process.argv[1]?.replaceAll('\\', '/')}` || process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const options = parseArgs(process.argv.slice(2));
    const result = await assembleProductionDossierArtifactSet(options);
    await writeAssemblyResult(options.assemblyOutputPath, result);
    console.log(JSON.stringify(result));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
