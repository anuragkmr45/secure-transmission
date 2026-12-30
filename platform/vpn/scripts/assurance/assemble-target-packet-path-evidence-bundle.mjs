#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { copyFile, mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { basename, resolve, sep } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

import { verifyTargetPacketPathEvidenceBundle } from './verify-target-packet-path-evidence-bundle.mjs';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const defaultContractPath = resolve(root, 'deploy', 'kubernetes', 'commissioning', 'target-packet-path-acceptance.example.json');

function parseArgs(argv) {
  const options = {
    contractPath: defaultContractPath,
    outputDirectory: undefined,
    sourceDirectories: [],
    verificationOutputPath: undefined,
    requireNoSentinels: false,
    allowOverwrite: false,
    allowNonProductionSourceDirectories: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--contract') {
      index += 1;
      if (!argv[index]) throw new Error('--contract requires a path');
      options.contractPath = resolve(argv[index]);
    } else if (arg === '--output-directory') {
      index += 1;
      if (!argv[index]) throw new Error('--output-directory requires a path');
      options.outputDirectory = resolve(argv[index]);
    } else if (arg === '--source-directory' || arg === '--linux-directory' || arg === '--windows-directory' || arg === '--evidence-directory') {
      index += 1;
      if (!argv[index]) throw new Error(`${arg} requires a path`);
      options.sourceDirectories.push(resolve(argv[index]));
    } else if (arg === '--verification-output') {
      index += 1;
      if (!argv[index]) throw new Error('--verification-output requires a path');
      options.verificationOutputPath = resolve(argv[index]);
    } else if (arg === '--require-no-sentinels') {
      options.requireNoSentinels = true;
    } else if (arg === '--allow-overwrite') {
      options.allowOverwrite = true;
    } else if (arg === '--allow-non-production-source-directories') {
      options.allowNonProductionSourceDirectories = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  if (!options.outputDirectory) throw new Error('--output-directory is required');
  if (options.sourceDirectories.length === 0) {
    throw new Error('at least one --source-directory, --linux-directory, --windows-directory, or --evidence-directory is required');
  }
  options.verificationOutputPath ??= resolve(options.outputDirectory, 'target-packet-path-evidence-bundle-verification.json');
  return options;
}

function isFlatArtifactName(value) {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    basename(value) === value &&
    !value.includes('/') &&
    !value.includes('\\') &&
    !value.includes('..') &&
    !value.includes(':') &&
    !value.startsWith('.')
  );
}

function isInside(parent, child) {
  return child === parent || child.startsWith(`${parent}${sep}`);
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isSha256Hex(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/iu.test(value);
}

function sameSet(actual, expected) {
  return actual.length === expected.length && expected.every((item) => actual.includes(item));
}

const nonProductionSourceDirectoryPattern =
  /(?:^|\/)(?:local-proof-pack-[^/]+|demo-evidence-manifest(?:-[^/]+)?|demo-acceptance-[^/]+|test-evidence|spikes|examples?)(?:\/|$)/iu;

function findNonProductionSourceDirectories(sourceDirectories) {
  return sourceDirectories.filter((directory) => nonProductionSourceDirectoryPattern.test(directory.replaceAll('\\', '/')));
}

async function pathExists(path) {
  try {
    await stat(path);
    return true;
  } catch (error) {
    if (error?.code === 'ENOENT') return false;
    throw error;
  }
}

async function listDirectoryFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  return entries.filter((entry) => entry.isFile()).map((entry) => entry.name);
}

async function findSourceMatches(sourceDirectories, fileName) {
  const matches = [];
  for (const sourceDirectory of sourceDirectories) {
    const candidate = resolve(sourceDirectory, fileName);
    if (!isInside(sourceDirectory, candidate)) {
      throw new Error(`source candidate escapes source directory: ${fileName}`);
    }
    if (await pathExists(candidate)) {
      matches.push(candidate);
    }
  }
  return matches;
}

async function sha256File(path) {
  return createHash('sha256').update(await readFile(path)).digest('hex');
}

export async function assembleTargetPacketPathEvidenceBundle(options) {
  const contractSource = await readFile(options.contractPath, 'utf8');
  const contract = JSON.parse(contractSource);
  if (contract.kind !== 'secure-transmission.target-packet-path-acceptance.v1') {
    throw new Error('contract has unexpected kind');
  }

  const retainedEvidence = contract.retainedEvidence ?? {};
  const retainedEntries = Object.entries(retainedEvidence);
  const expectedFiles = retainedEntries.map(([, fileName]) => fileName);
  const retainedEvidenceKeys = retainedEntries.map(([key]) => key);
  const retainedEvidenceSha256 = contract.retainedEvidenceSha256;
  const retainedEvidenceSha256IsRecord = isRecord(retainedEvidenceSha256);
  const retainedEvidenceSha256Keys = retainedEvidenceSha256IsRecord ? Object.keys(retainedEvidenceSha256) : [];
  const missingHashBindings = retainedEvidenceSha256IsRecord
    ? retainedEvidenceKeys.filter((key) => !retainedEvidenceSha256Keys.includes(key))
    : [];
  const staleHashBindings = retainedEvidenceSha256IsRecord
    ? retainedEvidenceSha256Keys.filter((key) => !retainedEvidenceKeys.includes(key))
    : [];
  const malformedHashBindings = retainedEvidenceSha256IsRecord
    ? Object.entries(retainedEvidenceSha256).filter(([, value]) => !isSha256Hex(value)).map(([key]) => key)
    : [];
  const retainedEvidenceSha256KeysMatch =
    retainedEvidenceSha256IsRecord &&
    sameSet(retainedEvidenceSha256Keys, retainedEvidenceKeys);
  const productionHashBindingsReady =
    !options.requireNoSentinels ||
    (
      retainedEvidenceSha256IsRecord &&
      retainedEvidenceSha256KeysMatch &&
      malformedHashBindings.length === 0
    );
  const invalidNames = expectedFiles.filter((fileName) => !isFlatArtifactName(fileName));
  if (invalidNames.length > 0) {
    throw new Error(`retained evidence names must be flat relative artifact names: ${invalidNames.join(', ')}`);
  }

  const uniqueNames = new Set(expectedFiles);
  if (uniqueNames.size !== expectedFiles.length) {
    throw new Error('retained evidence artifact names must be unique');
  }

  await mkdir(options.outputDirectory, { recursive: true });
  const copiedArtifacts = [];
  const missingArtifacts = [];
  const duplicateSourceArtifacts = [];
  const existingOutputArtifacts = [];
  const hashMismatchedArtifacts = [];
  const nonProductionSourceDirectories = options.allowNonProductionSourceDirectories
    ? []
    : findNonProductionSourceDirectories(options.sourceDirectories);

  if (nonProductionSourceDirectories.length === 0 && productionHashBindingsReady) {
    for (const [key, fileName] of retainedEntries) {
      const matches = await findSourceMatches(options.sourceDirectories, fileName);
      if (matches.length === 0) {
        missingArtifacts.push({ key, file: fileName });
        continue;
      }
      if (matches.length > 1) {
        duplicateSourceArtifacts.push({ key, file: fileName, sources: matches });
        continue;
      }

      const destination = resolve(options.outputDirectory, fileName);
      if (!isInside(options.outputDirectory, destination)) {
        throw new Error(`destination escapes output directory: ${fileName}`);
      }
      if (!options.allowOverwrite && (await pathExists(destination))) {
        existingOutputArtifacts.push({ key, file: fileName, destination });
        continue;
      }
      await copyFile(matches[0], destination);
      if (options.requireNoSentinels) {
        const actualSha256 = await sha256File(destination);
        const expectedSha256 = String(retainedEvidenceSha256[key]).toLowerCase();
        if (actualSha256 !== expectedSha256) {
          hashMismatchedArtifacts.push({
            key,
            file: fileName,
            expectedSha256,
            actualSha256,
          });
        }
      }
      copiedArtifacts.push({ key, file: fileName, source: matches[0], destination });
    }
  }

  const assemblyChecks = [
    { name: 'contract has expected kind', passed: contract.kind === 'secure-transmission.target-packet-path-acceptance.v1' },
    { name: 'retained evidence names are flat and unique', passed: invalidNames.length === 0 && uniqueNames.size === expectedFiles.length },
    {
      name: 'source directories are commissioned target evidence directories, not local proof-pack, demo, example, spike, or test-evidence paths',
      passed: nonProductionSourceDirectories.length === 0,
      ...(nonProductionSourceDirectories.length === 0 ? {} : { details: { nonProductionSourceDirectories } }),
    },
    {
      name: 'completed site contract provides retainedEvidenceSha256 for every retained packet-path artifact',
      passed: !options.requireNoSentinels || retainedEvidenceSha256IsRecord,
    },
    {
      name: 'retainedEvidenceSha256 keys exactly match retainedEvidence keys in completed site contracts',
      passed: !options.requireNoSentinels || (missingHashBindings.length === 0 && staleHashBindings.length === 0 && retainedEvidenceSha256KeysMatch),
      ...(!options.requireNoSentinels || (missingHashBindings.length === 0 && staleHashBindings.length === 0 && retainedEvidenceSha256KeysMatch)
        ? {}
        : { details: { missingHashBindings, staleHashBindings, retainedEvidenceKeys, retainedEvidenceSha256Keys } }),
    },
    {
      name: 'retainedEvidenceSha256 values are valid SHA-256 digests in completed site contracts',
      passed: !options.requireNoSentinels || malformedHashBindings.length === 0,
      ...(!options.requireNoSentinels || malformedHashBindings.length === 0 ? {} : { details: { malformedHashBindings } }),
    },
    { name: 'every retained evidence artifact has exactly one source match', passed: missingArtifacts.length === 0 && duplicateSourceArtifacts.length === 0 },
    { name: 'output directory did not contain conflicting retained artifacts', passed: existingOutputArtifacts.length === 0 },
    { name: 'copied every retained evidence artifact into the flat bundle', passed: copiedArtifacts.length === expectedFiles.length },
    {
      name: 'copied retained packet-path artifacts match retainedEvidenceSha256',
      passed: !options.requireNoSentinels || hashMismatchedArtifacts.length === 0,
      ...(!options.requireNoSentinels || hashMismatchedArtifacts.length === 0 ? {} : { details: { hashMismatchedArtifacts } }),
    },
  ];

  const verification =
    assemblyChecks.every((check) => check.passed)
      ? await verifyTargetPacketPathEvidenceBundle({
          contractPath: options.contractPath,
          bundleDirectory: options.outputDirectory,
          outputPath: options.verificationOutputPath,
          requireNoSentinels: options.requireNoSentinels,
          allowExtraArtifacts: false,
        })
      : null;

  const result = assemblyChecks.every((check) => check.passed) && verification?.result === 'pass' ? 'pass' : 'fail';
  const bundleEntries = (await listDirectoryFiles(options.outputDirectory)).sort();

  return {
    kind: 'secure-transmission.target-packet-path-evidence-bundle-assembly.v1',
    generated_at_utc: new Date().toISOString(),
    contract: {
      path: options.contractPath,
      retainedEvidenceArtifacts: expectedFiles.length,
    },
    sourceDirectories: options.sourceDirectories,
    outputDirectory: options.outputDirectory,
    bundleEntries,
    copiedArtifacts,
    missingArtifacts,
    duplicateSourceArtifacts,
    existingOutputArtifacts,
    missingHashBindings,
    staleHashBindings,
    malformedHashBindings,
    hashMismatchedArtifacts,
    nonProductionSourceDirectories,
    assemblyChecks,
    verification,
    result,
    proof_boundary:
      'Target packet-path evidence bundle assembly and verifier orchestration only. It proves exact retained artifact files were copied from operator-supplied source directories into a flat bundle and immediately verified. It does not execute live packet tests, validate packet-capture payload contents, create detached signatures, or replace owner acceptance.',
  };
}

export async function writeAssemblyResult(outputPath, result) {
  await mkdir(resolve(outputPath, '..'), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const options = parseArgs(process.argv.slice(2));
    const result = await assembleTargetPacketPathEvidenceBundle(options);
    await writeAssemblyResult(resolve(options.outputDirectory, 'target-packet-path-evidence-bundle-assembly.json'), result);
    if (result.verification) {
      await writeFile(options.verificationOutputPath, `${JSON.stringify(result.verification, null, 2)}\n`, 'utf8');
    }
    console.log(JSON.stringify(result));
    if (result.result !== 'pass') {
      process.exitCode = 1;
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
