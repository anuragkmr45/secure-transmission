#!/usr/bin/env node
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const workspace = resolve(
  process.env.SECURE_TRANSMISSION_REPOSITORY_GUARD_WORKSPACE ?? repoRoot,
);
const skippedDirectories = new Set([
  '.git',
  '.tmp',
  '.dotnet-cli-home',
  '.nuget-packages',
  'coverage',
  'dist',
  'node_modules',
  'test-results',
]);
const rootLifecycleScripts = new Set([
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepack',
  'postpack',
  'prepublish',
  'prepublishOnly',
]);

const findings = [];
const packageFiles = [];

walk(workspace);

for (const packageFile of packageFiles) {
  inspectPackage(packageFile);
}

if (findings.length > 0) {
  process.stderr.write(`Node package supply-chain guard failed:\n${findings.map((finding) => `- ${finding}`).join('\n')}\n`);
  process.exit(1);
}

process.stdout.write(`Node package supply-chain guard passed: ${packageFiles.length} package islands are private, lockfile-backed, and free of root lifecycle scripts.\n`);

function walk(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (skippedDirectories.has(entry.name)) continue;
      walk(join(directory, entry.name));
    } else if (entry.isFile() && entry.name === 'package.json') {
      packageFiles.push(join(directory, entry.name));
    }
  }
}

function inspectPackage(packageFile) {
  const directory = dirname(packageFile);
  const packageLabel = repoRelative(packageFile);
  const manifest = readJson(packageFile, packageLabel);
  if (manifest === null) return;

  if (manifest.private !== true) {
    findings.push(`${packageLabel} must set "private": true`);
  }

  const lifecycleScripts = Object.keys(manifest.scripts ?? {})
    .filter((scriptName) => rootLifecycleScripts.has(scriptName));
  if (lifecycleScripts.length > 0) {
    findings.push(`${packageLabel} declares root lifecycle scripts: ${lifecycleScripts.join(', ')}`);
  }

  const lockFile = join(directory, 'package-lock.json');
  if (!existsSync(lockFile)) {
    findings.push(`${packageLabel} must have a same-directory package-lock.json`);
    return;
  }

  const lockLabel = repoRelative(lockFile);
  const lock = readJson(lockFile, lockLabel);
  if (lock === null) return;

  if (lock.lockfileVersion !== 3) {
    findings.push(`${lockLabel} must use lockfileVersion 3`);
  }
  if (lock.name !== manifest.name) {
    findings.push(`${lockLabel} name must match ${packageLabel}`);
  }

  const rootPackage = lock.packages?.[''];
  if (rootPackage === null || typeof rootPackage !== 'object' || Array.isArray(rootPackage)) {
    findings.push(`${lockLabel} must include a root packages[""] entry`);
  } else {
    if (rootPackage.name !== manifest.name) {
      findings.push(`${lockLabel} root package name must match ${packageLabel}`);
    }
    if (rootPackage.version !== manifest.version && manifest.version !== undefined) {
      findings.push(`${lockLabel} root package version must match ${packageLabel}`);
    }
  }
}

function readJson(filename, label) {
  try {
    return JSON.parse(readFileSync(filename, 'utf8'));
  } catch {
    findings.push(`${label} must be valid JSON`);
    return null;
  }
}

function repoRelative(filename) {
  const local = relative(workspace, filename);
  if (!local.startsWith('..') && local !== '') return local.split(sep).join('/');
  return relative(repoRoot, filename).split(sep).join('/');
}
