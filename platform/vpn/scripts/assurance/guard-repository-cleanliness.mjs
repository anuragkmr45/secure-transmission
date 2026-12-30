import { readdir, readFile } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';

const workspace = resolve(process.env.SECURE_TRANSMISSION_REPOSITORY_GUARD_WORKSPACE ?? process.cwd());
const ignoredDirectories = new Set([
  '.git',
  '.dotnet',
  '.dotnet-cli-home',
  '.nuget-packages',
  'node_modules',
  'bin',
  'obj',
  'dist',
  'coverage',
  'TestResults',
]);
const timestampedEvidencePattern = /(?:test-evidence|proofpack|guard)-\d{8}T\d{6}Z?(?:\.(?:out|err))?\.(?:json|log|txt)$/iu;
const forbiddenArchivePattern = /\.(?:zip|tar|tgz|tar\.gz)$/iu;
const macMetadataPattern = /(?:^|[\\/])(?:__MACOSX|\.DS_Store|\._[^\\/]+)$/u;
const copiedRuntimeDirectoryPattern = /(?:^|\/)demo-recommission-[^/]+\/runtime$/iu;
const secretBearingRuntimePathPattern =
  /(?:^|\/)(?:(?:.*\/)?runtime\/secrets\/[^/]+|(?:.*\/)?runtime\/(?:tls|retired-pki)(?:\/[^/]+)*\/[^/]*(?:privkey|private[-_]?key|password|secret|token|mfa[-_]?qr|bootstrap[-_]?hmac)[^/]*|(?:.*\/)?runtime\/[^/]*\.(?:pfx|p12|key|jks|keystore))$/iu;
const unsafeProductionCopyPattern = /\b(?:raw seed|qrng seed|dummy seed|private key pem|pfx password|pkcs12 bundle)\b/giu;
const safeSecretReferenceContextPattern =
  /(?:\breject(?:s|ed|ion)?\b|\bforbid(?:s|den)?\b|\bprohibit(?:s|ed)?\b|\bmust\s+not\b|\bmust\s+never\b|\bnever\b|\bdo\s+not\b|\bdoes\s+not\b|\bwithout\b|\bno\s+|\bno-|\bnot\s+|\bden(?:y|ied)\b|\bblock(?:s|ed)?\b|\bstop\s+conditions?\b|\bguard\b|\bdetector\b|\bsentinel\b|\bboundary\b|\bforbidden(?:\b|[A-Z_])|unsafeProductionCopyPattern\b|\bsource-locks\b|\bretained[^.\n]{0,80}rejection\b)/iu;
const textFilePattern = /\.(?:md|txt|json|yaml|yml|ts|tsx|js|mjs|cs|xml|xaml|sql|ps1|sh)$/iu;

const failures = [];

await walk(workspace);

if (failures.length > 0) {
  process.stderr.write(`Repository cleanliness guard failed:\n${failures.map((item) => `- ${item}`).join('\n')}\n`);
  process.exit(1);
}

process.stdout.write('Repository cleanliness guard passed.\n');

async function walk(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = join(directory, entry.name);
    const repoPath = relative(workspace, fullPath).replaceAll('\\', '/');
    if (entry.isDirectory()) {
      // Operational state is intentionally local and excluded by .gitignore.
      // A running demo may update it while this source-tree guard executes.
      if (repoPath === 'deploy/runtime') continue;
      if (copiedRuntimeDirectoryPattern.test(repoPath)) {
        failures.push(`${repoPath} is copied generated runtime state; keep recommission secrets and certificates outside source control`);
        continue;
      }
      if (ignoredDirectories.has(entry.name)) continue;
      if (macMetadataPattern.test(repoPath)) {
        failures.push(`${repoPath} is macOS metadata`);
        continue;
      }
      await walk(fullPath);
      continue;
    }
    if (!entry.isFile()) continue;
    if (macMetadataPattern.test(repoPath)) {
      failures.push(`${repoPath} is macOS metadata`);
    }
    if (secretBearingRuntimePathPattern.test(repoPath)) {
      failures.push(`${repoPath} is generated runtime secret material; keep it outside source control and rotate if exposed`);
    }
    if (forbiddenArchivePattern.test(entry.name)) {
      failures.push(`${repoPath} is an imported archive; extract only governed docs/fixtures`);
    }
    if (
      timestampedEvidencePattern.test(entry.name) &&
      !repoPath.endsWith('-latest.json') &&
      !repoPath.endsWith('-current.json')
    ) {
      failures.push(`${repoPath} is timestamped runtime evidence; move it to the immutable evidence store`);
    }
    if (textFilePattern.test(entry.name)) {
      const text = await readFile(fullPath, 'utf8').catch(() => '');
      const unsafeTerms = findUnsafeProductionCopyTerms(text);
      if (unsafeTerms.length > 0 && !repoPath.endsWith('guard-repository-cleanliness.mjs')) {
        failures.push(`${repoPath} contains copyable secret/seed wording (${[...new Set(unsafeTerms)].sort().join(', ')}); use explicit sentinels and no raw material`);
      }
    }
  }
}

function findUnsafeProductionCopyTerms(text) {
  const unsafeTerms = [];
  const lines = text.split(/\r?\n/u);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    unsafeProductionCopyPattern.lastIndex = 0;
    const matches = [...line.matchAll(unsafeProductionCopyPattern)].map((match) => match[0].toLowerCase());
    if (matches.length === 0) continue;
    const context = lines.slice(Math.max(0, index - 8), index + 1).join(' ');
    if (safeSecretReferenceContextPattern.test(context)) continue;
    unsafeTerms.push(...matches);
  }
  return unsafeTerms;
}
