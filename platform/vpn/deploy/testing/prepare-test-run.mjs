import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { isRepositoryEvidencePath } from '../../scripts/lib/external-evidence-path.mjs';
import { initialCoverageReport, loadCoveragePlan } from './coverage-plan.mjs';

const root = new URL('../../', import.meta.url);
const definitions = JSON.parse(await readFile(new URL('./test-cases.json', import.meta.url), 'utf8'));
const template = JSON.parse(await readFile(new URL('./results.template.json', import.meta.url), 'utf8'));

try {
  const options = parseOptions(process.argv.slice(2), ['machines', 'output', 'coverage-plan']);
  const inventoryBytes = await readFile(options.machines);
  const inventory = JSON.parse(inventoryBytes.toString('utf8'));
  if (inventory.schemaVersion !== 1 || !['functional', 'full-ha'].includes(inventory.scope)
      || !Array.isArray(inventory.machines) || inventory.machines.length === 0) {
    throw new Error('Machine inventory must use schemaVersion 1, a known scope and a nonempty machine list.');
  }
  const ids = new Set();
  for (const machine of inventory.machines) {
    if (!machine || typeof machine.targetId !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/u.test(machine.targetId)
        || ids.has(machine.targetId)) throw new Error('Every machine needs a unique safe targetId.');
    ids.add(machine.targetId);
  }
  const endpointPlatforms = new Set(inventory.machines.filter((machine) => machine.role === 'endpoint').map((machine) => machine.platform));
  if (!['windows', 'macos', 'linux'].every((platform) => endpointPlatforms.has(platform))) {
    throw new Error('This cross-platform test package requires at least one registered target for Windows, macOS and Linux.');
  }
  const coverage = await loadCoveragePlan(options['coverage-plan'], inventory);
  if (isRepositoryEvidencePath(options.output, root)) throw new Error('Test results must be written outside the source tree.');
  const report = {
    ...template,
    siteId: inventory.siteId,
    scope: inventory.scope,
    releaseCandidate: inventory.releaseCandidate,
    sourceRevision: inventory.sourceRevision,
    releaseManifestSha256: inventory.releaseManifestSha256,
    machineInventorySha256: createHash('sha256').update(inventoryBytes).digest('hex'),
    runId: `st-test-${new Date().toISOString().replaceAll(/[-:.]/gu, '')}`,
    startedAtUtc: new Date().toISOString(),
    coverage: initialCoverageReport(coverage),
    results: [],
  };
  for (const test of definitions.cases.filter((test) => test.scope === 'both' || test.scope === inventory.scope)) {
    const targets = test.platforms.includes('environment') ? ['environment']
      : inventory.machines.filter((machine) => machine.role === 'endpoint' && test.platforms.includes(machine.platform)).map((machine) => machine.targetId);
    for (const targetId of targets) {
      report.results.push({
        ...template.results[0], caseId: test.id, targetId, evidence: [], measurements: {},
      });
    }
  }
  await writeFile(resolve(options.output), `${JSON.stringify(report, null, 2)}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
  process.stdout.write(`${JSON.stringify({ result: 'created', rows: report.results.length, scope: report.scope,
    coverageMode: coverage.mode, plannedCoverageRows: coverage.plan?.rows.length ?? 0,
    unassignedCoverageRows: [...coverage.assignments.values()].filter((targets) => targets.length === 0).length,
    output: resolve(options.output) })}\n`);
} catch (error) {
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 1;
}

function parseOptions(args, allowed) {
  const options = {};
  for (let index = 0; index < args.length; index += 2) {
    const name = args[index]?.slice(2);
    if (!args[index]?.startsWith('--') || !allowed.includes(name) || !args[index + 1] || options[name]) {
      throw new Error('Usage: node deploy/testing/prepare-test-run.mjs --machines FILE --output EXTERNAL_FILE [--coverage-plan FILE]');
    }
    options[name] = args[index + 1];
  }
  if (!['machines', 'output'].every((name) => options[name])) throw new Error('Both --machines and --output are required.');
  return options;
}
