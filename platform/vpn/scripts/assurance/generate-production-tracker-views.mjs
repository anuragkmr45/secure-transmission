import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const trackerJsonPath = join(repoRoot, 'trackers', 'secure-transmission-production-tracker.json');
const trackerMarkdownPath = join(repoRoot, 'trackers', 'secure-transmission-production-tracker.md');
const trackerCsvPath = join(repoRoot, 'trackers', 'secure-transmission-production-tracker.csv');
const checkOnly = process.argv.includes('--check');

const requiredRowFields = [
  'id',
  'clause',
  'component',
  'owner',
  'dependency',
  'status',
  'sourceHash',
  'evidence',
  'approver',
  'retestDate',
  'exception',
  'expiry',
];

const tracker = JSON.parse(await readFile(trackerJsonPath, 'utf8'));
validateTracker(tracker);

const rows = [...tracker.rows].sort((left, right) => left.id.localeCompare(right.id));
const markdown = renderMarkdown(tracker.allowedStatuses, rows);
const csv = renderCsv(rows);

if (checkOnly) {
  await assertUnchanged(trackerMarkdownPath, markdown);
  await assertUnchanged(trackerCsvPath, csv);
} else {
  await writeFile(trackerMarkdownPath, markdown, 'utf8');
  await writeFile(trackerCsvPath, csv, 'utf8');
}

function validateTracker(value) {
  if (!value || typeof value !== 'object' || value.schemaVersion !== 1) {
    throw new Error('production tracker schemaVersion must be 1');
  }
  if (!Array.isArray(value.allowedStatuses) || value.allowedStatuses.length === 0) {
    throw new Error('production tracker allowedStatuses must be a non-empty array');
  }
  const allowedStatuses = new Set(value.allowedStatuses);
  if (!Array.isArray(value.rows)) throw new Error('production tracker rows must be an array');
  const seen = new Set();
  for (const row of value.rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) throw new Error('production tracker row must be an object');
    for (const field of requiredRowFields) {
      if (!Object.hasOwn(row, field)) throw new Error(`production tracker row ${row.id ?? '<unknown>'} missing ${field}`);
    }
    if (seen.has(row.id)) throw new Error(`production tracker duplicate row ${row.id}`);
    seen.add(row.id);
    if (!/^ST-PROD-[0-9]{3}$/u.test(row.id)) throw new Error(`production tracker invalid row ID ${row.id}`);
    if (!allowedStatuses.has(row.status)) throw new Error(`production tracker invalid status ${row.status} for ${row.id}`);
    for (const field of ['clause', 'component', 'owner', 'dependency', 'sourceHash', 'evidence', 'approver']) {
      if (typeof row[field] !== 'string' || row[field].trim() === '') {
        throw new Error(`production tracker row ${row.id} has invalid ${field}`);
      }
    }
    for (const field of ['retestDate', 'exception', 'expiry']) {
      if (row[field] !== null && typeof row[field] !== 'string') {
        throw new Error(`production tracker row ${row.id} has invalid ${field}`);
      }
    }
    if (row.retestDate !== null && !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/u.test(row.retestDate)) {
      throw new Error(`production tracker row ${row.id} retestDate must be YYYY-MM-DD or null`);
    }
  }
}

function renderMarkdown(allowedStatuses, rows) {
  const lines = [
    '# secureTransmission Production Tracker',
    '',
    'Machine-authoritative source: `trackers/secure-transmission-production-tracker.json`.',
    '',
    `Allowed statuses: ${allowedStatuses.map((status) => `\`${status}\``).join(', ')}.`,
    '',
    '| ID | Clause | Component | Owner | Dependency | Status | Evidence |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    ...rows.map((row) => `| ${md(row.id)} | ${md(row.clause)} | ${md(row.component)} | ${md(row.owner)} | ${md(row.dependency)} | ${md(row.status)} | ${md(row.evidence)} |`),
    '',
  ];
  return lines.join('\n');
}

function renderCsv(rows) {
  const headers = [
    'id',
    'clause',
    'component',
    'owner',
    'dependency',
    'status',
    'sourceHash',
    'evidence',
    'approver',
    'retest_date',
    'exception',
    'expiry',
  ];
  const lines = [
    headers.join(','),
    ...rows.map((row) => [
      row.id,
      row.clause,
      row.component,
      row.owner,
      row.dependency,
      row.status,
      row.sourceHash,
      row.evidence,
      row.approver,
      row.retestDate ?? '',
      row.exception ?? '',
      row.expiry ?? '',
    ].map(csvCell).join(',')),
    '',
  ];
  return lines.join('\n');
}

function md(value) {
  return String(value).replaceAll('|', '\\|');
}

function csvCell(value) {
  const text = String(value);
  return /[",\r\n]/u.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

async function assertUnchanged(path, expected) {
  const actual = await readFile(path, 'utf8');
  if (actual !== expected) {
    throw new Error(`${path} is out of date; run node scripts/assurance/generate-production-tracker-views.mjs`);
  }
}
