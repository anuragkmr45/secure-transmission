import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const trackerPath = resolve(
  process.env.SECURE_TRANSMISSION_PRODUCTION_TRACKER_PATH
  ?? join(repoRoot, 'trackers', 'secure-transmission-production-tracker.json'),
);
const blockerRegisterPath = resolve(
  process.env.SECURE_TRANSMISSION_EXTERNAL_BLOCKER_REGISTER_PATH
  ?? join(repoRoot, 'Docs', 'STATUS.md'),
);

const tracker = JSON.parse(await readFile(trackerPath, 'utf8'));
const blockerRegister = await readFile(blockerRegisterPath, 'utf8');
const failures = validateTrackerStatus(tracker, blockerRegister);

if (failures.length > 0) {
  process.stderr.write(`Production tracker status guard failed:\n${failures.map((failure) => `- ${failure}`).join('\n')}\n`);
  process.exit(1);
}

const rows = tracker.rows;
const counts = rows.reduce((result, row) => {
  result[row.status] = (result[row.status] ?? 0) + 1;
  return result;
}, {});

process.stdout.write(`${JSON.stringify({
  kind: 'secure-transmission.production-tracker-status-guard.v1',
  result: 'pass',
  tracker: trackerPath,
  blockerRegister: blockerRegisterPath,
  rowCount: rows.length,
  statusCounts: counts,
  blockedExternalRows: rows
    .filter((row) => row.status === 'BLOCKED_EXTERNAL')
    .map((row) => ({ id: row.id, owner: row.owner, dependency: row.dependency })),
}, null, 2)}\n`);

export function validateTrackerStatus(trackerValue, blockerRegisterMarkdown) {
  const errors = [];
  if (!trackerValue || typeof trackerValue !== 'object' || trackerValue.schemaVersion !== 1) {
    return ['production tracker schemaVersion must be 1'];
  }
  if (!Array.isArray(trackerValue.rows)) return ['production tracker rows must be an array'];
  const rows = trackerValue.rows;
  const rowById = new Map();
  const registerSections = [...blockerRegisterMarkdown.matchAll(/<!-- external-blockers:start -->([\s\S]*?)<!-- external-blockers:end -->/gu)];
  if (registerSections.length !== 1) {
    return ['STATUS.md must contain exactly one delimited external blocker register'];
  }
  const registerIds = new Set(
    [...registerSections[0][1].matchAll(/\|\s*(ST-PROD-[0-9]{3})\s*\|/gu)].map((match) => match[1]),
  );

  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      errors.push('production tracker row must be an object');
      continue;
    }
    if (typeof row.id !== 'string' || !/^ST-PROD-[0-9]{3}$/u.test(row.id)) {
      errors.push(`production tracker row has invalid id ${String(row.id)}`);
      continue;
    }
    if (rowById.has(row.id)) errors.push(`production tracker duplicate row ${row.id}`);
    rowById.set(row.id, row);
    for (const field of ['clause', 'component', 'owner', 'dependency', 'status', 'sourceHash', 'evidence', 'approver']) {
      if (typeof row[field] !== 'string' || row[field].trim() === '') {
        errors.push(`${row.id} has invalid ${field}`);
      }
    }
    if (row.status === 'IN_PROGRESS') {
      errors.push(`${row.id} is still IN_PROGRESS; classify as DEV_VERIFIED with evidence or BLOCKED_EXTERNAL with owner/input`);
    }
    if (row.status === 'BLOCKED_EXTERNAL') {
      validateBlockedExternalRow(row, registerIds, errors);
    }
    if (row.status === 'DEV_VERIFIED') {
      validateDevVerifiedRow(row, errors);
    }
  }

  for (const registerId of registerIds) {
    if (registerId === 'ST-PROD-XXX') continue;
    const row = rowById.get(registerId);
    if (!row) {
      errors.push(`${registerId} appears in external blocker register but not in tracker`);
      continue;
    }
    if (row.status !== 'BLOCKED_EXTERNAL') {
      errors.push(`${registerId} appears in external blocker register but tracker status is ${row.status}`);
    }
  }

  return errors;
}

function validateBlockedExternalRow(row, registerIds, errors) {
  if (!registerIds.has(row.id)) {
    errors.push(`${row.id} is BLOCKED_EXTERNAL but is missing from STATUS.md external blocker register`);
  }
  if (!row.evidence.includes('Docs/STATUS.md#external-blocker-register')) {
    errors.push(`${row.id} is BLOCKED_EXTERNAL but tracker evidence does not cite STATUS.md#external-blocker-register`);
  }
  if (/^(?:secureTransmission|shared)$/iu.test(row.owner.trim())) {
    errors.push(`${row.id} is BLOCKED_EXTERNAL but owner is not an external authority`);
  }
  if (!/(?:purchaser|HexDNS|HexShield|custodian|authority|product teams)/u.test(row.owner)) {
    errors.push(`${row.id} external owner is not specific enough: ${row.owner}`);
  }
  if (!/(?:approved|commissioned|released|signed|evidence|key ceremony|contract-test|hardware|model|RFI)/iu.test(row.dependency)) {
    errors.push(`${row.id} dependency does not name the required external input`);
  }
  if (typeof row.exception !== 'string' || !/blocked until/u.test(row.exception)) {
    errors.push(`${row.id} exception must state the production acceptance is blocked until named evidence is supplied`);
  }
}

function validateDevVerifiedRow(row, errors) {
  if (typeof row.retestDate !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/u.test(row.retestDate)) {
    errors.push(`${row.id} DEV_VERIFIED row must retain a YYYY-MM-DD retestDate`);
  }
  if (typeof row.exception !== 'string' || row.exception.trim() === '') {
    errors.push(`${row.id} DEV_VERIFIED row must retain an exception/remaining-site-evidence note`);
  }
}
