import { lstat, open, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, resolve } from 'node:path';
import { AuditService } from '../audit/service.js';
import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { issueApprovedDeviceBootstrap } from '../domain/device-bootstrap-issuance.js';
import { PostgresStore } from '../store/postgres.js';

const options = new Map<string, string>();
const allowed = new Set(['device-id', 'output-file', 'approver', 'change-id', 'lifetime-seconds']);
for (let index = 2; index < process.argv.length; index += 2) {
  const name = process.argv[index]?.replace(/^--/u, ''); const value = process.argv[index + 1];
  if (!name || !allowed.has(name) || options.has(name) || !value || value.startsWith('--')) throw new Error('Invalid or duplicate device-bootstrap argument.');
  options.set(name, value);
}
function required(name: string) { const value = options.get(name); if (!value) throw new Error(`--${name} is required`); return value; }
const output = required('output-file');
if (!isAbsolute(output)) throw new Error('--output-file must be an absolute path in protected delivery storage.');
let ancestor = dirname(resolve(output));
const outputParent = ancestor;
const ownerUid = process.getuid?.() ?? -1;
while (true) {
  const entry = await lstat(ancestor);
  const trustedStickyAncestor = ancestor !== outputParent && entry.uid === 0 && (entry.mode & 0o1000) !== 0;
  if (!entry.isDirectory() || entry.isSymbolicLink() || process.platform !== 'win32' && (entry.uid !== 0 && entry.uid !== ownerUid || (entry.mode & 0o022) !== 0 && !trustedStickyAncestor)) {
    throw new Error('Bootstrap output requires trusted, non-writable directory ancestry without symbolic links.');
  }
  const parent = dirname(ancestor); if (parent === ancestor) break; ancestor = parent;
}
// Reserve a new private delivery file before authorizing issuance. Never follow
// or overwrite an existing file and never print the bootstrap bearer token.
const file = await open(output, 'wx', 0o600);
let written = false;
let store: PostgresStore | undefined;
try {
  const config = loadConfig();
  if (!config.deviceCertificateBootstrapAuthorization) throw new Error('Device bootstrap authorization is not commissioned.');
  store = new PostgresStore(createPool(config.database));
  const issued = await issueApprovedDeviceBootstrap({ deviceId: required('device-id'), approver: required('approver'), changeId: required('change-id'),
    lifetimeSeconds: Number(options.get('lifetime-seconds') ?? '300'), configuration: config.deviceCertificateBootstrapAuthorization,
    store, audit: new AuditService(store, config.fieldEncryptionKey) });
  await file.writeFile(`${issued.authorization}\n`, 'utf8'); await file.sync(); written = true;
  process.stdout.write(`${JSON.stringify({ device_id: required('device-id'), expires_at: issued.expiresAt, authorization_written: true })}\n`);
} finally {
  await file.close(); await store?.close(); if (!written) await unlink(output);
}
