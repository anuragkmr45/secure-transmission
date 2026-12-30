import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { ControlPlaneStore } from './store/types.js';

export async function expectedMigrationManifest(directory: string): Promise<Record<string, string>> {
  const files = (await readdir(directory)).filter((file) => /^\d+_[a-z0-9_-]+\.sql$/u.test(file)).sort();
  const entries = await Promise.all(files.map(async (file) => {
    const checksum = createHash('sha256').update(await readFile(join(directory, file))).digest('hex');
    return [file, checksum] as const;
  }));
  return Object.fromEntries(entries);
}

export async function schemaCompatibility(store: ControlPlaneStore, expected: Record<string, string>): Promise<{ compatible: boolean; expected: string[]; applied: string[] }> {
  const applied = await store.getAppliedMigrations();
  const expectedNames = Object.keys(expected).sort();
  const appliedNames = Object.keys(applied).sort();
  const compatible = expectedNames.length === appliedNames.length
    && expectedNames.every((name, index) => name === appliedNames[index] && expected[name] === applied[name]);
  return { compatible, expected: expectedNames, applied: appliedNames };
}

export async function assertSchemaCompatible(store: ControlPlaneStore, directory: string): Promise<void> {
  const result = await schemaCompatibility(store, await expectedMigrationManifest(directory));
  if (!result.compatible) throw new Error(`Database schema mismatch: expected [${result.expected.join(', ')}], applied [${result.applied.join(', ')}]`);
}
