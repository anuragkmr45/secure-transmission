import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { DatabasePool } from './db.js';

interface AppliedMigration {
  version: string;
  checksum: string;
}

export async function runMigrations(pool: DatabasePool, directory: string): Promise<string[]> {
  const client = await pool.connect();
  const appliedNow: string[] = [];
  try {
    await client.query('SELECT pg_advisory_lock($1)', [1_907_202_607]);
    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version text PRIMARY KEY,
        checksum text NOT NULL,
        applied_at timestamptz NOT NULL DEFAULT now()
      )
    `);
    const existingResult = await client.query<AppliedMigration>('SELECT version, checksum FROM schema_migrations');
    const existing = new Map(existingResult.rows.map((row) => [row.version, row.checksum]));
    const files = (await readdir(directory)).filter((file) => /^\d+_[a-z0-9_-]+\.sql$/u.test(file)).sort();
    for (const file of files) {
      const sql = await readFile(join(directory, file), 'utf8');
      const checksum = createHash('sha256').update(sql).digest('hex');
      const previousChecksum = existing.get(file);
      if (previousChecksum) {
        if (previousChecksum !== checksum) throw new Error(`Applied migration ${file} has been modified`);
        continue;
      }
      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations(version, checksum) VALUES ($1, $2)', [file, checksum]);
        await client.query('COMMIT');
        appliedNow.push(file);
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      }
    }
    return appliedNow;
  } finally {
    await client.query('SELECT pg_advisory_unlock($1)', [1_907_202_607]).catch(() => undefined);
    client.release();
  }
}
