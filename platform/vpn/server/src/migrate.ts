import { loadConfig } from './config.js';
import { createPool } from './db.js';
import { runMigrations } from './migrations.js';

const config = loadConfig();
const pool = createPool(config.database);

try {
  const applied = await runMigrations(pool, config.migrationsDir);
  process.stdout.write(`${applied.length === 0 ? 'Database is current' : `Applied migrations: ${applied.join(', ')}`}\n`);
} finally {
  await pool.end();
}
