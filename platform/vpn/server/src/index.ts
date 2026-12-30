import { AuditService } from './audit/service.js';
import { buildApp } from './app.js';
import { loadConfig } from './config.js';
import { createPool } from './db.js';
import { PostgresStore } from './store/postgres.js';
import { assertSchemaCompatible } from './schema-compatibility.js';

const config = loadConfig();
const store = new PostgresStore(createPool(config.database));
const audit = new AuditService(store, config.fieldEncryptionKey);
await assertSchemaCompatible(store, config.migrationsDir);
const app = await buildApp({ config, store, audit });

const shutdown = async (signal: string) => {
  app.log.info({ signal }, 'shutting down');
  await app.close();
  process.exit(0);
};
process.once('SIGTERM', () => { void shutdown('SIGTERM'); });
process.once('SIGINT', () => { void shutdown('SIGINT'); });

try {
  await app.listen({ host: config.host, port: config.port });
} catch (error) {
  app.log.fatal({ err: error }, 'startup failed');
  await app.close();
  process.exit(1);
}
