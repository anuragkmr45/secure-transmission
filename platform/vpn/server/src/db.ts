import pg from 'pg';
import type { AppConfig } from './config.js';

const { Pool } = pg;

export type DatabasePool = InstanceType<typeof Pool>;

export function createPool(config: AppConfig['database']): DatabasePool {
  return new Pool({
    ...config,
    application_name: 'secure-transmission-control-plane',
    statement_timeout: 15_000,
    query_timeout: 20_000,
    idle_in_transaction_session_timeout: 15_000,
  });
}
