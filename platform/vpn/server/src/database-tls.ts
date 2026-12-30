import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import {
  checkServerIdentity,
  type ConnectionOptions,
  type PeerCertificate,
} from 'node:tls';

export type DatabaseSslMode = 'disable' | 'require' | 'verify-ca' | 'verify-full';

export type DatabaseSslConfiguration = false | ConnectionOptions;

const DNS_NAME = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$/u;

/**
 * Builds the node-postgres TLS options without inheriting PGSSLMODE or any
 * ambient libpq setting. `verify-full` pins certificate identity validation
 * to the commissioned DNS name or IP SAN, including when the TCP endpoint is
 * an IP address (node-postgres otherwise omits `servername` for IP hosts).
 */
export function loadDatabaseSslConfiguration(
  env: NodeJS.ProcessEnv,
): DatabaseSslConfiguration {
  const sslMode = env.DATABASE_SSL ?? 'disable';
  if (!isDatabaseSslMode(sslMode)) {
    throw new Error('DATABASE_SSL must be disable, require, verify-ca, or verify-full');
  }
  if (sslMode === 'disable') return false;

  const caPath = env.DATABASE_SSL_CA_FILE;
  if ((sslMode === 'verify-ca' || sslMode === 'verify-full') && !caPath) {
    throw new Error(`DATABASE_SSL_CA_FILE is required for ${sslMode}`);
  }
  const ca = caPath ? readFileSync(caPath, 'utf8') : undefined;

  if (sslMode === 'require') {
    // Compatibility mode for a local, isolated demo database. A supplied CA
    // retains the existing stronger behavior; commissioned deployments never
    // use this mode.
    return ca === undefined
      ? { rejectUnauthorized: false }
      : { rejectUnauthorized: true, ca };
  }
  if (sslMode === 'verify-ca') {
    // Retained for local/test compatibility. The chart and production
    // preflight require verify-full so this cannot be used for commissioning.
    return { rejectUnauthorized: true, ca };
  }

  const serverName = env.DATABASE_SSL_SERVER_NAME;
  if (!serverName) {
    throw new Error('DATABASE_SSL_SERVER_NAME is required for verify-full');
  }
  validateDatabaseServerName(serverName);
  return {
    rejectUnauthorized: true,
    ca,
    // node-postgres overwrites this with DATABASE_HOST for DNS endpoints, but
    // preserves it for IP endpoints. The pinned callback below is authoritative
    // in both cases and deliberately ignores the library-supplied hostname.
    servername: serverName,
    checkServerIdentity: (_hostname: string, certificate: PeerCertificate) =>
      checkServerIdentity(serverName, certificate),
  };
}

function isDatabaseSslMode(value: string): value is DatabaseSslMode {
  return value === 'disable'
    || value === 'require'
    || value === 'verify-ca'
    || value === 'verify-full';
}

function validateDatabaseServerName(value: string): void {
  const looksLikeIpv4 = /^(?:[0-9]+\.){3}[0-9]+$/u.test(value);
  if (
    value.trim() !== value
    || value.endsWith('.')
    || value.includes('*')
    || (looksLikeIpv4 && isIP(value) !== 4)
    || (isIP(value) === 0 && !DNS_NAME.test(value))
  ) {
    throw new Error(
      'DATABASE_SSL_SERVER_NAME must be one exact DNS name or IP address without whitespace, a wildcard, or a trailing dot',
    );
  }
}
