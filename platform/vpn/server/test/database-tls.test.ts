import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { PeerCertificate } from 'node:tls';
import { afterEach, describe, expect, it } from 'vitest';
import { loadDatabaseSslConfiguration } from '../src/database-tls.js';

const directories: string[] = [];

afterEach(() => {
  for (const directory of directories.splice(0)) {
    rmSync(directory, { recursive: true, force: true });
  }
});

function caFile(): string {
  const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-database-tls-'));
  directories.push(directory);
  const path = join(directory, 'database-ca.pem');
  writeFileSync(path, 'commissioned-ca-pem');
  return path;
}

function certificate(subjectaltname: string): PeerCertificate {
  return {
    subject: { CN: 'certificate-cn-is-not-authoritative' },
    subjectaltname,
  } as unknown as PeerCertificate;
}

describe('PostgreSQL TLS configuration', () => {
  it('pins verify-full identity checks to the commissioned DNS SAN', () => {
    const ssl = loadDatabaseSslConfiguration({
      DATABASE_SSL: 'verify-full',
      DATABASE_SSL_CA_FILE: caFile(),
      DATABASE_SSL_SERVER_NAME: 'postgres-ha.internal',
    });

    expect(ssl).not.toBe(false);
    if (ssl === false) throw new Error('expected TLS configuration');
    expect(ssl).toMatchObject({
      rejectUnauthorized: true,
      servername: 'postgres-ha.internal',
      ca: 'commissioned-ca-pem',
    });
    expect(ssl.checkServerIdentity?.(
      'untrusted-library-hostname.example',
      certificate('DNS:postgres-ha.internal'),
    )).toBeUndefined();
    expect(ssl.checkServerIdentity?.(
      'postgres-ha.internal',
      certificate('DNS:attacker.internal'),
    )).toBeInstanceOf(Error);
  });

  it('checks an IP endpoint against an exact IP SAN', () => {
    const ssl = loadDatabaseSslConfiguration({
      DATABASE_SSL: 'verify-full',
      DATABASE_SSL_CA_FILE: caFile(),
      DATABASE_SSL_SERVER_NAME: '10.60.60.65',
    });

    if (ssl === false) throw new Error('expected TLS configuration');
    expect(ssl.servername).toBe('10.60.60.65');
    expect(ssl.checkServerIdentity?.(
      '',
      certificate('IP Address:10.60.60.65'),
    )).toBeUndefined();
    expect(ssl.checkServerIdentity?.(
      '',
      certificate('IP Address:10.60.60.66'),
    )).toBeInstanceOf(Error);
  });

  it('fails closed on incomplete or ambiguous verify-full input', () => {
    const databaseCaFile = caFile();
    expect(() => loadDatabaseSslConfiguration({
      DATABASE_SSL: 'verify-full',
      DATABASE_SSL_SERVER_NAME: 'postgres-ha.internal',
    })).toThrow(/DATABASE_SSL_CA_FILE is required for verify-full/u);
    expect(() => loadDatabaseSslConfiguration({
      DATABASE_SSL: 'verify-full',
      DATABASE_SSL_CA_FILE: databaseCaFile,
    })).toThrow(/DATABASE_SSL_SERVER_NAME is required for verify-full/u);
    for (const serverName of [
      '*.internal',
      'postgres-ha.internal.',
      ' postgres-ha.internal',
      'postgres_ha.internal',
      'https://postgres-ha.internal',
      '010.60.60.65',
    ]) {
      expect(() => loadDatabaseSslConfiguration({
        DATABASE_SSL: 'verify-full',
        DATABASE_SSL_CA_FILE: databaseCaFile,
        DATABASE_SSL_SERVER_NAME: serverName,
      })).toThrow(/one exact DNS name or IP address/u);
    }
    expect(() => loadDatabaseSslConfiguration({ DATABASE_SSL: 'prefer' })).toThrow(
      /disable, require, verify-ca, or verify-full/u,
    );
  });

  it('retains legacy modes only as explicit compatibility choices', () => {
    const databaseCaFile = caFile();
    expect(loadDatabaseSslConfiguration({ DATABASE_SSL: 'disable' })).toBe(false);
    expect(loadDatabaseSslConfiguration({ DATABASE_SSL: 'require' })).toEqual({
      rejectUnauthorized: false,
    });
    expect(loadDatabaseSslConfiguration({
      DATABASE_SSL: 'verify-ca',
      DATABASE_SSL_CA_FILE: databaseCaFile,
    })).toEqual({
      rejectUnauthorized: true,
      ca: 'commissioned-ca-pem',
    });
  });
});
