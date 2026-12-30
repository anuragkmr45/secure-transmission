#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import https from 'node:https';
import { pathToFileURL } from 'node:url';

if (isMain()) {
  run().catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exit(1);
  });
}

export function validateDirectDenialEvidence(evidence) {
  if (evidence.outcome === 'tls_rejected') {
    const detail = `${evidence.code ?? ''} ${evidence.message ?? ''}`;
    return /CERT|certificate|alert|ECONNRESET|socket hang up|handshake/i.test(detail)
      ? null
      : `Expected TLS client-certificate rejection, got ${detail.trim() || 'unknown error'}`;
  }

  if (evidence.outcome === 'http_rejected') {
    if (evidence.tls_protocol !== 'TLSv1.3') {
      return `Expected TLSv1.3 on HTTP rejection path, got ${evidence.tls_protocol ?? 'unknown'}`;
    }
    if (evidence.status !== 403) {
      return `Expected HTTP 403 without a client certificate, got ${evidence.status ?? 'missing'}`;
    }
    if (!/valid enrolled device certificate is required/i.test(evidence.body ?? '')) {
      return 'Expected no-certificate denial body to mention the enrolled device certificate requirement';
    }
    return null;
  }

  return `Expected TLS or HTTP rejection evidence, got ${evidence.outcome ?? 'unknown'}`;
}

async function run() {
  const host = process.env.DEMO_TUNNEL_HOST ?? '192.168.0.8';
  const port = Number(process.env.DEMO_TUNNEL_PORT ?? 9443);
  const caFile = process.env.DEMO_TUNNEL_CA;
  if (!caFile) {
    throw new Error('DEMO_TUNNEL_CA is required');
  }

  const evidence = await collectDirectDenialEvidence({ host, port, caFile });
  process.stdout.write(`${JSON.stringify(evidence)}\n`);
  const failure = validateDirectDenialEvidence(evidence);
  if (failure) throw new Error(failure);
}

function collectDirectDenialEvidence({ host, port, caFile }) {
  return new Promise((resolve) => {
    const request = https.request({
      host,
      port,
      path: '/',
      method: 'GET',
      ca: readFileSync(caFile),
      rejectUnauthorized: true,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      timeout: 8_000,
    }, (response) => {
      const socket = response.socket;
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => {
        const cipher = socket.getCipher();
        resolve({
          outcome: 'http_rejected',
          status: response.statusCode,
          tls_protocol: socket.getProtocol(),
          cipher: cipher?.standardName ?? cipher?.name ?? null,
          body: Buffer.concat(chunks).toString('utf8').slice(0, 500),
        });
      });
    });
    request.on('timeout', () => {
      request.destroy(new Error('request timed out'));
    });
    request.on('error', (error) => {
      resolve({
        outcome: 'tls_rejected',
        code: error.code ?? null,
        message: error.message,
      });
    });
    request.end();
  });
}

function isMain() {
  return process.argv[1] !== undefined
    && import.meta.url === pathToFileURL(process.argv[1]).href;
}
