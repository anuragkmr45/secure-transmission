#!/usr/bin/env node
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = {
  '/hexshield/snapshot': {
    body: readFileSync(resolve(here, 'fixtures', 'hexshield-snapshot.v2.json'), 'utf8'),
    schemaVersion: '2',
  },
  '/hexdns/snapshot': {
    body: readFileSync(resolve(here, 'fixtures', 'hexdns-snapshot.v1.json'), 'utf8'),
    schemaVersion: '1',
  },
};

const port = parsePort(process.argv);

const server = createServer((request, response) => {
  const requestUrl = new URL(request.url ?? '/', `http://${request.headers.host ?? 'localhost'}`);
  if (request.method !== 'GET') return sendJson(response, 405, { error: 'method_not_allowed' });
  if (!fixtures[requestUrl.pathname]) return sendJson(response, 404, { error: 'not_found' });
  const fixture = fixtures[requestUrl.pathname];
  if (requestUrl.searchParams.get('schema_version') !== fixture.schemaVersion) {
    return sendJson(response, 422, { error: 'schema_version_required' });
  }
  const afterGeneration = requestUrl.searchParams.get('after_generation');
  if (afterGeneration === null || !/^(0|[1-9][0-9]{0,15})$/u.test(afterGeneration)) {
    return sendJson(response, 422, { error: 'after_generation_invalid' });
  }
  const body = fixture.body;
  response.writeHead(200, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  });
  response.end(body);
});

server.listen(port, '127.0.0.1', () => {
  process.stdout.write(`secureTransmission integration mock server listening on http://127.0.0.1:${port}\n`);
});

function sendJson(response, status, value) {
  const body = JSON.stringify(value);
  response.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  });
  response.end(body);
}

function parsePort(argv) {
  const index = argv.indexOf('--port');
  const value = index >= 0 ? argv[index + 1] : '18081';
  if (!/^[1-9][0-9]{0,4}$/u.test(value) || Number(value) > 65535) {
    throw new Error('--port must be a TCP port between 1 and 65535');
  }
  return Number(value);
}
