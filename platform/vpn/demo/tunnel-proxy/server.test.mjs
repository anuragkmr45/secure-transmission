import assert from 'node:assert/strict';
import net from 'node:net';
import { once } from 'node:events';
import test from 'node:test';
import { createTunnelProxy } from './server.mjs';

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

async function close(server) {
  if (!server.listening) return;
  server.close();
  await once(server, 'close');
}

function connect(port) {
  return net.createConnection({ host: '127.0.0.1', port });
}

test('proxy rejects connections beyond its conservative ceiling', async (context) => {
  const backendSockets = new Set();
  const backend = net.createServer((socket) => {
    backendSockets.add(socket);
    socket.once('close', () => backendSockets.delete(socket));
  });
  const backendPort = await listen(backend);
  const runtime = createTunnelProxy({
    backendHost: '127.0.0.1',
    backendPort,
    connectTimeoutMs: 500,
    idleTimeoutMs: 2_000,
    maxConnections: 1,
  });
  const proxyPort = await listen(runtime.server);
  const backendConnected = once(backend, 'connection');
  const first = connect(proxyPort);
  context.after(async () => {
    first.destroy();
    for (const socket of backendSockets) socket.destroy();
    await close(runtime.server);
    await close(backend);
  });
  await once(first, 'connect');
  await backendConnected;

  const second = connect(proxyPort);
  const secondClosed = once(second, 'close');
  await once(second, 'connect');
  await secondClosed;
  assert.equal(runtime.status().activeConnections, 1);
  assert.equal(backendSockets.size, 1);
});

test('proxy closes an otherwise connected tunnel after bidirectional idle expiry', async (context) => {
  const backendSockets = new Set();
  const backend = net.createServer((socket) => {
    backendSockets.add(socket);
    socket.once('close', () => backendSockets.delete(socket));
  });
  const backendPort = await listen(backend);
  const runtime = createTunnelProxy({
    backendHost: '127.0.0.1',
    backendPort,
    connectTimeoutMs: 500,
    idleTimeoutMs: 75,
    maxConnections: 2,
  });
  const proxyPort = await listen(runtime.server);
  const client = connect(proxyPort);
  const clientClosed = once(client, 'close');
  context.after(async () => {
    client.destroy();
    for (const socket of backendSockets) socket.destroy();
    await close(runtime.server);
    await close(backend);
  });
  await once(client, 'connect');
  await clientClosed;
  assert.equal(runtime.status().activeConnections, 0);
});
