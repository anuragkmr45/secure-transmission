import net from 'node:net';
import http from 'node:http';
import { pathToFileURL } from 'node:url';

function integerEnvironment(environment, name, fallback, minimum, maximum) {
  const value = Number(environment[name] ?? fallback);
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${name} must be an integer from ${minimum} through ${maximum}`);
  }
  return value;
}

export function createTunnelProxy({
  backendHost,
  backendPort,
  connectTimeoutMs,
  idleTimeoutMs,
  maxConnections,
}) {
  let activeConnections = 0;

  const server = net.createServer({ allowHalfOpen: false }, (client) => {
    if (activeConnections >= maxConnections) {
      client.destroy();
      return;
    }

    activeConnections += 1;
    const backend = net.createConnection({
      host: backendHost,
      port: backendPort,
      timeout: connectTimeoutMs,
    });
    let closed = false;
    let idleTimer = null;
    const closeBoth = () => {
      if (!closed) {
        closed = true;
        activeConnections -= 1;
      }
      if (idleTimer !== null) clearTimeout(idleTimer);
      client.destroy();
      backend.destroy();
    };
    const resetIdleDeadline = () => {
      if (idleTimer !== null) clearTimeout(idleTimer);
      idleTimer = setTimeout(closeBoth, idleTimeoutMs);
      idleTimer.unref();
    };

    backend.once('connect', () => {
      backend.setTimeout(0);
      resetIdleDeadline();
      client.on('data', resetIdleDeadline);
      backend.on('data', resetIdleDeadline);
      client.pipe(backend);
      backend.pipe(client);
    });
    backend.once('timeout', closeBoth);
    backend.once('error', closeBoth);
    backend.once('close', closeBoth);
    client.once('error', closeBoth);
    client.once('close', closeBoth);
  });

  return Object.freeze({
    server,
    status: () => Object.freeze({ activeConnections, maxConnections }),
  });
}

export function startTunnelProxy(environment = process.env) {
  const listenHost = environment.LISTEN_HOST ?? '0.0.0.0';
  const listenPort = integerEnvironment(environment, 'LISTEN_PORT', 9443, 1, 65_535);
  const backendHost = environment.BACKEND_HOST ?? '10.81.0.10';
  const backendPort = integerEnvironment(environment, 'BACKEND_PORT', 8444, 1, 65_535);
  const healthPort = integerEnvironment(environment, 'HEALTH_PORT', 9082, 1, 65_535);
  const connectTimeoutMs = integerEnvironment(environment, 'CONNECT_TIMEOUT_MS', 5_000, 250, 30_000);
  const idleTimeoutMs = integerEnvironment(environment, 'IDLE_TIMEOUT_MS', 120_000, 1_000, 600_000);
  const maxConnections = integerEnvironment(environment, 'MAX_CONNECTIONS', 128, 1, 10_000);

  const runtime = createTunnelProxy({
    backendHost,
    backendPort,
    connectTimeoutMs,
    idleTimeoutMs,
    maxConnections,
  });
  const proxy = runtime.server;
  let accepting = false;

  proxy.on('error', (error) => {
    accepting = false;
    process.stderr.write(`${JSON.stringify({ level: 'fatal', component: 'demo-tunnel-proxy', message: error.message })}\n`);
    process.exit(1);
  });

  proxy.listen(listenPort, listenHost, () => {
    accepting = true;
    process.stdout.write(`${JSON.stringify({
      level: 'info',
      component: 'demo-tunnel-proxy',
      listenHost,
      listenPort,
      backendHost,
      backendPort,
      maxConnections,
      idleTimeoutMs,
    })}\n`);
  });

  const health = http.createServer((request, response) => {
    if (request.method !== 'GET' || request.url !== '/healthz') {
      response.writeHead(404).end();
      return;
    }
    const status = runtime.status();
    response.writeHead(accepting ? 200 : 503, { 'content-type': 'application/json' });
    response.end(JSON.stringify({
      status: accepting ? 'ready' : 'starting',
      activeConnections: status.activeConnections,
      maxConnections: status.maxConnections,
    }));
  });
  health.listen(healthPort, '127.0.0.1');

  const shutdown = () => {
    accepting = false;
    health.close();
    proxy.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 5_000).unref();
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
  return Object.freeze({ proxy, health, runtime });
}

if (
  process.argv[1]
  && import.meta.url === pathToFileURL(process.argv[1]).href
) {
  startTunnelProxy();
}
