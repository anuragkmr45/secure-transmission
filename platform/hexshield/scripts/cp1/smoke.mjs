#!/usr/bin/env node
import { request } from "node:http";
import { createPool, runMigrations } from "../../internal/control-plane/db.js";
import { listen } from "../../services/api/server.js";
import { processOutboxOnce } from "../../internal/control-plane/worker.js";

const port = Number(process.env.HEXSHIELD_SMOKE_PORT ?? 18080);
const pool = createPool(undefined, {
  purpose: "api",
  deploymentProfile: "lab",
  allowPlaintextLab: true,
});

function httpJson(method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body ? Buffer.from(JSON.stringify(body)) : undefined;
    const req = request(
      {
        method,
        port,
        path,
        headers: {
          "content-type": "application/json",
          "content-length": payload?.length ?? 0,
          ...headers,
        },
      },
      async (res) => {
        const chunks = [];
        for await (const chunk of res) {
          chunks.push(chunk);
        }
        resolve({ statusCode: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) });
      },
    );
    req.on("error", reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

try {
  await runMigrations(pool);
  const server = await listen({ port, pool, migrate: false });
  const input = {
    domain: "app.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test:9443",
  };
  const headers = { "Idempotency-Key": "cp1-smoke-register-app", "X-Correlation-Id": "cp1-smoke" };
  const created = await httpJson("POST", "/api/v1/applications", input, headers);
  const replayed = await httpJson("POST", "/api/v1/applications", input, headers);
  const listed = await httpJson("GET", "/api/v1/applications");
  const worker = await processOutboxOnce(pool);
  const audit = await pool.query("SELECT count(*)::int AS count FROM audit_events WHERE correlation_id = $1", ["cp1-smoke"]);

  await new Promise((resolve) => server.close(resolve));
  console.log(JSON.stringify({
    ok: created.statusCode === 201 && replayed.statusCode === 201 && listed.body.applications.length >= 1 && worker.processed >= 1 && audit.rows[0].count >= 1,
    created_status: created.statusCode,
    replayed_status: replayed.statusCode,
    applications: listed.body.applications.length,
    worker_processed: worker.processed,
    audit_events: audit.rows[0].count,
  }, null, 2));
} finally {
  await pool.end();
}
