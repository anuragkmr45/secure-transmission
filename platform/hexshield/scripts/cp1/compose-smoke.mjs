#!/usr/bin/env node
import { request } from "node:http";

const port = Number(process.env.HEXSHIELD_COMPOSE_API_PORT ?? 18080);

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
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ statusCode: res.statusCode, body: text ? JSON.parse(text) : {} });
      },
    );
    req.on("error", reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

function httpText(path) {
  return new Promise((resolve, reject) => {
    const req = request({ method: "GET", port, path }, async (res) => {
      const chunks = [];
      for await (const chunk of res) {
        chunks.push(chunk);
      }
      resolve({ statusCode: res.statusCode, body: Buffer.concat(chunks).toString("utf8") });
    });
    req.on("error", reject);
    req.end();
  });
}

const input = {
  domain: "app.hexshield.test",
  environment: "dev",
  site: "lab",
  gateway_cluster: "gateway-a",
  backend_identity: "backend.hexshield.test",
  backend_url: "https://backend.hexshield.test:9443",
};
const smokeId = process.env.HEXSHIELD_COMPOSE_SMOKE_ID ?? "cp1-compose";
const headers = {
  "Idempotency-Key": `${smokeId}-register-app`,
  "X-Correlation-Id": `${smokeId}-smoke`,
};

const ready = await httpJson("GET", "/readyz");
const before = await httpJson("GET", "/api/v1/operations/summary");
const created = await httpJson("POST", "/api/v1/applications", input, headers);
const replayed = await httpJson("POST", "/api/v1/applications", input, headers);
await new Promise((resolve) => setTimeout(resolve, 1500));
const listed = await httpJson("GET", "/api/v1/applications");
const operations = await httpJson("GET", "/api/v1/operations/summary");
const dashboard = await httpText("/dashboard");

const ok = ready.statusCode === 200 &&
  created.statusCode === 201 &&
  replayed.statusCode === 201 &&
  listed.body.applications.some((app) => app.domain === "app.hexshield.test") &&
  operations.body.operations.applications >= 1 &&
  operations.body.operations.outbox_processed > before.body.operations.outbox_processed &&
  operations.body.operations.audit_events >= 1 &&
  dashboard.statusCode === 200 &&
  dashboard.body.includes("HexShield Applications") &&
  dashboard.body.includes("app.hexshield.test");

console.log(JSON.stringify({
  ok,
  ready_status: ready.statusCode,
  created_status: created.statusCode,
  replayed_status: replayed.statusCode,
  applications: listed.body.applications.length,
  before_operations: before.body.operations,
  operations: operations.body.operations,
  dashboard_status: dashboard.statusCode,
}, null, 2));

process.exitCode = ok ? 0 : 1;
