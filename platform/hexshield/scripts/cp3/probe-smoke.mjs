#!/usr/bin/env node
import http from "node:http";

const probePort = Number(process.env.HEXSHIELD_PROBE_PORT ?? 18084);
const apiPort = Number(process.env.HEXSHIELD_COMPOSE_API_PORT ?? 18080);
const domain = "app.hexshield.test";

function requestJson({ port, method = "GET", path, body }) {
  return new Promise((resolve, reject) => {
    const payload = body ? Buffer.from(JSON.stringify(body)) : undefined;
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: {
        "content-type": "application/json",
        "content-length": payload?.length ?? 0,
      },
      timeout: 2000,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
    });
    request.on("timeout", () => {
      request.destroy();
      reject(new Error("probe smoke timeout"));
    });
    request.on("error", reject);
    if (payload) {
      request.write(payload);
    }
    request.end();
  });
}

const run = await requestJson({ port: probePort, method: "POST", path: "/run-once" });
const apps = await requestJson({ port: apiPort, path: "/api/v1/applications" });
const app = apps.body.applications?.find((item) => item.domain === domain);
const activation = app ? await requestJson({ port: apiPort, path: `/api/v1/applications/${app.id}/activation` }) : null;
const dashboard = await new Promise((resolve, reject) => {
  const request = http.request({ method: "GET", hostname: "127.0.0.1", port: apiPort, path: "/dashboard" }, async (response) => {
    const chunks = [];
    for await (const chunk of response) {
      chunks.push(chunk);
    }
    resolve({ statusCode: response.statusCode, body: Buffer.concat(chunks).toString("utf8") });
  });
  request.on("error", reject);
  request.end();
});

const ok = run.statusCode === 202 &&
  run.body.ok === true &&
  run.body.probe_result === "PASS" &&
  run.body.activation_status === "ACTIVE" &&
  app?.status === "ACTIVE" &&
  activation?.body.activation?.status === "ACTIVE" &&
  activation.body.activation.timeline.some((event) => event.status === "EXTERNAL_PROBE_PASSED") &&
  activation.body.activation.timeline.some((event) => event.status === "ACTIVE") &&
  dashboard.statusCode === 200 &&
  dashboard.body.includes("External verification passed") &&
  dashboard.body.includes("Active");

console.log(JSON.stringify({
  ok,
  probe_status: run.statusCode,
  probe_result: run.body.probe_result,
  activation_status: activation?.body.activation?.status,
  application_status: app?.status,
  timeline_events: activation?.body.activation?.timeline?.length ?? 0,
  dashboard_status: dashboard.statusCode,
  dashboard_activation_visible: dashboard.body.includes("External verification passed") && dashboard.body.includes("Active"),
  gateway_certificate: run.body.gateway_certificate ?? null,
  xds_version: run.body.xds?.version ?? null,
  sds_gateway_secret_version: run.body.sds?.gateway_secret_version ?? null,
  stronger_probe_checks: {
    certificate_chain_ok: run.body.checks?.certificate_chain_ok === true,
    certificate_san_ok: run.body.checks?.certificate_san_ok === true,
    certificate_not_expired: run.body.checks?.certificate_not_expired === true,
    xds_generation_ok: run.body.checks?.xds_generation_ok === true,
    sds_secret_version_ok: run.body.checks?.sds_secret_version_ok === true,
  },
}, null, 2));

process.exitCode = ok ? 0 : 1;
