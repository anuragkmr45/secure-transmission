#!/usr/bin/env node
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import http from "node:http";
import { promisify } from "node:util";

import { requireHexshieldComposeProject } from "../qa/docker-projects.mjs";

const execFileAsync = promisify(execFile);
const projectName = requireHexshieldComposeProject(process.env.HEXSHIELD_COMPOSE_PROJECT ?? "hexshield-cp3");
const adminPort = Number(process.env.HEXSHIELD_ENVOY_ADMIN_PORT ?? 9901);
const composeFile = new URL("../../deploy/compose/docker-compose.yml", import.meta.url).pathname;
const envoyConfigFile = new URL("../../deploy/envoy/gateway-a.yaml", import.meta.url).pathname;

function gatewayBlock(composeText) {
  return composeText.match(/\n  envoy-gateway-a:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
}

async function composePort(service, port) {
  try {
    const { stdout } = await execFileAsync("docker", [
      "compose",
      "-f",
      composeFile,
      "-p",
      projectName,
      "--profile",
      "pki",
      "--profile",
      "gateway",
      "port",
      service,
      String(port),
    ], {
      env: {
        ...process.env,
        HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "local-dev-only",
        HEXSHIELD_CP2_ISSUANCE_ENABLED: process.env.HEXSHIELD_CP2_ISSUANCE_ENABLED ?? "true",
      },
      maxBuffer: 1024 * 1024,
    });
    return { ok: true, stdout: stdout.trim() };
  } catch (error) {
    return { ok: false, stdout: String(error.stdout ?? "").trim(), stderr: String(error.stderr ?? "").trim() };
  }
}

function hostAdminUnreachable() {
  return new Promise((resolve) => {
    const request = http.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: adminPort,
      path: "/ready",
      timeout: 1500,
    }, () => resolve(false));
    request.on("timeout", () => {
      request.destroy();
      resolve(true);
    });
    request.on("error", () => resolve(true));
    request.end();
  });
}

const [envoyConfig, composeText] = await Promise.all([
  readFile(envoyConfigFile, "utf8"),
  readFile(composeFile, "utf8"),
]);
const gatewayCompose = gatewayBlock(composeText);
const adminConfigLoopback = /admin:\s*\n\s*address:\s*\n\s*socket_address:\s*\n\s*address: 127\.0\.0\.1\s*\n\s*port_value: 9901/.test(envoyConfig);
const composeAdminUnpublished = !/9901/.test(gatewayCompose);
const composeGatewayPublished = /"127\.0\.0\.1:\$\{HEXSHIELD_GATEWAY_PORT:-19443\}:9443"/.test(gatewayCompose);
const gatewayPublishedPort = await composePort("envoy-gateway-a", 9443);
const adminPublishedPort = await composePort("envoy-gateway-a", adminPort);
const hostAdminBlocked = await hostAdminUnreachable();

const ok = adminConfigLoopback &&
  composeAdminUnpublished &&
  composeGatewayPublished &&
  gatewayPublishedPort.ok &&
  gatewayPublishedPort.stdout.includes(`127.0.0.1:${process.env.HEXSHIELD_GATEWAY_PORT ?? "19443"}`) &&
  !adminPublishedPort.ok &&
  hostAdminBlocked;

console.log(JSON.stringify({
  ok,
  admin_config_loopback: adminConfigLoopback,
  compose_admin_unpublished: composeAdminUnpublished,
  compose_gateway_published: composeGatewayPublished,
  gateway_published_port: gatewayPublishedPort.stdout,
  admin_port_published: adminPublishedPort.ok,
  host_admin_unreachable: hostAdminBlocked,
}, null, 2));

process.exitCode = ok ? 0 : 1;
