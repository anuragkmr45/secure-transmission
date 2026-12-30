#!/usr/bin/env node
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const composeFile = "deploy/compose/docker-compose.yml";
const defaultPorts = {
  "hexshield-db": [{ published: 15432, target: 5432 }],
  "hexshield-api": [{ published: 18080, target: 8080 }],
  "hexshield-hexdns-fixture": [{ published: 18081, target: 8081 }],
  "hexshield-xds": [{ published: 18083, target: 8083 }],
  "hexshield-sds": [{ published: 18085, target: 8087 }],
  "envoy-gateway-a": [{ published: 19443, target: 9443 }],
  "hexshield-probe": [{ published: 18084, target: 8084 }],
  "hexshield-prometheus": [{ published: 19090, target: 9090 }],
  "hexshield-alertmanager": [{ published: 19093, target: 9093 }],
  "hexshield-grafana": [{ published: 13000, target: 3000 }],
  "hexshield-otel-collector": [
    { published: 13133, target: 13133 },
    { published: 14318, target: 4318 },
    { published: 18888, target: 8888 },
  ],
};
const overrideEnv = {
  HEXSHIELD_COMPOSE_DB_PORT: "25432",
  HEXSHIELD_COMPOSE_API_PORT: "28080",
  HEXSHIELD_HEXDNS_FIXTURE_PORT: "28081",
  HEXSHIELD_XDS_PORT: "28083",
  HEXSHIELD_SDS_STATE_PORT: "28085",
  HEXSHIELD_GATEWAY_PORT: "29443",
  HEXSHIELD_PROBE_PORT: "28084",
  HEXSHIELD_CP6_PROMETHEUS_PORT: "29090",
  HEXSHIELD_CP6_ALERTMANAGER_PORT: "29093",
  HEXSHIELD_CP6_GRAFANA_PORT: "23000",
  HEXSHIELD_CP6_OTEL_HEALTH_PORT: "23133",
  HEXSHIELD_CP6_OTEL_OTLP_PORT: "24318",
  HEXSHIELD_CP6_OTEL_METRICS_PORT: "28888",
};
const overridePorts = {
  "hexshield-db": [{ published: 25432, target: 5432 }],
  "hexshield-api": [{ published: 28080, target: 8080 }],
  "hexshield-hexdns-fixture": [{ published: 28081, target: 8081 }],
  "hexshield-xds": [{ published: 28083, target: 8083 }],
  "hexshield-sds": [{ published: 28085, target: 8087 }],
  "envoy-gateway-a": [{ published: 29443, target: 9443 }],
  "hexshield-probe": [{ published: 28084, target: 8084 }],
  "hexshield-prometheus": [{ published: 29090, target: 9090 }],
  "hexshield-alertmanager": [{ published: 29093, target: 9093 }],
  "hexshield-grafana": [{ published: 23000, target: 3000 }],
  "hexshield-otel-collector": [
    { published: 23133, target: 13133 },
    { published: 24318, target: 4318 },
    { published: 28888, target: 8888 },
  ],
};

const checks = [];

try {
  const defaults = await renderCompose();
  checks.push(validatePortSet("default_ports", defaults, defaultPorts));
  const overrides = await renderCompose(overrideEnv);
  checks.push(validatePortSet("override_ports", overrides, overridePorts));
} catch (error) {
  checks.push({
    id: "compose_render",
    ok: false,
    error: String(error.message ?? error),
  });
}

const ok = checks.every((check) => check.ok === true);
process.stdout.write(`${JSON.stringify({
  schema_version: 1,
  ok,
  classification: ok ? "COMPOSE_PORT_CONTRACT_PASSED" : "FAILED",
  checks,
  port_override_environment: Object.keys(overrideEnv).sort(),
  safety: {
    loopback_only: checks.every((check) => check.loopback_only !== false),
    contacted_external_services: false,
    started_docker_services: false,
    contains_secret_material: false,
    live_hexdns_claimed: false,
    qa_full_claimed: false,
    production_ready_claimed: false,
  },
}, null, 2)}\n`);
process.exitCode = ok ? 0 : 1;

async function renderCompose(extraEnv = {}) {
  const { stdout } = await execFileAsync(
    "docker",
    ["compose", "-f", composeFile, "--profile", "*", "config", "--format", "json"],
    {
      env: {
        ...process.env,
        ...extraEnv,
        HEXSHIELD_DB_SECRET: "compose-port-contract-placeholder",
      },
      maxBuffer: 10 * 1024 * 1024,
    },
  );
  return JSON.parse(stdout);
}

function validatePortSet(id, compose, expectedByService) {
  const findings = [];
  for (const [service, expectedPorts] of Object.entries(expectedByService)) {
    const observed = normalizePorts(compose.services?.[service]?.ports);
    const expected = normalizeExpectedPorts(expectedPorts);
    if (JSON.stringify(observed) !== JSON.stringify(expected)) {
      findings.push({ service, expected, observed });
    }
    for (const port of observed) {
      if (port.host_ip !== "127.0.0.1") {
        findings.push({ service, issue: "non_loopback_publication", observed: port });
      }
    }
  }
  return {
    id,
    ok: findings.length === 0,
    services_checked: Object.keys(expectedByService).length,
    loopback_only: findings.every((finding) => finding.issue !== "non_loopback_publication"),
    findings,
  };
}

function normalizePorts(ports = []) {
  return ports
    .map((port) => ({
      host_ip: port.host_ip,
      published: Number(port.published),
      target: Number(port.target),
    }))
    .sort((left, right) => left.target - right.target);
}

function normalizeExpectedPorts(ports) {
  return ports
    .map((port) => ({
      host_ip: "127.0.0.1",
      published: port.published,
      target: port.target,
    }))
    .sort((left, right) => left.target - right.target);
}
