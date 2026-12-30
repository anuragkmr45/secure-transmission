import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const composeFile = "deploy/compose/docker-compose.yml";
const packagePath = new URL("../package.json", import.meta.url);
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

test("Compose published ports keep default compatibility and allow project-scoped overrides", async () => {
  const defaults = await renderCompose();
  assertServicePorts(defaults, defaultPorts);

  const overridden = await renderCompose(overrideEnv);
  assertServicePorts(overridden, {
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
  });
});

test("Compose port contract is exposed as an operator QA command", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const { stdout } = await execFileAsync("npm", ["run", "qa:compose-ports"], {
    cwd: repoRoot,
    maxBuffer: 10 * 1024 * 1024,
  });
  const summary = JSON.parse(stdout.slice(stdout.indexOf("{")));

  assert.equal(packageJson.scripts["qa:compose-ports"], "node scripts/qa/compose-port-contract.mjs");
  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "COMPOSE_PORT_CONTRACT_PASSED");
  assert.equal(summary.safety.loopback_only, true);
  assert.equal(summary.safety.started_docker_services, false);
  assert.equal(summary.safety.contacted_external_services, false);
});

async function renderCompose(extraEnv = {}) {
  const { stdout } = await execFileAsync(
    "docker",
    ["compose", "-f", composeFile, "--profile", "*", "config", "--format", "json"],
    {
      cwd: repoRoot,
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

function assertServicePorts(compose, expectedByService) {
  for (const [service, expectedPorts] of Object.entries(expectedByService)) {
    const ports = normalizePorts(compose.services[service]?.ports);
    assert.deepEqual(ports, normalizeExpectedPorts(expectedPorts));
  }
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
