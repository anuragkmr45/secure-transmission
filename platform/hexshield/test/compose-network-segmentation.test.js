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

test("Compose role networks isolate backend, database, PKI, ingress, and observability", async () => {
  const compose = await renderCompose();
  const serviceNetworks = Object.fromEntries(
    Object.entries(compose.services).map(([service, config]) => [service, networkNames(config)]),
  );

  assert.deepEqual(serviceNetworks["hexshield-db"], ["hexshield-data"]);
  assert.deepEqual(serviceNetworks["hexshield-test-backend"], ["hexshield-backend"]);
  assert.deepEqual(serviceNetworks["hexshield-hexdns-fixture"], ["hexshield-pki"]);
  assert.deepEqual(serviceNetworks["hexshield-step-ca"], ["hexshield-pki"]);
  assert.deepEqual(serviceNetworks["envoy-gateway-a"], ["hexshield-backend", "hexshield-control", "hexshield-ingress"]);
  assert.deepEqual(serviceNetworks["hexshield-probe"], ["hexshield-control", "hexshield-ingress"]);
  assert.deepEqual(serviceNetworks["hexshield-api"], ["hexshield-control", "hexshield-data"]);
  assert.deepEqual(serviceNetworks["hexshield-worker"], ["hexshield-data", "hexshield-pki"]);
  assert.deepEqual(serviceNetworks["hexshield-prometheus"], ["hexshield-control", "hexshield-observability"]);
  assert.deepEqual(serviceNetworks["hexshield-grafana"], ["hexshield-observability"]);

  assert.equal(compose.networks["hexshield-pki"].ipam.config[0].subnet, "172.31.2.0/24");
  assert.equal(compose.networks["hexshield-backend"].ipam.config[0].subnet, "172.31.1.0/24");
  assert.equal(compose.services["hexshield-hexdns-fixture"].networks["hexshield-pki"].ipv4_address, "172.31.2.53");
  assert.equal(compose.services["hexshield-test-backend"].networks["hexshield-backend"].ipv4_address, "172.31.1.82");

  assert.deepEqual(membersForNetwork(compose.services, "hexshield-backend"), [
    "envoy-gateway-a",
    "hexshield-test-backend",
  ]);
  assert.deepEqual(sharedNetworks(compose.services, "hexshield-probe", "hexshield-test-backend"), []);
  assert.deepEqual(sharedNetworks(compose.services, "hexshield-api", "hexshield-test-backend"), []);
  assert.deepEqual(sharedNetworks(compose.services, "hexshield-test-backend", "hexshield-db"), []);
  assert.deepEqual(sharedNetworks(compose.services, "hexshield-grafana", "hexshield-api"), []);
  assert.deepEqual(sharedNetworks(compose.services, "hexshield-alertmanager", "hexshield-api"), []);

  assert.deepEqual(sharedNetworks(compose.services, "envoy-gateway-a", "hexshield-test-backend"), ["hexshield-backend"]);
  assert.deepEqual(sharedNetworks(compose.services, "hexshield-api", "hexshield-db"), ["hexshield-data"]);
  assert.deepEqual(sharedNetworks(compose.services, "hexshield-worker", "hexshield-step-ca"), ["hexshield-pki"]);
});

test("Compose network segmentation contract is exposed as an operator QA command", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const { stdout } = await execFileAsync("npm", ["run", "qa:compose-networks"], {
    cwd: repoRoot,
    maxBuffer: 10 * 1024 * 1024,
  });
  const summary = JSON.parse(stdout.slice(stdout.indexOf("{")));

  assert.equal(packageJson.scripts["qa:compose-networks"], "node scripts/qa/compose-network-segmentation.mjs");
  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "COMPOSE_NETWORK_SEGMENTATION_PASSED");
  assert.equal(summary.safety.started_docker_services, false);
  assert.equal(summary.safety.contacted_external_services, false);
  assert.equal(summary.safety.contains_runtime_envoy_evidence, false);
  assert.equal(summary.safety.contains_human_qa_signoff, false);
  assert.deepEqual(summary.backend_network_members, ["envoy-gateway-a", "hexshield-test-backend"]);
});

test("DNS-01 token-only lab overlay preserves fixture Manager URL and zone", async () => {
  const compose = await renderCompose(["deploy/compose/docker-compose.dns01-token-secret-only-lab.yml"], {
    HEXDNS_DNS01_TOKEN_FILE_ON_HOST: "/tmp/hexshield-dns01-token-placeholder",
  });
  const worker = compose.services["hexshield-worker"];
  const api = compose.services["hexshield-api"];

  assert.equal(worker.environment.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL, "http://hexshield-hexdns-fixture:8081");
  assert.equal(worker.environment.HEXSHIELD_HEXDNS_DNS01_ZONE, "hexshield.test");
  assert.equal(worker.environment.HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE, "/run/secrets/hexdns_dns01_token");
  assert.equal(api.environment.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL, "http://hexshield-hexdns-fixture:8081");
  assert.equal(api.environment.HEXSHIELD_HEXDNS_DNS01_ZONE, "hexshield.test");
  assert.equal(api.environment.HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE, "/run/secrets/hexdns_dns01_token");
  assert.deepEqual(worker.secrets.map((secret) => secret.source), ["hexdns_dns01_token"]);
  assert.deepEqual(api.secrets.map((secret) => secret.source).sort(), ["hexdns_dns01_token", "probe_auth"]);
  assert.equal(compose.secrets.hexdns_dns01_token.file, "/tmp/hexshield-dns01-token-placeholder");
});

test("PKI init owns every mounted runtime certificate directory for non-root services", async () => {
  const compose = await renderCompose();
  const command = compose.services["hexshield-pki-init"].command.join("\n");
  const liveDirs = [
    "/var/lib/hexshield/pki/live/app.hexshield.test",
    "/var/lib/hexshield/pki/live/gateway-a.hexshield.test",
    "/var/lib/hexshield/pki/live/backend.hexshield.test",
    "/var/lib/hexshield/pki/live/xds.hexshield.test",
    "/var/lib/hexshield/pki/live/sds.hexshield.test",
    "/var/lib/hexshield/pki/live/control-plane.hexshield.test",
  ];

  assert.match(command, /chown -R 101:101/);
  assert.match(command, /chmod 0700/);
  for (const liveDir of liveDirs) {
    const liveDirPattern = escapeRegExp(liveDir);
    assert.match(command, new RegExp(`chown -R 101:101 .*${liveDirPattern}`));
    assert.match(command, new RegExp(`chmod 0700 .*${liveDirPattern}`));
  }
});

test("PKI workers mount every runtime certificate volume they issue", async () => {
  const compose = await renderCompose();
  const expectedTargets = [
    "/var/lib/hexshield/pki/live/app.hexshield.test",
    "/var/lib/hexshield/pki/live/gateway-a.hexshield.test",
    "/var/lib/hexshield/pki/live/backend.hexshield.test",
    "/var/lib/hexshield/pki/live/xds.hexshield.test",
    "/var/lib/hexshield/pki/live/sds.hexshield.test",
    "/var/lib/hexshield/pki/live/control-plane.hexshield.test",
  ];

  for (const serviceName of ["hexshield-worker", "hexshield-worker-secondary"]) {
    const targets = compose.services[serviceName].volumes
      .map((volume) => volume.target)
      .filter((target) => target.startsWith("/var/lib/hexshield/pki/live/"))
      .sort();
    assert.deepEqual(targets, expectedTargets.toSorted());
  }
});

async function renderCompose(extraFiles = [], extraEnv = {}) {
  const fileArgs = [composeFile, ...extraFiles].flatMap((file) => ["-f", file]);
  const { stdout } = await execFileAsync(
    "docker",
    ["compose", ...fileArgs, "--profile", "*", "config", "--format", "json"],
    {
      cwd: repoRoot,
      env: {
        ...process.env,
        ...extraEnv,
        HEXSHIELD_DB_SECRET: "compose-network-segmentation-placeholder",
      },
      maxBuffer: 10 * 1024 * 1024,
    },
  );
  return JSON.parse(stdout);
}

function networkNames(service) {
  return Object.keys(service.networks ?? {}).sort();
}

function sharedNetworks(services, left, right) {
  const leftNetworks = new Set(networkNames(services[left]));
  return networkNames(services[right]).filter((network) => leftNetworks.has(network));
}

function membersForNetwork(services, networkName) {
  return Object.keys(services)
    .filter((service) => networkNames(services[service]).includes(networkName))
    .sort();
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
