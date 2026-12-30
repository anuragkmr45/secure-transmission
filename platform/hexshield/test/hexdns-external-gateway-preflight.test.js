import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { runHexDnsExternalGatewayPreflight } from "../scripts/qa/hexdns-external-gateway-preflight.mjs";

const scriptPath = new URL("../scripts/qa/hexdns-external-gateway-preflight.mjs", import.meta.url);

test("HexDNS external gateway preflight is wired as a public QA command", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(
    packageJson.scripts["qa:hexdns:external-gateway-preflight"],
    "node scripts/qa/hexdns-external-gateway-preflight.mjs",
  );
});

test("HexDNS external gateway preflight passes with reachable HexDNS and external service shape", async () => {
  const result = await runHexDnsExternalGatewayPreflight({
    env: validEnv(),
    now: fixedNow,
    localAddresses: () => ["192.168.1.124"],
    tokenInspector: async () => ({ ok: true, mode: "0600", is_symlink: false }),
    tcpProbe: async (host, port) => ({
      host,
      port,
      reachable: !(host === "192.168.1.124" && port === 443),
      reason: null,
    }),
    composeServices: async () => [
      "envoy-gateway-a",
      "hexshield-api",
      "hexshield-db",
      "hexshield-pki-init",
      "hexshield-probe",
      "hexshield-sds",
      "hexshield-worker",
      "hexshield-xds",
    ],
  });

  assert.equal(result.ok, true);
  assert.equal(result.status, "READY");
  assert.equal(result.production_ready_claimed, false);
  assert.equal(result.qa_full_claimed, false);
  assert.equal(result.started_docker_services, false);
  assert.equal(result.started_docker_containers, false);
  assert.equal(result.modified_dns, false);
  assert.equal(result.raw_token_read, false);
  assert.equal(result.raw_token_printed, false);
  assert.deepEqual(result.compose_services.includes("hexshield-test-backend"), false);
});

test("HexDNS external gateway preflight supports container reachability mode", async () => {
  const containerProbeCalls = [];
  const result = await runHexDnsExternalGatewayPreflight({
    env: {
      ...validEnv(),
      HEXSHIELD_HEXDNS_RUNTIME_REACHABILITY_MODE: "container",
      HEXSHIELD_HEXDNS_DNS01_MANAGER_URL: "http://host.docker.internal:18080",
      HEXSHIELD_HEXDNS_FRONTEND_URL: "http://host.docker.internal:5173",
      HEXSHIELD_GATEWAY_BIND_ADDRESS: "192.168.0.6",
      HEXSHIELD_COMPOSE_API_PORT: "19080",
      HEXSHIELD_HEXDNS_PREFLIGHT_RUNTIME_NETWORK: "lab_lab",
    },
    now: fixedNow,
    localAddresses: () => ["192.168.0.6"],
    tokenInspector: async () => ({ ok: true, mode: "0600", is_symlink: false }),
    tcpProbe: async (host, port) => ({
      host,
      port,
      reachable: !(host === "192.168.0.6" && port === 443),
      reason: null,
    }),
    containerTcpProbe: async (host, port, timeoutMs, env) => {
      containerProbeCalls.push({ host, port, network: env.HEXSHIELD_HEXDNS_PREFLIGHT_RUNTIME_NETWORK });
      return { host, port, reachable: true, reason: null };
    },
    composeServices: async () => [
      "envoy-gateway-a",
      "hexshield-api",
      "hexshield-db",
      "hexshield-pki-init",
      "hexshield-probe",
      "hexshield-sds",
      "hexshield-worker",
      "hexshield-xds",
    ],
  });

  assert.equal(result.ok, true);
  assert.equal(result.started_docker_services, false);
  assert.equal(result.started_docker_containers, true);
  assert.equal(result.inputs.runtime_reachability_mode, "container");
  assert.equal(result.inputs.runtime_reachability_network, "lab_lab");
  assert.equal(result.inputs.hexshield_compose_api_port, 19080);
  assert.deepEqual(containerProbeCalls, [
    { host: "host.docker.internal", port: 18080, network: "lab_lab" },
    { host: "host.docker.internal", port: 5173, network: "lab_lab" },
  ]);
  assert.ok(result.checks.some((check) => (
    check.id === "hexdns-manager-api_tcp_ready" &&
    check.ok === true &&
    check.scope === "container"
  )));
  assert.ok(result.checks.some((check) => (
    check.id === "hexdns-frontend_tcp_ready" &&
    check.ok === true &&
    check.scope === "container"
  )));
});

test("HexDNS external gateway preflight accepts an already running HexShield gateway on HTTPS port", async () => {
  const result = await runHexDnsExternalGatewayPreflight({
    env: validEnv(),
    now: fixedNow,
    localAddresses: () => ["192.168.1.124"],
    tokenInspector: async () => ({ ok: true, mode: "0600", is_symlink: false }),
    tcpProbe: async (host, port) => ({
      host,
      port,
      reachable: true,
      reason: null,
    }),
    gatewayPortOwner: async () => ({
      checked: true,
      owned_by_expected_gateway: true,
      container_names: ["compose-envoy-gateway-a-1"],
    }),
    composeServices: async () => [
      "envoy-gateway-a",
      "hexshield-api",
      "hexshield-db",
      "hexshield-pki-init",
      "hexshield-probe",
      "hexshield-sds",
      "hexshield-worker",
      "hexshield-xds",
    ],
  });

  assert.equal(result.ok, true);
  assert.equal(result.status, "READY");
  assert.match(result.next_action, /already accepting HTTPS/);
  assert.ok(result.checks.some((check) => (
    check.id === "gateway-https-bind-port_tcp_ready" &&
    check.ok === true &&
    check.occupied === true &&
    check.occupied_by_expected_gateway === true &&
    check.owner_checked === true &&
    check.owner_containers.includes("compose-envoy-gateway-a-1")
  )));
});

test("HexDNS external gateway preflight rejects HTTPS port owned outside expected gateway", async () => {
  const result = await runHexDnsExternalGatewayPreflight({
    env: validEnv(),
    now: fixedNow,
    localAddresses: () => ["192.168.1.124"],
    tokenInspector: async () => ({ ok: true, mode: "0600", is_symlink: false }),
    tcpProbe: async (host, port) => ({
      host,
      port,
      reachable: true,
      reason: null,
    }),
    gatewayPortOwner: async () => ({
      checked: true,
      owned_by_expected_gateway: false,
      container_names: ["other-service"],
    }),
    composeServices: async () => [
      "envoy-gateway-a",
      "hexshield-api",
      "hexshield-db",
      "hexshield-pki-init",
      "hexshield-probe",
      "hexshield-sds",
      "hexshield-worker",
      "hexshield-xds",
    ],
  });

  assert.equal(result.ok, false);
  assert.ok(result.checks.some((check) => (
    check.id === "gateway-https-bind-port_tcp_ready" &&
    check.ok === false &&
    check.occupied === true &&
    check.occupied_by_expected_gateway === false &&
    check.owner_containers.includes("other-service")
  )));
});

test("HexDNS external gateway preflight rejects unsafe runtime network names", async () => {
  const result = await runHexDnsExternalGatewayPreflight({
    env: {
      ...validEnv(),
      HEXSHIELD_HEXDNS_RUNTIME_REACHABILITY_MODE: "container",
      HEXSHIELD_HEXDNS_PREFLIGHT_RUNTIME_NETWORK: "../bad",
    },
    now: fixedNow,
    localAddresses: () => ["192.168.1.124"],
    tokenInspector: async () => ({ ok: true, mode: "0600", is_symlink: false }),
    tcpProbe: async (host, port) => ({
      host,
      port,
      reachable: !(host === "192.168.1.124" && port === 443),
      reason: null,
    }),
    containerTcpProbe: async (host, port) => ({ host, port, reachable: true, reason: null }),
    composeServices: async () => [
      "envoy-gateway-a",
      "hexshield-api",
      "hexshield-db",
      "hexshield-pki-init",
      "hexshield-probe",
      "hexshield-sds",
      "hexshield-worker",
      "hexshield-xds",
    ],
  });

  assert.equal(result.ok, false);
  assert.ok(result.checks.some((check) => (
    check.id === "runtime_reachability_network_valid" &&
    check.ok === false
  )));
});

test("HexDNS external gateway preflight rejects local Manager API port conflicts", async () => {
  const result = await runHexDnsExternalGatewayPreflight({
    env: {
      ...validEnv(),
      HEXSHIELD_HEXDNS_RUNTIME_REACHABILITY_MODE: "container",
      HEXSHIELD_HEXDNS_DNS01_MANAGER_URL: "http://host.docker.internal:18080",
      HEXSHIELD_HEXDNS_FRONTEND_URL: "http://host.docker.internal:5173",
      HEXSHIELD_GATEWAY_BIND_ADDRESS: "192.168.0.6",
    },
    now: fixedNow,
    localAddresses: () => ["192.168.0.6"],
    tokenInspector: async () => ({ ok: true, mode: "0600", is_symlink: false }),
    tcpProbe: async (host, port) => ({
      host,
      port,
      reachable: !(host === "192.168.0.6" && port === 443),
      reason: null,
    }),
    containerTcpProbe: async (host, port) => ({ host, port, reachable: true, reason: null }),
    composeServices: async () => [
      "envoy-gateway-a",
      "hexshield-api",
      "hexshield-db",
      "hexshield-pki-init",
      "hexshield-probe",
      "hexshield-sds",
      "hexshield-worker",
      "hexshield-xds",
    ],
  });

  assert.equal(result.ok, false);
  assert.ok(result.checks.some((check) => (
    check.id === "hexshield_api_port_does_not_conflict_with_local_hexdns_manager" &&
    check.ok === false &&
    check.hexshield_compose_api_port === 18080
  )));
});

test("HexDNS external gateway preflight fails closed for stale bind IP and unreachable endpoints", async () => {
  const result = await runHexDnsExternalGatewayPreflight({
    env: validEnv(),
    now: fixedNow,
    localAddresses: () => ["192.168.0.6"],
    tokenInspector: async () => ({ ok: true, mode: "0600", is_symlink: false }),
    tcpProbe: async (host, port) => ({
      host,
      port,
      reachable: false,
      reason: "tcp connection timed out",
    }),
    composeServices: async () => [
      "envoy-gateway-a",
      "hexshield-api",
      "hexshield-db",
      "hexshield-pki-init",
      "hexshield-probe",
      "hexshield-sds",
      "hexshield-worker",
      "hexshield-xds",
    ],
  });

  assert.equal(result.ok, false);
  assert.equal(result.status, "BLOCKED_EXTERNAL");
  assert.ok(result.checks.some((check) => check.id === "gateway_bind_address_present_on_host" && check.ok === false));
  assert.ok(result.checks.some((check) => check.id === "hexdns-manager-api_tcp_ready" && check.ok === false));
  assert.ok(result.checks.some((check) => check.id === "hexdns-frontend_tcp_ready" && check.ok === false));
});

test("HexDNS external gateway preflight rejects reference backend in external service set", async () => {
  const result = await runHexDnsExternalGatewayPreflight({
    env: validEnv(),
    now: fixedNow,
    localAddresses: () => ["192.168.1.124"],
    tokenInspector: async () => ({ ok: true, mode: "0600", is_symlink: false }),
    tcpProbe: async (host, port) => ({
      host,
      port,
      reachable: !(host === "192.168.1.124" && port === 443),
      reason: null,
    }),
    composeServices: async () => [
      "envoy-gateway-a",
      "hexshield-api",
      "hexshield-db",
      "hexshield-pki-init",
      "hexshield-probe",
      "hexshield-sds",
      "hexshield-test-backend",
      "hexshield-worker",
      "hexshield-xds",
    ],
  });

  assert.equal(result.ok, false);
  assert.ok(result.checks.some((check) => check.id === "compose_reference_backend_excluded" && check.ok === false));
});

test("HexDNS external gateway preflight source preserves secret boundaries", async () => {
  const script = await readFile(scriptPath, "utf8");
  assert.match(script, /raw_token_read:\s*false/);
  assert.match(script, /raw_token_printed:\s*false/);
  assert.match(script, /started_docker_services:\s*false/);
  assert.match(script, /modified_dns:\s*false/);
  assert.doesNotMatch(script, /readFileSync\([^)]*TOKEN|Authorization|Bearer/i);
});

function validEnv() {
  return {
    HEXSHIELD_HEXDNS_DNS01_MANAGER_URL: "http://192.168.1.101:18080",
    HEXSHIELD_HEXDNS_FRONTEND_URL: "http://192.168.1.101:5173",
    HEXSHIELD_HEXDNS_AUTHORITATIVE_DNS: "192.168.1.101",
    HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE: "/Users/operator/.hexshield/secrets/hexdns-dns01-token",
    HEXSHIELD_GATEWAY_BIND_ADDRESS: "192.168.1.124",
    HEXSHIELD_GATEWAY_HTTPS_PORT: "443",
  };
}

function fixedNow() {
  return new Date("2026-08-09T00:00:00.000Z");
}
