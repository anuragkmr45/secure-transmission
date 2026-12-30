#!/usr/bin/env node
import net from "node:net";
import os from "node:os";
import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const requiredServices = [
  "hexshield-db",
  "hexshield-pki-init",
  "hexshield-api",
  "hexshield-worker",
  "hexshield-xds",
  "hexshield-sds",
  "envoy-gateway-a",
  "hexshield-probe",
];
const defaultRuntimeProbeImage = "hexshield/node-runtime:0.17.2-s17c";
const SAFE_DOCKER_NETWORK_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;

export async function runHexDnsExternalGatewayPreflight({
  env = process.env,
  now = () => new Date(),
  localAddresses = listLocalAddresses,
  tcpProbe = probeTcp,
  containerTcpProbe = probeTcpFromContainer,
  tokenInspector = inspectTokenFile,
  composeServices = renderExternalGatewayServices,
  gatewayPortOwner = inspectGatewayHttpsPortOwner,
} = {}) {
  const startedAt = now().toISOString();
  const runtimeReachabilityMode = normalizeRuntimeReachabilityMode(env.HEXSHIELD_HEXDNS_RUNTIME_REACHABILITY_MODE ?? "host");
  const managerUrl = parseHttpUrl(env.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL, "HEXSHIELD_HEXDNS_DNS01_MANAGER_URL");
  const frontendUrl = parseHttpUrl(env.HEXSHIELD_HEXDNS_FRONTEND_URL, "HEXSHIELD_HEXDNS_FRONTEND_URL");
  const gatewayBindAddress = normalizeIp(env.HEXSHIELD_GATEWAY_BIND_ADDRESS);
  const gatewayHttpsPort = normalizePort(env.HEXSHIELD_GATEWAY_HTTPS_PORT ?? "443");
  const composeApiPort = normalizePort(env.HEXSHIELD_COMPOSE_API_PORT ?? "18080");
  const authoritativeDns = normalizeIp(env.HEXSHIELD_HEXDNS_AUTHORITATIVE_DNS);
  const dns01TokenFile = normalizeAbsolutePath(env.HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE);
  const appRecordTokenFile = normalizeAbsolutePath(env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE);
  const appRecordEnabled = String(env.HEXDNS_APPLICATION_RECORDS_ENABLED ?? "false").toLowerCase() === "true";
  const runtimeNetwork = normalizeOptionalDockerNetwork(env.HEXSHIELD_HEXDNS_PREFLIGHT_RUNTIME_NETWORK);

  const checks = [];
  checks.push(requiredCheck("runtime_reachability_mode_valid", runtimeReachabilityMode.ok, runtimeReachabilityMode.reason));
  checks.push(requiredCheck("runtime_reachability_network_valid", runtimeNetwork.ok, runtimeNetwork.reason));
  checks.push(requiredCheck("manager_url_configured", managerUrl.ok, managerUrl.reason));
  checks.push(requiredCheck("frontend_url_configured", frontendUrl.ok, frontendUrl.reason));
  checks.push(requiredCheck("gateway_bind_address_configured", gatewayBindAddress.ok, gatewayBindAddress.reason));
  checks.push(requiredCheck("gateway_https_port_valid", gatewayHttpsPort.ok, gatewayHttpsPort.reason));
  checks.push(requiredCheck("hexshield_api_compose_port_valid", composeApiPort.ok, composeApiPort.reason));
  checks.push(requiredCheck("authoritative_dns_configured", authoritativeDns.ok, authoritativeDns.reason));
  checks.push(requiredCheck("dns01_token_file_configured", dns01TokenFile.ok, dns01TokenFile.reason));
  if (appRecordEnabled) {
    checks.push(requiredCheck("application_record_token_file_configured", appRecordTokenFile.ok, appRecordTokenFile.reason));
  }

  const addresses = localAddresses();
  const bindAddressPresent = gatewayBindAddress.ok && addresses.includes(gatewayBindAddress.value);
  checks.push(requiredCheck(
    "gateway_bind_address_present_on_host",
    bindAddressPresent,
    bindAddressPresent ? null : "HEXSHIELD_GATEWAY_BIND_ADDRESS is not assigned to this host",
    { observed_addresses: addresses },
  ));
  const managerConflictsWithApiPort = managerUrl.ok &&
    composeApiPort.ok &&
    isHostLocalAddress(managerUrl.value.hostname) &&
    managerUrl.value.port === composeApiPort.value;
  checks.push(requiredCheck(
    "hexshield_api_port_does_not_conflict_with_local_hexdns_manager",
    !managerConflictsWithApiPort,
    managerConflictsWithApiPort
      ? "HEXSHIELD_COMPOSE_API_PORT conflicts with the local HexDNS Manager API port; set HEXSHIELD_COMPOSE_API_PORT to another local port, for example 19080"
      : null,
    {
      manager_host: managerUrl.ok ? managerUrl.value.hostname : null,
      manager_port: managerUrl.ok ? managerUrl.value.port : null,
      hexshield_compose_api_port: composeApiPort.ok ? composeApiPort.value : null,
    },
  ));

  const tokenChecks = [];
  if (dns01TokenFile.ok) {
    tokenChecks.push({ role: "dns01", ...(await tokenInspector(dns01TokenFile.value)) });
  }
  if (appRecordEnabled && appRecordTokenFile.ok) {
    tokenChecks.push({ role: "application-record", ...(await tokenInspector(appRecordTokenFile.value)) });
  }
  for (const token of tokenChecks) {
    checks.push(requiredCheck(
      `${token.role}_token_file_owner_only`,
      token.ok === true,
      token.ok === true ? null : token.reason,
      { path_configured: true, mode: token.mode ?? null, is_symlink: token.is_symlink ?? null },
    ));
  }

  const tcpChecks = [];
  const runtimeTcpProbe = runtimeReachabilityMode.value === "container" ? containerTcpProbe : tcpProbe;
  const runtimeTcpScope = runtimeReachabilityMode.value === "container" ? "container" : "host";
  if (managerUrl.ok) {
    tcpChecks.push({ role: "hexdns-manager-api", scope: runtimeTcpScope, ...(await runtimeTcpProbe(managerUrl.value.hostname, managerUrl.value.port, 2500, env)) });
  }
  if (frontendUrl.ok) {
    tcpChecks.push({ role: "hexdns-frontend", scope: runtimeTcpScope, ...(await runtimeTcpProbe(frontendUrl.value.hostname, frontendUrl.value.port, 2500, env)) });
  }
  if (gatewayBindAddress.ok && gatewayHttpsPort.ok && bindAddressPresent) {
    const occupied = await tcpProbe(gatewayBindAddress.value, gatewayHttpsPort.value, 500);
    const owner = occupied.reachable
      ? await gatewayPortOwner(gatewayBindAddress.value, gatewayHttpsPort.value, env)
      : null;
    const ownedByExpectedGateway = owner?.owned_by_expected_gateway === true;
    tcpChecks.push({
      role: "gateway-https-bind-port",
      host: gatewayBindAddress.value,
      port: gatewayHttpsPort.value,
      reachable: !occupied.reachable || ownedByExpectedGateway,
      reason: occupied.reachable && !ownedByExpectedGateway
        ? "gateway HTTPS bind port is already accepting TCP connections outside the expected HexShield gateway"
        : null,
      occupied: occupied.reachable,
      occupied_by_expected_gateway: ownedByExpectedGateway,
      owner_checked: owner?.checked === true,
      owner_containers: owner?.container_names ?? [],
    });
  }
  for (const tcp of tcpChecks) {
    checks.push(requiredCheck(
      `${tcp.role}_tcp_ready`,
      tcp.reachable === true,
      tcp.reason ?? "TCP connection was not ready",
      {
        host: tcp.host,
        port: tcp.port,
        scope: tcp.scope ?? "host",
        occupied: tcp.occupied === true,
        occupied_by_expected_gateway: tcp.occupied_by_expected_gateway === true,
        owner_checked: tcp.owner_checked === true,
        owner_containers: tcp.owner_containers ?? [],
      },
    ));
  }

  let services = [];
  let composeError = null;
  try {
    services = await composeServices(env);
  } catch (error) {
    composeError = redactSensitive(error.message);
  }
  checks.push(requiredCheck("external_gateway_compose_renders", composeError === null, composeError));
  const serviceSet = new Set(services);
  for (const service of requiredServices) {
    checks.push(requiredCheck(`compose_service_${service}_enabled`, serviceSet.has(service), `${service} missing from external gateway profile`));
  }
  checks.push(requiredCheck(
    "compose_reference_backend_excluded",
    !serviceSet.has("hexshield-test-backend"),
    "external gateway profile must not start the reference test backend",
  ));

  const ok = checks.every((check) => check.ok);
  const expectedGatewayAlreadyRunning = tcpChecks.some((check) => (
    check.role === "gateway-https-bind-port" &&
    check.occupied === true &&
    check.occupied_by_expected_gateway === true
  ));
  return redactObject({
    schema_version: 1,
    artifact_type: "hexshield_hexdns_external_gateway_preflight",
    ok,
    status: ok ? "READY" : "BLOCKED_EXTERNAL",
    classification: ok ? "HEXDNS_EXTERNAL_GATEWAY_PREFLIGHT_READY" : "HEXDNS_EXTERNAL_GATEWAY_PREFLIGHT_BLOCKED",
    qa_status: "QA_PENDING",
    production_ready_claimed: false,
    qa_full_claimed: false,
    started_docker_services: false,
    started_docker_containers: runtimeReachabilityMode.value === "container",
    modified_dns: false,
    raw_token_read: false,
    raw_token_printed: false,
    contacted_external_services: tcpChecks.some((check) => check.role === "hexdns-manager-api" || check.role === "hexdns-frontend"),
    started_at: startedAt,
    completed_at: now().toISOString(),
    inputs: {
      manager_url_configured: managerUrl.ok,
      frontend_url_configured: frontendUrl.ok,
      runtime_reachability_mode: runtimeReachabilityMode.value,
      runtime_reachability_network: runtimeNetwork.value,
      gateway_bind_address: gatewayBindAddress.ok ? gatewayBindAddress.value : null,
      gateway_https_port: gatewayHttpsPort.ok ? gatewayHttpsPort.value : null,
      hexshield_compose_api_port: composeApiPort.ok ? composeApiPort.value : null,
      authoritative_dns: authoritativeDns.ok ? authoritativeDns.value : null,
      dns01_token_file_configured: dns01TokenFile.ok,
      application_record_automation_enabled: appRecordEnabled,
      application_record_token_file_configured: appRecordTokenFile.ok,
    },
    compose_services: services,
    checks,
    next_action: ok
      ? expectedGatewayAlreadyRunning
        ? "The external gateway stack is already accepting HTTPS on the configured gateway address; create or reconcile the HexDNS application in the Admin Console, then run browser/probe validation."
        : "Start the external gateway stack, create the HexDNS application in the Admin Console, then run browser/probe validation."
      : "Fix the failed checks, rerun this preflight, then start the external gateway stack.",
  });
}

function requiredCheck(id, ok, reason = null, details = {}) {
  return {
    id,
    ok: ok === true,
    reason: ok === true ? null : reason,
    ...redactObject(details),
  };
}

function parseHttpUrl(value, name) {
  if (typeof value !== "string" || value.trim() === "") {
    return { ok: false, reason: `${name} is required` };
  }
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    return { ok: false, reason: `${name} must be an absolute http or https URL` };
  }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    return { ok: false, reason: `${name} must be http(s) without credentials, query, or fragment` };
  }
  return {
    ok: true,
    value: {
      protocol: url.protocol.slice(0, -1),
      hostname: url.hostname,
      port: Number(url.port || (url.protocol === "https:" ? 443 : 80)),
    },
  };
}

function normalizeIp(value) {
  const text = String(value ?? "").trim();
  if (!net.isIP(text)) {
    return { ok: false, reason: "value must be an IP address" };
  }
  return { ok: true, value: text };
}

function normalizePort(value) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < 1 || number > 65535) {
    return { ok: false, reason: "port must be between 1 and 65535" };
  }
  return { ok: true, value: number };
}

function normalizeAbsolutePath(value) {
  const text = String(value ?? "").trim();
  if (!text || !isAbsolute(text)) {
    return { ok: false, reason: "path must be absolute" };
  }
  return { ok: true, value: text };
}

function normalizeRuntimeReachabilityMode(value) {
  const text = String(value ?? "").trim().toLowerCase();
  if (text === "host" || text === "container") {
    return { ok: true, value: text };
  }
  return { ok: false, value: "host", reason: "runtime reachability mode must be host or container" };
}

function normalizeOptionalDockerNetwork(value) {
  const text = String(value ?? "").trim();
  if (!text) {
    return { ok: true, value: null };
  }
  if (!SAFE_DOCKER_NETWORK_PATTERN.test(text)) {
    return { ok: false, value: null, reason: "runtime Docker network name contains unsupported characters" };
  }
  return { ok: true, value: text };
}

function isHostLocalAddress(hostname) {
  const text = String(hostname ?? "").trim().toLowerCase();
  return text === "host.docker.internal" || text === "localhost" || text === "127.0.0.1" || text === "::1";
}

function listLocalAddresses() {
  const addresses = new Set();
  for (const iface of Object.values(os.networkInterfaces())) {
    for (const entry of iface ?? []) {
      if (!entry.internal && net.isIP(entry.address)) {
        addresses.add(entry.address);
      }
    }
  }
  return [...addresses].sort();
}

async function inspectTokenFile(path) {
  try {
    const stat = lstatSync(path);
    if (stat.isSymbolicLink()) {
      return { ok: false, reason: "token file must not be a symlink", is_symlink: true };
    }
    const fileStat = statSync(path);
    if (!fileStat.isFile()) {
      return { ok: false, reason: "token path must be a regular file", is_symlink: false };
    }
    const mode = fileStat.mode & 0o777;
    return {
      ok: mode === 0o600 || mode === 0o400,
      reason: mode === 0o600 || mode === 0o400 ? null : "token file must be owner-readable only",
      mode: mode.toString(8).padStart(4, "0"),
      is_symlink: false,
    };
  } catch {
    return { ok: false, reason: "token file could not be inspected" };
  }
}

function probeTcp(host, port, timeoutMs = 2500) {
  return new Promise((resolveProbe) => {
    const socket = net.connect({ host, port });
    let settled = false;
    const finish = (value) => {
      if (settled) {
        return;
      }
      settled = true;
      socket.destroy();
      resolveProbe({
        host,
        port,
        ...value,
      });
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish({ reachable: true, reason: null }));
    socket.once("timeout", () => finish({ reachable: false, reason: "tcp connection timed out" }));
    socket.once("error", (error) => finish({ reachable: false, reason: safeNetworkCode(error) }));
  });
}

function probeTcpFromContainer(host, port, timeoutMs = 2500, env = process.env) {
  const script = `
const net = require("node:net");
const [host, portText, timeoutText] = process.argv.slice(1);
const port = Number(portText);
const timeoutMs = Number(timeoutText);
const socket = net.connect({ host, port });
let settled = false;
function safeCode(error) {
  const code = String((error && error.code) || "tcp_connection_failed").toLowerCase();
  return /^[a-z0-9_]{2,80}$/.test(code) ? code : "tcp_connection_failed";
}
function finish(value) {
  if (settled) return;
  settled = true;
  socket.destroy();
  process.stdout.write(JSON.stringify({ host, port, ...value }));
}
socket.setTimeout(timeoutMs);
socket.once("connect", () => finish({ reachable: true, reason: null }));
socket.once("timeout", () => finish({ reachable: false, reason: "tcp connection timed out" }));
socket.once("error", (error) => finish({ reachable: false, reason: safeCode(error) }));
`;
  try {
    const network = normalizeOptionalDockerNetwork(env.HEXSHIELD_HEXDNS_PREFLIGHT_RUNTIME_NETWORK);
    if (!network.ok) {
      return {
        host,
        port,
        reachable: false,
        reason: network.reason,
      };
    }
    const args = [
      "run",
      "--rm",
    ];
    if (network.value) {
      args.push("--network", network.value);
    }
    args.push(
      env.HEXSHIELD_HEXDNS_PREFLIGHT_RUNTIME_IMAGE ?? defaultRuntimeProbeImage,
      "node",
      "-e",
      script,
      host,
      String(port),
      String(timeoutMs),
    );
    const stdout = execFileSync("docker", args, {
      cwd: repoRoot,
      env: process.env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: timeoutMs + 5000,
      maxBuffer: 1024 * 1024,
    });
    const result = JSON.parse(stdout);
    return {
      host: result.host ?? host,
      port: result.port ?? port,
      reachable: result.reachable === true,
      reason: result.reachable === true ? null : (result.reason ?? "container tcp probe failed"),
    };
  } catch (error) {
    return {
      host,
      port,
      reachable: false,
      reason: redactSensitive(error?.code === "ETIMEDOUT" ? "container tcp probe timed out" : "container tcp probe failed"),
    };
  }
}

function inspectGatewayHttpsPortOwner(host, port, env = process.env) {
  try {
    const stdout = execFileSync("docker", [
      "ps",
      "--format",
      "{{json .}}",
    ], {
      cwd: repoRoot,
      env: process.env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 5000,
      maxBuffer: 1024 * 1024,
    });
    const expectedService = String(env.HEXSHIELD_GATEWAY_SERVICE_NAME ?? "envoy-gateway-a").trim();
    const rows = stdout.split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        try {
          return JSON.parse(line);
        } catch {
          return null;
        }
      })
      .filter(Boolean);
    const matching = rows.filter((row) => containerPublishes(row.Ports, host, port));
    const expected = matching.filter((row) => String(row.Names ?? "").includes(expectedService));
    return {
      checked: true,
      owned_by_expected_gateway: expected.length > 0,
      container_names: matching.map((row) => safeContainerName(row.Names)),
    };
  } catch {
    return {
      checked: false,
      owned_by_expected_gateway: false,
      container_names: [],
    };
  }
}

function containerPublishes(portsText, host, port) {
  const text = String(portsText ?? "");
  const escapedHost = escapeRegExp(host);
  const escapedPort = escapeRegExp(String(port));
  return new RegExp(`(?:^|,\\s*)(?:${escapedHost}|0\\.0\\.0\\.0|::):${escapedPort}->\\d+\\/tcp(?:,|$)`).test(text);
}

function safeContainerName(value) {
  const name = String(value ?? "");
  return /^[a-zA-Z0-9_.-]{1,160}$/.test(name) ? name : "unknown";
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function renderExternalGatewayServices(env = process.env) {
  const composeFiles = [
    "deploy/compose/docker-compose.yml",
    "deploy/compose/docker-compose.hexdns-external-gateway-lab.yml",
    "deploy/compose/docker-compose.hexdns-dns01-host-secret-lab.yml",
  ];
  if (String(env.HEXSHIELD_HEXDNS_DOCKER_NETWORK_LAB ?? "").toLowerCase() === "true" || env.HEXSHIELD_HEXDNS_PREFLIGHT_RUNTIME_NETWORK) {
    composeFiles.push("deploy/compose/docker-compose.hexdns-docker-network-lab.yml");
  }
  composeFiles.push("deploy/compose/docker-compose.gateway-lan-lab.yml");
  const fileArgs = composeFiles.flatMap((file) => ["-f", file]);
  const stdout = execFileSync("docker", [
    "compose",
    "--env-file",
    ".env",
    ...fileArgs,
    "--profile",
    "gateway",
    "config",
    "--services",
  ], {
    cwd: repoRoot,
    env: {
      ...process.env,
      ...env,
      HEXSHIELD_DB_SECRET: env.HEXSHIELD_DB_SECRET ?? "hexdns-external-gateway-preflight-placeholder",
    },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 1024 * 1024,
  });
  return stdout.split(/\r?\n/).map((line) => line.trim()).filter(Boolean).sort();
}

function safeNetworkCode(error) {
  const code = String(error?.code ?? "tcp_connection_failed").toLowerCase();
  return /^[a-z0-9_]{2,80}$/.test(code) ? code : "tcp_connection_failed";
}

async function main() {
  const result = await runHexDnsExternalGatewayPreflight({
    env: loadDotEnvFile(process.env),
  });
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.ok ? 0 : 3;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await main();
}

function loadDotEnvFile(env) {
  const values = {};
  try {
    const text = readFileSync(resolve(repoRoot, ".env"), "utf8");
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) {
        continue;
      }
      const index = trimmed.indexOf("=");
      const key = trimmed.slice(0, index).trim();
      let value = trimmed.slice(index + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }
      if (/^[A-Z0-9_]+$/.test(key)) {
        values[key] = value;
      }
    }
  } catch {
    return env;
  }
  return { ...values, ...env };
}
