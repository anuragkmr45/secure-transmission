#!/usr/bin/env node
import { execFile } from "node:child_process";
import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import https from "node:https";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";
import { requireHexshieldComposeProject } from "./docker-projects.mjs";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const composeFile = "deploy/compose/docker-compose.yml";
const defaultProject = "hexshield-m2-network-runtime";
const projectName = requireHexshieldComposeProject(process.env.HEXSHIELD_COMPOSE_PROJECT ?? defaultProject);
const evidencePath = parseEvidencePath(process.argv.slice(2));
const ports = {
  db: "35432",
  api: "38080",
  hexdnsFixture: "38081",
  directBackend: "38082",
  xds: "38083",
  probe: "38084",
  sdsState: "38085",
  gateway: "39443",
};

const tcpChecks = [
  { id: "api_to_db", source: "hexshield-api", target: "hexshield-db", port: 5432, expect: "ALLOW" },
  { id: "worker_to_db", source: "hexshield-worker", target: "hexshield-db", port: 5432, expect: "ALLOW" },
  { id: "worker_to_step_ca", source: "hexshield-worker", target: "hexshield-step-ca", port: 9000, expect: "ALLOW" },
  { id: "worker_to_hexdns_fixture", source: "hexshield-worker", target: "hexshield-hexdns-fixture", port: 8081, expect: "ALLOW" },
  { id: "xds_to_db", source: "hexshield-xds", target: "hexshield-db", port: 5432, expect: "ALLOW" },
  { id: "sds_to_db", source: "hexshield-sds", target: "hexshield-db", port: 5432, expect: "ALLOW" },
  { id: "probe_to_api", source: "hexshield-probe", target: "hexshield-api", port: 8080, expect: "ALLOW" },
  { id: "probe_to_gateway", source: "hexshield-probe", target: "envoy-gateway-a", port: 9443, expect: "ALLOW" },
  { id: "api_to_backend", source: "hexshield-api", target: "hexshield-test-backend", port: 8082, expect: "DENY" },
  { id: "api_to_backend_ip", source: "hexshield-api", target: "172.31.1.82", port: 8082, expect: "DENY" },
  { id: "worker_to_backend", source: "hexshield-worker", target: "hexshield-test-backend", port: 8082, expect: "DENY" },
  { id: "worker_to_backend_ip", source: "hexshield-worker", target: "172.31.1.82", port: 8082, expect: "DENY" },
  { id: "probe_to_backend", source: "hexshield-probe", target: "hexshield-test-backend", port: 8082, expect: "DENY" },
  { id: "probe_to_backend_ip", source: "hexshield-probe", target: "172.31.1.82", port: 8082, expect: "DENY" },
  { id: "xds_to_backend", source: "hexshield-xds", target: "hexshield-test-backend", port: 8082, expect: "DENY" },
  { id: "xds_to_backend_ip", source: "hexshield-xds", target: "172.31.1.82", port: 8082, expect: "DENY" },
  { id: "sds_to_backend", source: "hexshield-sds", target: "hexshield-test-backend", port: 8082, expect: "DENY" },
  { id: "sds_to_backend_ip", source: "hexshield-sds", target: "172.31.1.82", port: 8082, expect: "DENY" },
  { id: "backend_to_db", source: "hexshield-test-backend", target: "hexshield-db", port: 5432, expect: "DENY" },
  { id: "backend_to_api", source: "hexshield-test-backend", target: "hexshield-api", port: 8080, expect: "DENY" },
  {
    id: "backend_to_hexdns_fixture",
    source: "hexshield-test-backend",
    target: "hexshield-hexdns-fixture",
    port: 8081,
    expect: "DENY",
  },
  { id: "backend_to_step_ca", source: "hexshield-test-backend", target: "hexshield-step-ca", port: 9000, expect: "DENY" },
  { id: "probe_to_db", source: "hexshield-probe", target: "hexshield-db", port: 5432, expect: "DENY" },
];

const startedAt = new Date().toISOString();
const tempDirectory = await mkdtemp(join(tmpdir(), "hexshield-m2-network-runtime-"));
const rootCaPath = join(tempDirectory, "root_ca.crt");
const controlCertificatePath = join(tempDirectory, "control-plane-client.crt");
const controlKeyPath = join(tempDirectory, "control-plane-client.key");
const steps = [];
let cleanupResult = null;
let result = null;

try {
  await step("prepare_dev_pki_secret", () => runNode(["scripts/cp2/prepare-pki-dev.mjs"]));
  await step("prepare_dev_probe_secret", () => runNode(["scripts/cp3/prepare-dev-auth.mjs"]));
  await step("initial_project_cleanup", cleanupProject);
  await step("start_pki_stack_no_pull", startPkiStack);
  await step("wait_for_api_ready", waitForApiReady);
  const cp2Summary = await step("cp2_public_issuance_smoke", () => runNodeJson(["scripts/cp2/compose-smoke.mjs"], 120000));
  await step("prepare_backend_mtls_material", prepareBackendMtls);
  await step("start_gateway_core_no_pull", startGatewayCore);
  await step("export_public_root_ca", () => compose(["cp", "hexshield-worker:/var/lib/hexshield/pki/trust/root_ca.crt", rootCaPath], 15000));
  await step("export_control_plane_client_certificate", exportControlClient);
  await chmod(rootCaPath, 0o600);
  await step("wait_for_gateway_ready", waitForGatewayReady);
  const cp3Summary = await step("cp3_public_gateway_smoke", () =>
    retryNodeJson(["scripts/cp3/compose-smoke.mjs"], {
      timeout: 45000,
      deadlineMs: 120000,
      intervalMs: 3000,
    }));
  await step("start_probe_no_pull", startProbe);
  await step("wait_for_probe_ready", waitForProbeReady);
  const reachability = [];
  for (const check of tcpChecks) {
    reachability.push(await runTcpCheck(check));
  }
  const directGateway = await httpsGateway();
  const allTcpOk = reachability.every((check) => check.ok === true);
  const gatewayOk = directGateway.ok === true;
  result = createResult({
    ok: cp2Summary.ok === true && cp3Summary.ok === true && allTcpOk && gatewayOk,
    cp2Summary,
    cp3Summary,
    reachability,
    directGateway,
  });
} catch (error) {
  result = createResult({
    ok: false,
    error: summarizeError(error),
  });
} finally {
  if (result?.ok !== true) {
    result.compose_diagnostics = await collectComposeDiagnostics();
  }
  try {
    cleanupResult = await cleanupProject();
  } catch (error) {
    cleanupResult = {
      ok: false,
      error: summarizeError(error),
    };
  }
  await rm(tempDirectory, { recursive: true, force: true });
}

result.cleanup = cleanupResult;
result.ok = result.ok === true && cleanupResult?.ok === true;
result.classification = result.ok
  ? "COMPOSE_NETWORK_RUNTIME_REACHABILITY_PASSED"
  : "COMPOSE_NETWORK_RUNTIME_REACHABILITY_FAILED";
result.finished_at = new Date().toISOString();

if (evidencePath) {
  await mkdir(dirname(evidencePath), { recursive: true });
  await writeFile(evidencePath, `${JSON.stringify(redactObject(result), null, 2)}\n`);
}

console.log(JSON.stringify(redactObject(result), null, 2));
process.exitCode = result.ok ? 0 : 1;

function createResult({ ok, cp2Summary, cp3Summary, reachability, directGateway, error } = {}) {
  return {
    schema_version: 1,
    artifact_type: "hexshield_v1_m2_compose_network_runtime_reachability",
    row_id: "HXV1-M2-028",
    finding_id: "HS-SEC-0019",
    ok,
    classification: ok
      ? "COMPOSE_NETWORK_RUNTIME_REACHABILITY_PASSED"
      : "COMPOSE_NETWORK_RUNTIME_REACHABILITY_FAILED",
    started_at: startedAt,
    compose: {
      project: projectName,
      compose_file: composeFile,
      pull_policy: "never",
      profiles_started: ["pki", "gateway"],
      observability_profile_started: false,
    },
    ports: {
      api: Number(ports.api),
      gateway: Number(ports.gateway),
      direct_backend_probe: Number(ports.directBackend),
      xds_state: Number(ports.xds),
    },
    safety: {
      started_docker_services: true,
      stopped_project_scoped_services: true,
      contacted_external_services: false,
      implicit_image_pulls_allowed: false,
      contains_runtime_envoy_evidence: Boolean(cp3Summary?.accepted_status === 200 || directGateway?.status_code === 200),
      contains_runtime_network_denial_evidence: Array.isArray(reachability),
      contains_live_hexdns_evidence: false,
      contains_human_qa_signoff: false,
      contains_production_approval: false,
      raw_private_key_material_recorded: false,
      raw_dns01_value_recorded: false,
    },
    cp2_issuance: compactCp2(cp2Summary),
    cp3_gateway: compactCp3(cp3Summary),
    envoy_backend_runtime: directGateway ?? null,
    tcp_reachability_matrix: reachability ?? [],
    steps,
    limitations: [
      "This is local Docker runtime developer evidence, not independent human QA or UAT.",
      "The HexDNS path uses the local DNS-01 fixture only; live HexDNS remains a separate external gate.",
      "The observability profile is not started here because exact pinned observability images remain under a separate blocker.",
      "Production topology approval remains pending.",
    ],
    error,
  };
}

function compactCp2(summary) {
  if (!summary) {
    return null;
  }
  return {
    ok: summary.ok === true,
    ready_status: summary.ready_status,
    registered_status: summary.registered_status,
    requested_status: summary.requested_status,
    replayed_same_request: summary.replayed_same_request,
    invalid_profile_status: summary.invalid_profile_status,
    certificate_status: summary.certificate_status,
    issuer: summary.issuer,
    serial_present: summary.serial_present === true,
    fingerprint_present: summary.fingerprint_present === true,
    fixture_records_after_cleanup: summary.fixture_records_after_cleanup,
  };
}

function compactCp3(summary) {
  if (!summary) {
    return null;
  }
  return {
    ok: summary.ok === true,
    accepted_status: summary.accepted_status,
    backend_service: summary.backend_service,
    accepted_host: summary.accepted_host,
    backend_mtls_authorized: summary.backend_mtls_authorized === true,
    backend_client_subject: summary.backend_client_subject,
    xds_dynamic_served: summary.xds_dynamic_served === true,
    xds_authenticated: summary.xds_authenticated === true,
    identity_headers_sanitized: summary.identity_headers_sanitized === true,
    wrong_host_status: summary.wrong_host_status,
    raw_ip_host_status: summary.raw_ip_host_status,
    suffix_host_status: summary.suffix_host_status,
    wrong_sni_rejected: summary.wrong_sni_rejected === true,
    missing_sni_rejected: summary.missing_sni_rejected === true,
    direct_backend_blocked: summary.direct_backend_blocked === true,
  };
}

async function step(id, operation) {
  const start = Date.now();
  try {
    const value = await operation();
    steps.push({ id, ok: true, duration_ms: Date.now() - start });
    return value;
  } catch (error) {
    steps.push({ id, ok: false, duration_ms: Date.now() - start, error: summarizeError(error) });
    throw error;
  }
}

async function startPkiStack() {
  await compose([
    "--profile",
    "pki",
    "up",
    "-d",
    "--pull",
    "never",
    "--force-recreate",
    "hexshield-db",
    "hexshield-api",
    "hexshield-worker",
    "hexshield-step-ca",
    "hexshield-hexdns-fixture",
  ], 180000);
}

async function startGatewayCore() {
  await compose([
    "--profile",
    "pki",
    "--profile",
    "gateway",
    "up",
    "-d",
    "--pull",
    "never",
    "--force-recreate",
    "hexshield-test-backend",
    "hexshield-xds",
    "hexshield-sds",
    "envoy-gateway-a",
  ], 180000);
}

async function startProbe() {
  await compose([
    "--profile",
    "pki",
    "--profile",
    "gateway",
    "up",
    "-d",
    "--pull",
    "never",
    "--force-recreate",
    "--no-deps",
    "hexshield-probe",
  ], 180000);
}

async function prepareBackendMtls() {
  return compose([
    "--profile",
    "pki",
    "exec",
    "-T",
    "hexshield-worker",
    "node",
    "scripts/cp3/prepare-backend-mtls.mjs",
  ], 120000);
}

async function exportControlClient() {
  const sourceBase = "hexshield-worker:/var/lib/hexshield/pki/live/control-plane.hexshield.test/control-plane-client";
  await compose(["cp", `${sourceBase}.crt`, controlCertificatePath], 15000);
  await compose(["cp", `${sourceBase}.key`, controlKeyPath], 15000);
  await Promise.all([chmod(controlCertificatePath, 0o600), chmod(controlKeyPath, 0o600)]);
}

async function waitForApiReady() {
  const deadline = Date.now() + 90000;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`http://127.0.0.1:${ports.api}/readyz`);
      if (response.ok) {
        return { ok: true, status: response.status };
      }
      lastError = new Error(`readyz returned ${response.status}`);
    } catch (error) {
      lastError = error;
    }
    await delay(1000);
  }
  throw new Error(`API did not become ready: ${lastError?.message ?? "unknown error"}`);
}

async function waitForGatewayReady() {
  const deadline = Date.now() + 90000;
  let last = null;
  while (Date.now() < deadline) {
    last = await httpsGateway();
    if (last.ok) {
      return last;
    }
    await delay(1000);
  }
  throw new Error(`gateway did not become ready: ${JSON.stringify(last)}`);
}

async function waitForProbeReady() {
  const deadline = Date.now() + 60000;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`http://127.0.0.1:${ports.probe}/healthz`);
      if (response.ok) {
        return { ok: true, status: response.status };
      }
      lastError = new Error(`probe healthz returned ${response.status}`);
    } catch (error) {
      lastError = error;
    }
    await delay(1000);
  }
  throw new Error(`probe did not become ready: ${lastError?.message ?? "unknown error"}`);
}

async function runTcpCheck(check) {
  const started = Date.now();
  const code = `
const net = require("node:net");
const socket = net.connect({ host: ${JSON.stringify(check.target)}, port: ${check.port} });
let done = false;
function finish(connected, code) {
  if (done) return;
  done = true;
  socket.destroy();
  console.log(JSON.stringify({ connected, error_code: code ?? null }));
  process.exit(connected ? 0 : 7);
}
socket.setTimeout(1500, () => finish(false, "TIMEOUT"));
socket.on("connect", () => finish(true, null));
socket.on("error", (error) => finish(false, error.code ?? "ERROR"));
`;
  const commandResult = await composeResult([
    "exec",
    "-T",
    check.source,
    "node",
    "-e",
    code,
  ], 10000);
  const connected = commandResult.status === 0;
  const ok = check.expect === "ALLOW" ? connected : !connected;
  let probe = null;
  try {
    probe = JSON.parse(commandResult.stdout.trim());
  } catch {
    probe = { connected, parse_error: true };
  }
  return {
    ...check,
    ok,
    connected,
    duration_ms: Date.now() - started,
    observed_error_code: probe.error_code ?? null,
  };
}

async function httpsGateway() {
  const ca = await import("node:fs/promises").then((fs) => fs.readFile(rootCaPath));
  return new Promise((resolve) => {
    const request = https.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: Number(ports.gateway),
      path: "/runtime-network-matrix",
      servername: "app.hexshield.test",
      ca,
      headers: {
        host: "app.hexshield.test",
      },
      timeout: 5000,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      let body = {};
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        body = {};
      }
      resolve({
        ok: response.statusCode === 200 &&
          body.service === "hexshield-test-backend" &&
          body.client_authorized === true &&
          body.client_subject === "gateway-a.hexshield.test" &&
          body.policy_authorized === true,
        status_code: response.statusCode,
        backend_service: body.service ?? null,
        backend_mtls_authorized: body.client_authorized === true,
        backend_client_subject: body.client_subject ?? null,
        access_policy_authorized: body.policy_authorized === true,
        identity_headers_sanitized: body.client_cert_header_present === false,
      });
    });
    request.on("timeout", () => {
      request.destroy();
      resolve({ ok: false, status_code: null, error: "TIMEOUT" });
    });
    request.on("error", (error) => {
      resolve({ ok: false, status_code: null, error: redactSensitive(error.message) });
    });
    request.end();
  });
}

async function runNode(args, timeout = 30000) {
  return execFileAsync("node", args, {
    cwd: repoRoot,
    env: qaEnvironment(),
    timeout,
    maxBuffer: 10 * 1024 * 1024,
  });
}

async function runNodeJson(args, timeout = 30000) {
  const { stdout } = await runNode(args, timeout);
  return JSON.parse(stdout.slice(stdout.indexOf("{")));
}

async function retryNodeJson(args, { timeout, deadlineMs, intervalMs }) {
  const deadline = Date.now() + deadlineMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      return await runNodeJson(args, timeout);
    } catch (error) {
      lastError = error;
      await delay(intervalMs);
    }
  }
  throw lastError ?? new Error(`command did not pass before deadline: node ${args.join(" ")}`);
}

async function compose(args, timeout = 30000) {
  const result = await composeResult(args, timeout);
  if (result.status !== 0) {
    const error = new Error(`docker compose failed: ${args.join(" ")}`);
    error.stdout = result.stdout;
    error.stderr = result.stderr;
    error.status = result.status;
    throw error;
  }
  return result;
}

async function composeResult(args, timeout = 30000) {
  return dockerResult([
    "compose",
    "-f",
    composeFile,
    "-p",
    projectName,
    ...args,
  ], timeout);
}

async function dockerResult(args, timeout = 30000) {
  try {
    const { stdout, stderr } = await execFileAsync("docker", args, {
      cwd: repoRoot,
      env: qaEnvironment(),
      timeout,
      maxBuffer: 10 * 1024 * 1024,
    });
    return { status: 0, stdout, stderr };
  } catch (error) {
    return {
      status: error.code ?? 1,
      stdout: String(error.stdout ?? ""),
      stderr: String(error.stderr ?? error.message ?? ""),
    };
  }
}

async function cleanupProject() {
  let cleanup = null;
  let remainingContainers = [];
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    cleanup = await composeResult([
      "--profile",
      "pki",
      "--profile",
      "gateway",
      "--profile",
      "identity",
      "--profile",
      "observability",
      "--profile",
      "integration-hexdns",
      "--profile",
      "qa",
      "--profile",
      "failure-test",
      "--profile",
      "airgap",
      "down",
      "--remove-orphans",
      "-v",
    ], 120000);
    await delay(1000);
    remainingContainers = await listProjectContainers();
    if (cleanup.status === 0 && remainingContainers.length === 0) {
      break;
    }
  }
  return {
    ok: cleanup?.status === 0 && remainingContainers.length === 0,
    project: projectName,
    command: "docker compose down --remove-orphans -v",
    remaining_containers: remainingContainers,
    stderr: cleanup?.stderr ? redactSensitive(cleanup.stderr).slice(0, 2000) : "",
  };
}

async function listProjectContainers() {
  const result = await dockerResult([
    "ps",
    "-a",
    "--filter",
    `label=com.docker.compose.project=${projectName}`,
    "--format",
    "{{.Names}}",
  ], 15000);
  return result.stdout.split("\n").map((line) => line.trim()).filter(Boolean).sort();
}

async function collectComposeDiagnostics() {
  const profileArgs = ["--profile", "pki", "--profile", "gateway"];
  const ps = await composeResult([...profileArgs, "ps", "-a", "--format", "json"], 15000);
  const backendLogs = await composeResult([...profileArgs, "logs", "--no-color", "--tail", "120", "hexshield-test-backend"], 15000);
  const envoyLogs = await composeResult([...profileArgs, "logs", "--no-color", "--tail", "120", "envoy-gateway-a"], 15000);
  return {
    ps: ps.status === 0 ? limit(ps.stdout) : null,
    backend_logs: backendLogs.status === 0 ? limit(backendLogs.stdout || backendLogs.stderr) : null,
    envoy_logs: envoyLogs.status === 0 ? limit(envoyLogs.stdout || envoyLogs.stderr) : null,
  };
}

function qaEnvironment() {
  return {
    ...process.env,
    HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "hexshield-local-dev-only",
    HEXSHIELD_CP2_ISSUANCE_ENABLED: "true",
    HEXSHIELD_COMPOSE_DB_PORT: ports.db,
    HEXSHIELD_COMPOSE_API_PORT: ports.api,
    HEXSHIELD_HEXDNS_FIXTURE_PORT: ports.hexdnsFixture,
    HEXSHIELD_DIRECT_BACKEND_PORT: ports.directBackend,
    HEXSHIELD_XDS_PORT: ports.xds,
    HEXSHIELD_PROBE_PORT: ports.probe,
    HEXSHIELD_SDS_STATE_PORT: ports.sdsState,
    HEXSHIELD_GATEWAY_PORT: ports.gateway,
    HEXSHIELD_CP2_SMOKE_ID: "m2-network-runtime",
    HEXSHIELD_CP3_ROOT_CA: rootCaPath,
    HEXSHIELD_CP3_CONTROL_CERT: controlCertificatePath,
    HEXSHIELD_CP3_CONTROL_KEY: controlKeyPath,
  };
}

function parseEvidencePath(argv) {
  const index = argv.indexOf("--evidence");
  if (index === -1) {
    return null;
  }
  const value = argv[index + 1];
  if (!value || value.startsWith("--")) {
    throw new Error("--evidence requires a path");
  }
  const path = resolve(repoRoot, value);
  const allowedRoot = resolve(repoRoot, "evidence/execution");
  if (!path.startsWith(`${allowedRoot}/`)) {
    throw new Error("--evidence must be written under evidence/execution");
  }
  return path;
}

function summarizeError(error) {
  return redactObject({
    name: error?.name ?? "Error",
    message: redactSensitive(error?.message ?? String(error)),
    code: error?.code ?? null,
    status: error?.status ?? null,
    stdout: limit(error?.stdout),
    stderr: limit(error?.stderr),
  });
}

function limit(value) {
  const text = redactSensitive(String(value ?? ""));
  return text.length > 4000 ? `${text.slice(0, 4000)}...[truncated]` : text;
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
