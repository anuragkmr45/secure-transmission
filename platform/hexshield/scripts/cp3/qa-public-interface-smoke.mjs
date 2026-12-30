#!/usr/bin/env node
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { chmod, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";
import { requireHexshieldComposeProject } from "../qa/docker-projects.mjs";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const rootCaPath = process.env.HEXSHIELD_CP3_ROOT_CA;
const projectName = requireHexshieldComposeProject(process.env.HEXSHIELD_COMPOSE_PROJECT ?? "hexshield-cp3");
const checks = [
  {
    id: "admin_exposure",
    script: "scripts/cp3/admin-smoke.mjs",
    interfaces: ["Docker Compose", "Envoy admin host port"],
  },
  {
    id: "nonroot_key_custody",
    script: "scripts/cp3/nonroot-key-custody-smoke.mjs",
    interfaces: ["Docker Compose", "Envoy runtime filesystem"],
  },
  {
    id: "gateway_exact_identity",
    script: "scripts/cp3/compose-smoke.mjs",
    requiresRootCa: true,
    interfaces: ["TLS", "HTTP", "Envoy", "Docker Compose"],
  },
  {
    id: "gateway_http2_authority",
    script: "scripts/cp3/h2-authority-smoke.mjs",
    requiresRootCa: true,
    interfaces: ["TLS", "HTTP/2", "Envoy", "Docker Compose"],
  },
  {
    id: "xds_state",
    script: "scripts/cp3/xds-smoke.mjs",
    requiresRootCa: true,
    interfaces: ["xDS HTTPS discovery endpoint", "xDS state endpoint"],
  },
  {
    id: "sds_state",
    script: "scripts/cp3/sds-smoke.mjs",
    interfaces: ["SDS gRPC stream", "SDS state endpoint"],
  },
  {
    id: "sds_rotation_and_nack",
    script: "scripts/cp3/sds-rotation-smoke.mjs",
    requiresRootCa: true,
    interfaces: ["SDS control endpoint", "TLS served certificate"],
  },
  {
    id: "manual_dns_onboarding",
    script: "scripts/cp3/manual-dns-smoke.mjs",
    interfaces: ["API", "dashboard"],
  },
  {
    id: "independent_probe_activation",
    script: "scripts/cp3/probe-smoke.mjs",
    interfaces: ["probe service", "API", "dashboard"],
  },
  {
    id: "dashboard_accessibility",
    script: "scripts/cp3/dashboard-accessibility-smoke.mjs",
    interfaces: ["dashboard", "accessibility semantics", "responsive layout"],
  },
  {
    id: "dashboard_operator_workflow",
    script: "scripts/cp3/dashboard-workflow-smoke.mjs",
    interfaces: ["dashboard", "operator workflow states", "activation recovery evidence"],
  },
  {
    id: "backend_identity_runtime_negative",
    script: "scripts/cp3/backend-identity-runtime-smoke.mjs",
    requiresRootCa: true,
    interfaces: ["xDS validation context", "TLS", "Envoy", "backend mTLS"],
  },
  {
    id: "backend_certificate_runtime_negative",
    script: "scripts/cp3/backend-certificate-runtime-smoke.mjs",
    requiresRootCa: true,
    interfaces: ["backend certificate files", "TLS", "Envoy", "backend mTLS"],
  },
  {
    id: "envoy_embedded_nul_san_runtime",
    script: "scripts/cp3/envoy-embedded-nul-san-smoke.mjs",
    requiresRootCa: true,
    interfaces: ["backend certificate files", "TLS", "Envoy", "backend DNS SAN validation"],
  },
  {
    id: "backend_spiffe_runtime",
    script: "scripts/cp3/backend-spiffe-runtime-smoke.mjs",
    requiresRootCa: true,
    interfaces: ["xDS SPIFFE URI SAN policy", "TLS", "Envoy", "backend mTLS"],
  },
  {
    id: "control_plane_outage_continuity",
    script: "scripts/cp3/outage-smoke.mjs",
    requiresRootCa: true,
    interfaces: ["Docker Compose", "TLS", "HTTP", "Envoy"],
  },
];

if (!rootCaPath || !existsSync(rootCaPath)) {
  console.log(JSON.stringify({
    ok: false,
    classification: "IMPLEMENTED_NOT_RUNTIME_VERIFIED",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    independent_qa_required: true,
    error: "HEXSHIELD_CP3_ROOT_CA must point to the CP3 root CA copy before running this harness",
  }, null, 2));
  process.exit(1);
}

const results = [];
const controlClientDirectory = await mkdtemp(join(tmpdir(), "hexshield-cp3-control-client-"));
const controlCertificatePath = join(controlClientDirectory, "control-plane-client.crt");
const controlKeyPath = join(controlClientDirectory, "control-plane-client.key");

try {
  await prepareIsolatedRuntime();
  await exportControlClient();
  for (const check of checks) {
    const startedAt = Date.now();
    try {
      const { stdout } = await execFileAsync("node", [check.script], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_CP3_ROOT_CA: check.requiresRootCa ? rootCaPath : process.env.HEXSHIELD_CP3_ROOT_CA,
          HEXSHIELD_CP3_CONTROL_CERT: controlCertificatePath,
          HEXSHIELD_CP3_CONTROL_KEY: controlKeyPath,
        },
        maxBuffer: 5 * 1024 * 1024,
        timeout: 45000,
      });
      const summary = parseJsonStdout(stdout);
      const result = {
        id: check.id,
        script: check.script,
        interfaces: check.interfaces,
        ok: summary.ok === true,
        duration_ms: Date.now() - startedAt,
        summary: redactObject(summary),
      };
      results.push(result);
      if (!result.ok) {
        break;
      }
    } catch (error) {
      results.push({
        id: check.id,
        script: check.script,
        interfaces: check.interfaces,
        ok: false,
        duration_ms: Date.now() - startedAt,
        error: {
          name: error.name,
          message: redactSensitive(error.message),
          code: error.code ?? null,
          signal: error.signal ?? null,
          stdout: redactAndLimit(error.stdout),
          stderr: redactAndLimit(error.stderr),
        },
      });
      break;
    }
  }
} catch (error) {
  results.push({
    id: "controller_credential_export",
    ok: false,
    error: {
      name: error.name,
      message: redactSensitive(error.message),
      code: error.code ?? null,
    },
  });
} finally {
  await rm(controlClientDirectory, { recursive: true, force: true });
}

const ok = results.length === checks.length && results.every((result) => result.ok === true);

console.log(JSON.stringify({
  ok,
  harness: "CP3 public-interface QA handoff smoke",
  classification: ok ? "IMPLEMENTED_AND_RUNTIME_VERIFIED" : "IMPLEMENTED_NOT_RUNTIME_VERIFIED",
  verified_by_role: "Codex Goal Mode developer verification",
  qa_status: "QA_PENDING",
  qa_full_claimed: false,
  independent_qa_required: true,
  public_interfaces: [
    "API",
    "dashboard",
    "Docker Compose",
    "Envoy",
    "HTTP",
    "HTTP/2",
    "manual DNS operator workflow",
    "TLS",
    "probe output",
    "xDS/SDS operational state endpoints",
  ],
  limitations: [
    "This harness is executable QA handoff evidence, not independent QA signoff.",
    "It uses the Docker reference profile, manual DNS observation evidence, and local HexDNS DNS-01 fixture evidence.",
    "Live HexDNS proof and final production key-custody approval remain separate gates.",
    "The outage check intentionally stops xDS and SDS and therefore runs last.",
  ],
  checks: results,
}, null, 2));

process.exitCode = ok ? 0 : 1;

function parseJsonStdout(stdout) {
  const text = String(stdout ?? "").trim();
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`smoke script did not return JSON: ${error.message}`);
  }
}

function redactAndLimit(value) {
  const redacted = redactSensitive(String(value ?? ""));
  return redacted.length > 4000 ? `${redacted.slice(0, 4000)}...[truncated]` : redacted;
}

async function exportControlClient() {
  const composeArgs = [
    "compose",
    "-f",
    "deploy/compose/docker-compose.yml",
    "-p",
    projectName,
    "cp",
  ];
  const sourceBase = "hexshield-worker:/var/lib/hexshield/pki/live/control-plane.hexshield.test/control-plane-client";
  const environment = {
    ...process.env,
    HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "hexshield-local-dev-only",
  };
  await execFileAsync("docker", [...composeArgs, `${sourceBase}.crt`, controlCertificatePath], {
    cwd: repoRoot,
    env: environment,
    timeout: 15000,
  });
  await execFileAsync("docker", [...composeArgs, `${sourceBase}.key`, controlKeyPath], {
    cwd: repoRoot,
    env: environment,
    timeout: 15000,
  });
  await Promise.all([chmod(controlCertificatePath, 0o600), chmod(controlKeyPath, 0o600)]);
}

async function prepareIsolatedRuntime() {
  const baseArgs = [
    "compose",
    "-f",
    "deploy/compose/docker-compose.yml",
    "-p",
    projectName,
    "--profile",
    "gateway",
  ];
  const environment = {
    ...process.env,
    HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "hexshield-local-dev-only",
    HEXSHIELD_CP2_ISSUANCE_ENABLED: "true",
  };
  await execFileAsync("docker", [
    ...baseArgs,
    "stop",
    "hexshield-probe",
    "envoy-gateway-a",
    "hexshield-sds",
    "hexshield-xds",
    "hexshield-worker",
    "hexshield-api",
  ], {
    cwd: repoRoot,
    env: environment,
    timeout: 45000,
  });
  await execFileAsync("docker", [
    ...baseArgs,
    "exec",
    "-T",
    "hexshield-db",
    "psql",
    "-U",
    "hexshield",
    "-d",
    "hexshield",
    "-v",
    "ON_ERROR_STOP=1",
    "-c",
    [
      "TRUNCATE TABLE",
      "probe_evidence, application_activation_events, certificate_renewal_jobs,",
      "certificate_versions, certificate_requests, worker_inbox, outbox_events,",
      "idempotency_keys, audit_events, application_generations, applications,",
      "xds_sds_resource_state, xds_sds_node_state",
      "RESTART IDENTITY CASCADE",
    ].join(" "),
  ], {
    cwd: repoRoot,
    env: environment,
    timeout: 30000,
  });
  await execFileAsync("docker", [
    ...baseArgs,
    "up",
    "-d",
    "--force-recreate",
    "hexshield-api",
    "hexshield-worker",
    "hexshield-test-backend",
    "hexshield-xds",
    "hexshield-sds",
    "envoy-gateway-a",
    "hexshield-probe",
  ], {
    cwd: repoRoot,
    env: environment,
    timeout: 120000,
    maxBuffer: 5 * 1024 * 1024,
  });
}
