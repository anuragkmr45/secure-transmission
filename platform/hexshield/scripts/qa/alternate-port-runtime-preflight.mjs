#!/usr/bin/env node
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const composeFile = "deploy/compose/docker-compose.yml";
const evidencePath = process.env.HEXSHIELD_M2_ALT_PORT_RUNTIME_PREFLIGHT_EVIDENCE_PATH ?? null;
const startedAt = new Date().toISOString();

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

const packageJson = JSON.parse(readFileSync(resolve(repoRoot, "package.json"), "utf8"));
const currentCommit = git(["rev-parse", "HEAD"]) ?? "UNKNOWN";
const branch = git(["branch", "--show-current"]) ?? "UNKNOWN";

let compose = null;
let renderError = null;
try {
  compose = renderCompose();
} catch (error) {
  renderError = redactSensitive(error.message);
}

const portCheck = compose ? validateLoopbackOverridePorts(compose) : {
  ok: false,
  findings: [{ issue: "compose_render_failed", detail: renderError }],
};
const imageChecks = compose ? inspectRequiredImages(compose) : [];
const missingImages = imageChecks.filter((image) => image.available !== true);
const preflightReady = compose && portCheck.ok && missingImages.length === 0;

const classification = renderError
  ? "M2_ALTERNATE_PORT_RUNTIME_PREFLIGHT_BLOCKED_COMPOSE_RENDER_FAILED"
  : !portCheck.ok
    ? "M2_ALTERNATE_PORT_RUNTIME_PREFLIGHT_FAILED_PORT_CONTRACT"
    : missingImages.length > 0
      ? "M2_ALTERNATE_PORT_RUNTIME_PREFLIGHT_BLOCKED_LOCAL_IMAGES_MISSING"
      : "M2_ALTERNATE_PORT_RUNTIME_PREFLIGHT_READY";

const result = {
  schema_version: 1,
  artifact_type: "hexshield_v1_m2_alternate_port_runtime_preflight",
  ok: preflightReady,
  classification,
  status: preflightReady ? "IMPLEMENTED_NOT_RUNTIME_VERIFIED" : "BLOCKED_EXTERNAL",
  blocked_not_passed: !preflightReady,
  started_at: startedAt,
  completed_at: new Date().toISOString(),
  commit: currentCommit,
  branch,
  tested_worktree_clean: (git(["status", "--porcelain"]) ?? "").trim() === "",
  package_name: packageJson.name,
  package_version: packageJson.version,
  finding_id: "HS-SEC-0020",
  qa_status: "QA_PENDING",
  qa_full_claimed: false,
  independent_qa_required: true,
  live_hexdns_claimed: false,
  production_ready_claimed: false,
  contacted_external_services: false,
  started_docker_services: false,
  implicit_image_pulls_allowed: false,
  full_runtime_retest_passed: false,
  full_runtime_retest_claimed: false,
  compose_file: composeFile,
  port_override_environment: Object.keys(overrideEnv).sort(),
  port_check: portCheck,
  required_images: imageChecks,
  missing_required_images: missingImages.map((image) => image.image),
  required_runtime_followup: [
    "start the full all-profile reference stack with the alternate port environment and --pull never",
    "run the public CP3 and CP6 runtime smokes against the alternate published ports",
    "prove project-scoped cleanup removes only HexShield resources",
    "obtain independent retest evidence before closing HS-SEC-0020",
  ],
  refusal_rules: {
    missing_exact_digest_image_is_not_pass: true,
    approximate_local_tag_is_not_exact_runtime_artifact: true,
    compose_render_is_not_runtime_enforcement: true,
    docker_service_start_without_exact_local_images_is_not_allowed: true,
    raw_secrets_printed: false,
    raw_dns01_values_printed: false,
    private_keys_printed: false,
  },
  next_action: preflightReady
    ? "Run the full alternate-port Docker runtime retest with --pull never, then retain public-interface smoke and cleanup evidence."
    : "Import or build the exact missing pinned local images, rerun this preflight, then run the full alternate-port runtime retest.",
};
result.result_digest = hashJson({ ...result, result_digest: undefined });

if (evidencePath) {
  writeEvidence(evidencePath, redactObject(result));
}

console.log(JSON.stringify(redactObject(result), null, 2));
process.exitCode = preflightReady ? 0 : 3;

function renderCompose() {
  const stdout = execFileSync("docker", [
    "compose",
    "-f",
    composeFile,
    "--profile",
    "*",
    "config",
    "--format",
    "json",
  ], {
    cwd: repoRoot,
    env: {
      ...process.env,
      ...overrideEnv,
      HEXSHIELD_DB_SECRET: "alternate-port-runtime-preflight-placeholder",
    },
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
  });
  return JSON.parse(stdout);
}

function inspectRequiredImages(composeModel) {
  const images = new Map();
  for (const [serviceName, service] of Object.entries(composeModel.services ?? {})) {
    if (typeof service.image !== "string" || service.image.trim() === "") {
      continue;
    }
    const image = service.image.trim();
    const entry = images.get(image) ?? { image, services: [] };
    entry.services.push(serviceName);
    images.set(image, entry);
  }
  return [...images.values()]
    .sort((left, right) => left.image.localeCompare(right.image))
    .map((entry) => {
      const inspected = inspectImage(entry.image);
      return {
        image: entry.image,
        services: entry.services.sort(),
        available: inspected.available,
        image_id: inspected.image_id,
        error: inspected.error,
      };
    });
}

function inspectImage(image) {
  const result = spawnSync("docker", ["image", "inspect", image, "--format", "{{.Id}}"], {
    cwd: repoRoot,
    encoding: "utf8",
    timeout: 15000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.status === 0) {
    return {
      available: true,
      image_id: redactSensitive(String(result.stdout ?? "").trim()),
      error: null,
    };
  }
  return {
    available: false,
    image_id: null,
    error: redactSensitive(String(result.stderr || result.stdout || "image inspect failed").trim()),
  };
}

function validateLoopbackOverridePorts(composeModel) {
  const findings = [];
  const publishedPorts = [];
  for (const [serviceName, service] of Object.entries(composeModel.services ?? {})) {
    for (const port of service.ports ?? []) {
      const observed = {
        service: serviceName,
        host_ip: port.host_ip,
        published: Number(port.published),
        target: Number(port.target),
      };
      publishedPorts.push(observed);
      if (observed.host_ip !== "127.0.0.1") {
        findings.push({ ...observed, issue: "non_loopback_publication" });
      }
      if (!Object.values(overrideEnv).includes(String(observed.published))) {
        findings.push({ ...observed, issue: "published_port_not_from_override_contract" });
      }
    }
  }
  return {
    ok: findings.length === 0 && publishedPorts.length > 0,
    published_ports: publishedPorts.sort((left, right) =>
      left.service.localeCompare(right.service) || left.target - right.target,
    ),
    findings,
  };
}

function writeEvidence(path, value) {
  const absolute = resolve(repoRoot, path);
  const relativePath = relative(repoRoot, absolute);
  if (relativePath.startsWith("..") || relativePath.includes(`..${sep}`)) {
    throw new Error("Evidence path must stay inside repository");
  }
  if (!relativePath.startsWith(`evidence${sep}execution${sep}`)) {
    throw new Error("Evidence path must be under evidence/execution/");
  }
  mkdirSync(dirname(absolute), { recursive: true });
  writeFileSync(absolute, `${JSON.stringify(value, null, 2)}\n`);
}

function hashJson(value) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

function git(args) {
  try {
    const result = spawnSync("git", args, {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    return result.status === 0 ? result.stdout.trim() : null;
  } catch {
    return null;
  }
}
