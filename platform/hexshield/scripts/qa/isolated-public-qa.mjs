#!/usr/bin/env node
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const commandTimeoutMs = Number(process.env.HEXSHIELD_M3_QA_TIMEOUT_MS ?? 600000);
const allowDirty = process.env.HEXSHIELD_M3_QA_ALLOW_DIRTY === "true";
const evidencePath = process.env.HEXSHIELD_M3_QA_EVIDENCE_PATH ?? "";

const publicGates = [
  {
    id: "committed_source_build",
    command: "npm",
    args: ["run", "build"],
    interfaces: ["CLI"],
    coverage: ["committed source build/lint entrypoint"],
  },
  {
    id: "public_api_sequence",
    command: "npm",
    args: ["run", "api:qa:sequence"],
    interfaces: ["API", "BFF session", "probe API"],
    coverage: ["OpenAPI agreement", "public API sequencing", "negative API contract"],
  },
  {
    id: "frontend_public_handoff",
    command: "npm",
    args: ["run", "api:frontend-handoff"],
    interfaces: ["browser", "dashboard", "public REST API"],
    coverage: ["frontend boundary", "request rules", "error handling", "browser acceptance"],
  },
  {
    id: "dashboard_accessibility_and_failure_ux",
    command: "npm",
    args: ["run", "cp7:automated-qa-smoke"],
    interfaces: ["browser", "dashboard", "API", "Keycloak fixture", "OPA fixture", "failure UX"],
    coverage: ["dashboard workflows", "accessibility semantics", "identity/policy denial", "failure regression"],
  },
  {
    id: "human_qa_readiness",
    command: "npm",
    args: ["run", "qa:human:readiness"],
    interfaces: ["QA runbook", "browser QA package", "CLI"],
    coverage: ["human QA handoff readiness", "external gate separation"],
  },
  {
    id: "uat_readiness",
    command: "npm",
    args: ["run", "qa:uat:readiness"],
    interfaces: ["UAT package", "CLI"],
    coverage: ["UAT plan", "UAT script", "acceptance matrix", "pending signoff artifact"],
  },
  {
    id: "evidence_readiness",
    command: "npm",
    args: ["run", "cp7:evidence-readiness-smoke"],
    interfaces: ["evidence", "tracker"],
    coverage: ["anti-hallucination evidence flags", "human/external gate boundaries"],
  },
  {
    id: "production_gate_preflight",
    command: "npm",
    args: ["run", "qa:production:preflight"],
    interfaces: ["release preflight", "custody approval package", "HexDNS gate package"],
    coverage: ["production gate non-claims", "pending approval boundaries"],
  },
];

try {
  const source = await inspectCommittedSource();
  if (!allowDirty && source.git_status_short.length > 0) {
    console.log(JSON.stringify(sanitizeReport({
      ok: false,
      classification: "FAILED_CLEAN_SOURCE_PRECHECK",
      maturity_state: "IN_PROGRESS",
      qa_status: "QA_PENDING",
      source,
      error: "qa:m3:isolated-public requires a clean worktree unless HEXSHIELD_M3_QA_ALLOW_DIRTY=true",
    }), null, 2));
    process.exit(1);
  }

  const imageMetadata = await inspectComposeImages();
  const gates = [];
  for (const gate of publicGates) {
    const result = await runPublicGate(gate);
    gates.push(result);
    if (!result.ok) {
      break;
    }
  }

  const ok = source.git_status_short.length === 0 && gates.length === publicGates.length && gates.every((gate) => gate.ok);
  const report = {
    schema_version: 1,
    ok,
    classification: ok ? "DONE_AUTOMATED_QA" : "AUTOMATED_QA_FAILED_OR_DIRTY",
    maturity_state: ok ? "DONE_AUTOMATED_QA" : "IN_PROGRESS",
    qa_status: "PENDING_INDEPENDENT_QA",
    verified_by_role: "Codex Goal Mode automated public-interface QA runner",
    source,
    image_metadata: imageMetadata,
    public_interface_only: true,
    imported_internal_modules: false,
    source_mutated: false,
    writes_separate_qa_evidence: Boolean(evidencePath),
    evidence_output: await writeEvidenceIfRequested(evidencePath, {
      ok,
      classification: ok ? "DONE_AUTOMATED_QA" : "AUTOMATED_QA_FAILED_OR_DIRTY",
      source_head: source.head,
    }),
    contains_black_box_qa: ok,
    contains_human_qa_signoff: false,
    contains_human_uat_signoff: false,
    contains_live_hexdns_evidence: false,
    contains_production_hardware_custody_evidence: false,
    production_ready_claimed: false,
    qa_full_claimed: false,
    gates,
    human_gates: [
      {
        id: "independent_human_qa",
        status: "PENDING_HUMAN_APPROVAL",
      },
      {
        id: "human_uat",
        status: "PENDING_HUMAN_APPROVAL",
      },
    ],
    external_gates: [
      {
        id: "live_hexdns",
        status: "BLOCKED_EXTERNAL",
      },
      {
        id: "production_key_custody",
        status: "PENDING_HUMAN_APPROVAL",
      },
      {
        id: "production_release_signing",
        status: "PENDING_HUMAN_APPROVAL",
      },
    ],
    limitations: [
      "This is automated public-interface QA from a clean committed source tree, not independent human QA.",
      "Fixture and manual DNS evidence remain labelled as fixture/manual evidence and are not promoted to live HexDNS proof.",
      "Production custody, production release signing, independent QA, and UAT remain separate approval gates.",
    ],
  };
  if (report.evidence_output?.written === true) {
    await writeEvidenceIfRequested(evidencePath, report);
  }
  console.log(JSON.stringify(sanitizeReport(report), null, 2));
  process.exitCode = ok ? 0 : 1;
} catch (error) {
  console.log(JSON.stringify(sanitizeReport({
    ok: false,
    classification: "AUTOMATED_QA_FAILED",
    maturity_state: "IN_PROGRESS",
    qa_status: "QA_PENDING",
    error: {
      name: error.name,
      message: redactSensitive(error.message),
      code: error.code ?? null,
      stdout: redactAndLimit(error.stdout),
      stderr: redactAndLimit(error.stderr),
    },
  }), null, 2));
  process.exitCode = 1;
}

async function writeEvidenceIfRequested(path, report) {
  if (!path) {
    return {
      written: false,
      reason: "HEXSHIELD_M3_QA_EVIDENCE_PATH not set",
    };
  }
  const resolved = isAbsolute(path) ? path : resolve(repoRoot, path);
  const relativePath = relative(repoRoot, resolved);
  if (relativePath.startsWith("..") || isAbsolute(relativePath)) {
    throw new Error("HEXSHIELD_M3_QA_EVIDENCE_PATH must stay inside the repository");
  }
  if (!relativePath.startsWith("evidence/execution/")) {
    throw new Error("HEXSHIELD_M3_QA_EVIDENCE_PATH must be under evidence/execution/");
  }
  await mkdir(dirname(resolved), { recursive: true });
  await writeFile(resolved, `${JSON.stringify(sanitizeReport(report), null, 2)}\n`, { mode: 0o600 });
  return {
    written: true,
    path: relativePath,
  };
}

async function inspectCommittedSource() {
  const head = (await execFileText("git", ["rev-parse", "HEAD"])).trim();
  const branch = (await execFileText("git", ["branch", "--show-current"])).trim();
  const gitStatusShort = (await execFileText("git", ["status", "--short"]))
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const trackedDirty = gitStatusShort.filter((line) => !line.startsWith("??"));
  const untracked = gitStatusShort.filter((line) => line.startsWith("??"));
  const archive = await createTransientArchiveHash(head);
  return {
    branch,
    head,
    git_status_short: gitStatusShort,
    clean_worktree: gitStatusShort.length === 0,
    tracked_modifications: trackedDirty,
    untracked_files: untracked,
    source_archive_sha256: archive.sha256,
    source_archive_bytes: archive.bytes,
    source_archive_retained: false,
  };
}

async function createTransientArchiveHash(head) {
  const archivePath = join(tmpdir(), `hexshield-m3-source-${process.pid}.tar`);
  try {
    await execFileAsync("git", ["archive", "--format=tar", "--output", archivePath, head], {
      cwd: repoRoot,
      timeout: 30000,
      maxBuffer: 1024 * 1024,
    });
    const bytes = await readFile(archivePath);
    return {
      sha256: createHash("sha256").update(bytes).digest("hex"),
      bytes: bytes.length,
    };
  } finally {
    await rm(archivePath, { force: true });
  }
}

async function inspectComposeImages() {
  try {
    const rendered = await execFileText("docker", [
      "compose",
      "-f",
      "deploy/compose/docker-compose.yml",
      "--profile",
      "*",
      "config",
      "--format",
      "json",
    ], {
      env: {
        ...process.env,
        HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "compose-validation-placeholder",
      },
      timeout: 30000,
      maxBuffer: 10 * 1024 * 1024,
    });
    const compose = JSON.parse(rendered);
    const entries = [];
    for (const [service, definition] of Object.entries(compose.services ?? {})) {
      if (!definition.image) {
        entries.push({ service, image: null, local_image_id: null, local_image_available: false });
        continue;
      }
      entries.push({
        service,
        image: definition.image,
        ...(await inspectLocalImage(definition.image)),
      });
    }
    return {
      ok: true,
      source: "docker compose config --format json",
      image_count: entries.filter((entry) => entry.image).length,
      images: entries,
    };
  } catch (error) {
    return {
      ok: false,
      source: "docker compose config --format json",
      error: redactSensitive(error.message),
    };
  }
}

async function inspectLocalImage(image) {
  try {
    const output = await execFileText("docker", ["image", "inspect", image, "--format", "{{.Id}} {{join .RepoDigests \",\"}}"], {
      timeout: 15000,
      maxBuffer: 1024 * 1024,
    });
    const [id, repoDigests = ""] = output.trim().split(/\s+/, 2);
    return {
      local_image_available: true,
      local_image_id: id || null,
      repo_digests: repoDigests ? repoDigests.split(",").filter(Boolean) : [],
    };
  } catch {
    return {
      local_image_available: false,
      local_image_id: null,
      repo_digests: [],
    };
  }
}

async function runPublicGate(gate) {
  const started = Date.now();
  const result = await spawnCapture(gate.command, gate.args, {
    cwd: repoRoot,
    env: process.env,
    timeout: commandTimeoutMs,
  });
  return {
    id: gate.id,
    command: [gate.command, ...gate.args].join(" "),
    interfaces: gate.interfaces,
    coverage: gate.coverage,
    ok: result.ok,
    exit_code: result.exitCode,
    signal: result.signal,
    duration_ms: Date.now() - started,
    stdout_excerpt: redactAndLimit(result.stdout),
    stderr_excerpt: redactAndLimit(result.stderr),
  };
}

function spawnCapture(command, args, options) {
  return new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const stdout = [];
    const stderr = [];
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
    }, options.timeout);
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    child.stderr.on("data", (chunk) => stderr.push(chunk));
    child.on("close", (exitCode, signal) => {
      clearTimeout(timer);
      resolve({
        ok: exitCode === 0,
        exitCode,
        signal,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
      });
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      resolve({
        ok: false,
        exitCode: null,
        signal: null,
        stdout: "",
        stderr: error.message,
      });
    });
  });
}

async function execFileText(command, args, options = {}) {
  const { stdout } = await execFileAsync(command, args, {
    cwd: repoRoot,
    timeout: options.timeout ?? 30000,
    maxBuffer: options.maxBuffer ?? 5 * 1024 * 1024,
    env: options.env ?? process.env,
  });
  return stdout;
}

function redactAndLimit(value) {
  const redacted = redactSensitive(String(value ?? "")).trim();
  return redacted.length > 4000 ? `${redacted.slice(0, 4000)}...[truncated]` : redacted;
}

function sanitizeReport(value) {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeReport(item));
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, sanitizeReport(item)]));
  }
  if (typeof value === "string") {
    return redactSensitive(value);
  }
  return value;
}

function redactSensitive(value) {
  return String(value ?? "")
    .replace(/-----BEGIN [^-]+PRIVATE KEY-----[\s\S]*?-----END [^-]+PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]")
    .replace(/"((?:authorization|cookie|set-cookie|client_secret|password|token|secret|private_key))"\s*:\s*"[^"]*"/gi, "\"$1\":\"[REDACTED]\"")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/g, "Bearer [REDACTED]")
    .replace(/\b(authorization|cookie|set-cookie|client_secret|password|token|secret|private_key)\b\s*[:=]\s*[^,\s}]+/gi, "$1=[REDACTED]")
    .replace(/_acme-challenge\.[^\s"]+\s+TXT\s+"[^"]+"/gi, "_acme-challenge.[REDACTED] TXT [REDACTED]");
}
