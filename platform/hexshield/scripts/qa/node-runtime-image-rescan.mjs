#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

export const TARGET_IMAGE = "hexshield/node-runtime:0.17.2-s17c";
export const TARGET_DOCKERFILE = "deploy/docker/node-runtime.Dockerfile";
export const TRIVY_IMAGE =
  "aquasec/trivy@sha256:7cced7cae583819fc7806d4cbc0dbbc7cad18b99f7d3e235192e6da8c091045c";
export const GRYPE_IMAGE =
  "anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db";
export const SYFT_IMAGE =
  "anchore/syft@sha256:1288ea4c8b38767b4e620c1e312c8cb26b6e887a99b4f07ab6cd19fc6f225026";

const PACKAGE_MANAGER_NAMES = Object.freeze(["npm", "npx", "yarn", "yarnpkg", "pnpm", "corepack"]);
const PACKAGE_MANAGER_PATH = /(?:^|\/)(?:npm|npx|yarn|yarnpkg|pnpm|corepack)(?:\/|$)/i;
const PACKAGE_MANAGER_NAME = /^(?:npm|npx|yarn|yarnpkg|pnpm|corepack)$/i;

export function summarizeSyftSbom(sbom) {
  const components = Array.isArray(sbom?.components) ? sbom.components : [];
  const componentNames = components
    .map((component) => String(component?.name ?? ""))
    .filter(Boolean);
  const packageManagerComponents = componentNames
    .filter((name) => PACKAGE_MANAGER_NAMES.includes(name.toLowerCase()))
    .sort();
  return {
    format: String(sbom?.bomFormat ?? "UNKNOWN"),
    spec_version: String(sbom?.specVersion ?? "UNKNOWN"),
    components: components.length,
    dependencies: Array.isArray(sbom?.dependencies) ? sbom.dependencies.length : 0,
    package_manager_components: packageManagerComponents,
  };
}

export function summarizeTrivyResult(result) {
  const rows = [];
  let secretCount = 0;
  for (const scanResult of result?.Results ?? []) {
    secretCount += Array.isArray(scanResult?.Secrets) ? scanResult.Secrets.length : 0;
    for (const vulnerability of scanResult?.Vulnerabilities ?? []) {
      rows.push({
        id: String(vulnerability?.VulnerabilityID ?? ""),
        package: String(vulnerability?.PkgName ?? ""),
        installed: String(vulnerability?.InstalledVersion ?? ""),
        fixed: String(vulnerability?.FixedVersion ?? ""),
        severity: String(vulnerability?.Severity ?? "UNKNOWN").toUpperCase(),
        status: String(vulnerability?.Status ?? ""),
        target: String(scanResult?.Target ?? ""),
        path: String(vulnerability?.PkgPath ?? ""),
      });
    }
  }
  return summarizeVulnerabilities(rows, secretCount);
}

export function summarizeGrypeResult(result) {
  const rows = [];
  for (const match of result?.matches ?? []) {
    rows.push({
      id: String(match?.vulnerability?.id ?? ""),
      package: String(match?.artifact?.name ?? ""),
      installed: String(match?.artifact?.version ?? ""),
      fixed: Array.isArray(match?.vulnerability?.fix?.versions)
        ? match.vulnerability.fix.versions.join(",")
        : "",
      severity: String(match?.vulnerability?.severity ?? "UNKNOWN").toUpperCase(),
      status: String(match?.vulnerability?.fix?.state ?? ""),
      target: String(match?.artifact?.locations?.[0]?.path ?? ""),
      path: String(match?.artifact?.locations?.[0]?.path ?? ""),
    });
  }
  return summarizeVulnerabilities(rows, 0);
}

export function analyzeRescan({ targetImage, imageId, syft, trivy, grype, commands = [] }) {
  const packageManagerComponentCount = syft.package_manager_components.length;
  const packageManagerFindingCount =
    trivy.package_manager_related.total + grype.package_manager_related.total;
  const scannerExecuted = commands.every((command) => command.status === 0);
  const ok = scannerExecuted && packageManagerComponentCount === 0 && packageManagerFindingCount === 0;

  return {
    schema_version: 1,
    classification: ok ? "NODE_RUNTIME_IMAGE_RESCAN_PASSED" : "NODE_RUNTIME_IMAGE_RESCAN_FAILED",
    ok,
    finding_id: "HS-SEC-0029",
    target_image: targetImage,
    image_id: imageId,
    scanners: {
      syft,
      trivy,
      grype,
    },
    advisory_rematch: {
      package_manager_components_present: packageManagerComponentCount,
      package_manager_related_scanner_matches: packageManagerFindingCount,
      result: packageManagerComponentCount === 0 && packageManagerFindingCount === 0
        ? "NO_PACKAGE_MANAGER_SURFACE_MATCHES"
        : "PACKAGE_MANAGER_SURFACE_STILL_MATCHED",
      scope: "HS-SEC-0029 npm/npx/yarn/pnpm/corepack runtime-tooling surface only; unrelated base-image matches remain separate advisory debt.",
    },
    commands,
    retention: {
      raw_scanner_output_retained: false,
      image_archive_retained: false,
      temporary_workspace_cleanup_required: false,
    },
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_gate_eligible: false,
  };
}

function summarizeVulnerabilities(rows, secretCount) {
  const total = rows.length;
  const critical = rows.filter((row) => row.severity === "CRITICAL").length;
  const high = rows.filter((row) => row.severity === "HIGH").length;
  const packageManagerRelatedRows = rows.filter(isPackageManagerRelated);
  return {
    total,
    critical,
    high,
    secret_candidates: secretCount,
    package_manager_related: {
      total: packageManagerRelatedRows.length,
      critical: packageManagerRelatedRows.filter((row) => row.severity === "CRITICAL").length,
      high: packageManagerRelatedRows.filter((row) => row.severity === "HIGH").length,
      ids: [...new Set(packageManagerRelatedRows.map((row) => row.id).filter(Boolean))].sort(),
      packages: [...new Set(packageManagerRelatedRows.map((row) => row.package).filter(Boolean))].sort(),
    },
  };
}

function isPackageManagerRelated(row) {
  return (
    PACKAGE_MANAGER_NAME.test(row.package)
    || PACKAGE_MANAGER_PATH.test(row.path)
    || PACKAGE_MANAGER_PATH.test(row.target)
  );
}

function main() {
  const workdir = mkdtempSync(join(tmpdir(), "hexshield-node-runtime-rescan-"));
  chmodSync(workdir, 0o700);
  const outputDir = join(workdir, "output");
  const cacheDir = join(workdir, "cache");
  mkdirSync(outputDir, { recursive: true, mode: 0o700 });
  mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  const imageTar = join(workdir, "node-runtime.tar");
  const commands = [];
  let summary;

  try {
    commands.push(run("docker", ["build", "-t", TARGET_IMAGE, "-f", TARGET_DOCKERFILE, "."]));
    if (last(commands).status !== 0) {
      throw new Error("node_runtime_image_build_failed");
    }

    const inspect = run("docker", ["image", "inspect", TARGET_IMAGE, "--format", "{{.Id}}"]);
    commands.push(inspect);
    if (inspect.status !== 0) {
      throw new Error("node_runtime_image_inspect_failed");
    }
    const imageId = inspect.stdout.trim();

    commands.push(run("docker", ["save", "--output", imageTar, TARGET_IMAGE]));
    if (last(commands).status !== 0 || !existsSync(imageTar)) {
      throw new Error("node_runtime_image_save_failed");
    }
    const imageArchiveSha256 = sha256File(imageTar);

    const syftRaw = runScanner({
      scanner: "syft",
      image: SYFT_IMAGE,
      args: ["docker-archive:/scan/image.tar", "--output", "cyclonedx-json"],
      imageTar,
      outputPath: join(outputDir, "syft.raw.json"),
      networkNone: true,
      cacheDir,
      env: {
        SYFT_CHECK_FOR_APP_UPDATE: "false",
        XDG_CACHE_HOME: "/cache/syft",
      },
    });
    commands.push(syftRaw.command);
    const syft = summarizeSyftSbom(readJson(syftRaw.outputPath));
    rmSync(syftRaw.outputPath, { force: true });

    const trivyRaw = runScanner({
      scanner: "trivy",
      image: TRIVY_IMAGE,
      args: [
        "image",
        "--input",
        "/scan/image.tar",
        "--cache-dir",
        "/cache/trivy",
        "--disable-telemetry",
        "--skip-version-check",
        "--scanners",
        "vuln,secret",
        "--format",
        "json",
      ],
      imageTar,
      outputPath: join(outputDir, "trivy.raw.json"),
      cacheDir,
    });
    commands.push(trivyRaw.command);
    const trivy = summarizeTrivyResult(readJson(trivyRaw.outputPath));
    rmSync(trivyRaw.outputPath, { force: true });

    const grypeRaw = runScanner({
      scanner: "grype",
      image: GRYPE_IMAGE,
      args: ["docker-archive:/scan/image.tar", "--output", "json"],
      imageTar,
      outputPath: join(outputDir, "grype.raw.json"),
      cacheDir,
      env: {
        GRYPE_DB_AUTO_UPDATE: "true",
        GRYPE_CHECK_FOR_APP_UPDATE: "false",
        GRYPE_DB_CACHE_DIR: "/cache/grype",
      },
    });
    commands.push(grypeRaw.command);
    const grype = summarizeGrypeResult(readJson(grypeRaw.outputPath));
    rmSync(grypeRaw.outputPath, { force: true });

    summary = analyzeRescan({
      targetImage: TARGET_IMAGE,
      imageId,
      syft: { ...syft, image_archive_sha256: imageArchiveSha256 },
      trivy,
      grype,
      commands: commands.map(safeCommandSummary),
    });
  } catch (error) {
    summary = {
      schema_version: 1,
      classification: "NODE_RUNTIME_IMAGE_RESCAN_FAILED",
      ok: false,
      finding_id: "HS-SEC-0029",
      target_image: TARGET_IMAGE,
      error_code: error.message,
      commands: commands.map(safeCommandSummary),
      retention: {
        raw_scanner_output_retained: false,
        image_archive_retained: false,
        temporary_workspace_cleanup_required: false,
      },
      contains_live_hexdns_evidence: false,
      contains_human_qa_signoff: false,
      production_gate_eligible: false,
    };
  } finally {
    rmSync(workdir, { recursive: true, force: true });
  }

  summary.retention.temporary_workspace_cleanup_result = `PASS: removed owner-only scanner workspace ${basename(workdir)}`;
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  process.exitCode = summary.ok ? 0 : 1;
}

function runScanner({ scanner, image, args, imageTar, outputPath, cacheDir, networkNone = false, env = {} }) {
  const dockerArgs = [
    "run",
    "--rm",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--memory",
    "3g",
    "--cpus",
    "2",
    "--pids-limit",
    "512",
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,noexec,size=1g",
    "--mount",
    `type=bind,src=${imageTar},dst=/scan/image.tar,readonly`,
  ];
  if (networkNone) {
    dockerArgs.push("--network", "none");
  }
  if (cacheDir) {
    dockerArgs.push("--mount", `type=bind,src=${cacheDir},dst=/cache`);
  }
  for (const [key, value] of Object.entries(env)) {
    dockerArgs.push("--env", `${key}=${value}`);
  }
  dockerArgs.push(image, ...args);
  const result = run("docker", dockerArgs, { timeout: 900000, maxBuffer: 100 * 1024 * 1024 });
  writeFileSync(outputPath, result.stdout);
  if (result.status !== 0) {
    rmSync(outputPath, { force: true });
    throw new Error(`${scanner}_scan_failed`);
  }
  return { command: result, outputPath };
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    timeout: options.timeout ?? 300000,
    maxBuffer: options.maxBuffer ?? 20 * 1024 * 1024,
    env: {
      ...process.env,
      DOCKER_CLI_HINTS: "false",
    },
  });
  return {
    command: [command, ...args].map(redactArg).join(" "),
    status: result.status,
    signal: result.signal,
    error_code: result.error?.code,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function safeCommandSummary(command) {
  return {
    command: redactTempPaths(command.command),
    status: command.status,
    signal: command.signal ?? undefined,
    error_code: command.error_code ?? undefined,
    stderr_tail: safeTail(command.stderr),
  };
}

function redactArg(arg) {
  return String(arg).replace(/(token|password|secret|authorization)=([^ ]+)/gi, "$1=REDACTED");
}

function safeTail(text) {
  const value = redactTempPaths(String(text ?? "")).replace(/(token|password|secret|authorization)[^\s]*/gi, "REDACTED");
  return value.split(/\r?\n/).filter(Boolean).slice(-5);
}

function redactTempPaths(text) {
  return String(text ?? "").replace(
    /(?:\/[^/\s]+)+\/hexshield-node-runtime-rescan-[^/\s]+/g,
    "$HEXSHIELD_NODE_RUNTIME_RESCAN_WORKDIR",
  );
}

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function last(values) {
  return values[values.length - 1];
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main();
}
