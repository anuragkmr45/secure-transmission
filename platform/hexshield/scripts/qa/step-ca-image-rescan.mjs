#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

export const TARGET_IMAGE = "hexshield/step-ca:0.30.2-go1.26.2-s17c";
export const TARGET_DOCKERFILE = "deploy/docker/step-ca.Dockerfile";
export const GO_INSPECTOR_IMAGE =
  "golang:1.26.2-alpine@sha256:f85330846cde1e57ca9ec309382da3b8e6ae3ab943d2739500e08c86393a21b1";
export const TRIVY_IMAGE =
  "aquasec/trivy@sha256:7cced7cae583819fc7806d4cbc0dbbc7cad18b99f7d3e235192e6da8c091045c";
export const GRYPE_IMAGE =
  "anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db";
export const SYFT_IMAGE =
  "anchore/syft@sha256:1288ea4c8b38767b4e620c1e312c8cb26b6e887a99b4f07ab6cd19fc6f225026";

const ADVISORY_IDS = Object.freeze(["GO-2026-4870", "CVE-2026-32283"]);
const EXPECTED_BINARIES = Object.freeze({
  "step-ca": {
    go_version: "go1.26.2",
    module_path: "github.com/smallstep/certificates",
    module_version: "v0.30.2",
  },
  step: {
    go_version: "go1.26.2",
    module_path: "github.com/smallstep/cli",
    module_version: "v0.30.2",
  },
});

export function summarizeSyftSbom(sbom) {
  const components = Array.isArray(sbom?.components) ? sbom.components : [];
  const componentNames = components.map((component) => String(component?.name ?? "")).filter(Boolean);
  const stepComponents = componentNames
    .filter((name) => /(?:^|\/)(?:step-ca|certificates|step|cli)$/i.test(name))
    .sort();
  return {
    format: String(sbom?.bomFormat ?? "UNKNOWN"),
    spec_version: String(sbom?.specVersion ?? "UNKNOWN"),
    components: components.length,
    dependencies: Array.isArray(sbom?.dependencies) ? sbom.dependencies.length : 0,
    step_components: stepComponents,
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

export function analyzeRescan({ targetImage, imageId, binaryMetadata, syft, trivy, grype, commands = [] }) {
  const scannerExecuted = commands.every((command) => command.status === 0);
  const binariesOk = Object.values(binaryMetadata).every((metadata) => metadata.ok === true);
  const advisoryMatches = [...trivy.advisory_matches.ids, ...grype.advisory_matches.ids].sort();
  const ok = scannerExecuted && binariesOk && advisoryMatches.length === 0;

  return {
    schema_version: 1,
    classification: ok ? "STEP_CA_IMAGE_RESCAN_PASSED" : "STEP_CA_IMAGE_RESCAN_FAILED",
    ok,
    finding_id: "HS-SEC-0026",
    target_image: targetImage,
    image_id: imageId,
    advisory: {
      ids: ADVISORY_IDS,
      result: advisoryMatches.length === 0 ? "NO_KEYUPDATE_ADVISORY_REMATCH" : "KEYUPDATE_ADVISORY_STILL_MATCHED",
      matched_ids: [...new Set(advisoryMatches)],
      scope: "HS-SEC-0026 Go TLS 1.3 multiple-KeyUpdate advisory rematch only; unrelated base-image matches remain separate advisory debt.",
    },
    binary_metadata: binaryMetadata,
    scanners: {
      syft,
      trivy,
      grype,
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
  const advisoryRows = rows.filter(isAdvisoryMatch);
  return {
    total: rows.length,
    critical: rows.filter((row) => row.severity === "CRITICAL").length,
    high: rows.filter((row) => row.severity === "HIGH").length,
    secret_candidates: secretCount,
    advisory_matches: {
      total: advisoryRows.length,
      critical: advisoryRows.filter((row) => row.severity === "CRITICAL").length,
      high: advisoryRows.filter((row) => row.severity === "HIGH").length,
      ids: [...new Set(advisoryRows.map((row) => row.id).filter(Boolean))].sort(),
      packages: [...new Set(advisoryRows.map((row) => row.package).filter(Boolean))].sort(),
    },
  };
}

function isAdvisoryMatch(row) {
  const haystack = [row.id, row.package, row.target, row.path].join(" ");
  return ADVISORY_IDS.some((id) => haystack.includes(id));
}

function main() {
  const workdir = mkdtempSync(join(tmpdir(), "hexshield-step-ca-rescan-"));
  chmodSync(workdir, 0o700);
  const outputDir = join(workdir, "output");
  const cacheDir = join(workdir, "cache");
  mkdirSync(outputDir, { recursive: true, mode: 0o700 });
  mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  const binaryDir = join(workdir, "bin");
  mkdirSync(binaryDir, { recursive: true, mode: 0o700 });
  const imageTar = join(workdir, "step-ca.tar");
  const commands = [];
  let summary;

  try {
    commands.push(run("docker", ["build", "-t", TARGET_IMAGE, "-f", TARGET_DOCKERFILE, "."]));
    if (last(commands).status !== 0) {
      throw new Error("step_ca_image_build_failed");
    }

    const inspect = run("docker", ["image", "inspect", TARGET_IMAGE, "--format", "{{.Id}}"]);
    commands.push(inspect);
    if (inspect.status !== 0) {
      throw new Error("step_ca_image_inspect_failed");
    }
    const imageId = inspect.stdout.trim();

    const binaryMetadata = inspectImageBinaries(binaryDir, commands);

    commands.push(run("docker", ["save", "--output", imageTar, TARGET_IMAGE]));
    if (last(commands).status !== 0 || !existsSync(imageTar)) {
      throw new Error("step_ca_image_save_failed");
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
      binaryMetadata,
      syft: { ...syft, image_archive_sha256: imageArchiveSha256 },
      trivy,
      grype,
      commands: commands.map(safeCommandSummary),
    });
  } catch (error) {
    summary = {
      schema_version: 1,
      classification: "STEP_CA_IMAGE_RESCAN_FAILED",
      ok: false,
      finding_id: "HS-SEC-0026",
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

function inspectImageBinaries(binaryDir, commands) {
  const containerName = `hexshield-step-ca-rescan-${process.pid}`;
  let containerCreated = false;
  try {
    const create = run("docker", ["create", "--name", containerName, TARGET_IMAGE]);
    commands.push(create);
    if (create.status !== 0) {
      throw new Error("step_ca_rescan_container_create_failed");
    }
    containerCreated = true;

    for (const binary of Object.keys(EXPECTED_BINARIES)) {
      const copy = run("docker", ["cp", `${containerName}:/usr/local/bin/${binary}`, join(binaryDir, binary)]);
      commands.push(copy);
      if (copy.status !== 0) {
        throw new Error(`step_ca_rescan_copy_${binary}_failed`);
      }
    }

    return inspectBinaryMetadata(binaryDir, commands);
  } finally {
    if (containerCreated) {
      commands.push(run("docker", ["rm", "-f", containerName]));
    }
  }
}

function inspectBinaryMetadata(binaryDir, commands) {
  const metadata = {};
  for (const [binary, expected] of Object.entries(EXPECTED_BINARIES)) {
    const result = run("docker", [
      "run",
      "--rm",
      "--read-only",
      "--cap-drop",
      "ALL",
      "--security-opt",
      "no-new-privileges:true",
      "--memory",
      "512m",
      "--cpus",
      "1",
      "--pids-limit",
      "128",
      "--tmpfs",
      "/tmp:rw,nosuid,nodev,noexec,size=64m",
      "--mount",
      `type=bind,src=${binaryDir},dst=/scan,readonly`,
      "--network",
      "none",
      GO_INSPECTOR_IMAGE,
      "sh",
      "-lc",
      `/usr/local/go/bin/go version -m /scan/${binary}`,
    ]);
    commands.push(result);
    const parsed = parseGoVersionMetadata(result.stdout);
    metadata[binary] = {
      ok: result.status === 0 &&
        parsed.go_version === expected.go_version &&
        parsed.module_path === expected.module_path &&
        parsed.module_version === expected.module_version,
      go_version: parsed.go_version,
      module_path: parsed.module_path,
      module_version: parsed.module_version,
      expected_go_version: expected.go_version,
      expected_module_path: expected.module_path,
      expected_module_version: expected.module_version,
      command_status: result.status,
    };
  }
  return metadata;
}

function parseGoVersionMetadata(text) {
  return {
    go_version: text.match(/^[^\n]+:\s+(go\d+\.\d+\.\d+)/m)?.[1] ?? null,
    module_path: text.match(/^\s*mod\s+([^\s]+)\s+([^\s]+)\s+/m)?.[1] ?? null,
    module_version: text.match(/^\s*mod\s+([^\s]+)\s+([^\s]+)\s+/m)?.[2] ?? null,
  };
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
    /(?:\/[^/\s]+)+\/hexshield-step-ca-rescan-[^/\s]+/g,
    "$HEXSHIELD_STEP_CA_RESCAN_WORKDIR",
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
