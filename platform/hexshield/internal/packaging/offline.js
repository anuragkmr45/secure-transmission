import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";

import { REDACTED, redactObject, redactSensitive } from "../logging/redaction.js";
import { buildOfflineBundleMetrics, renderPrometheusText } from "../observability/metrics.js";
import { version } from "../version/version.js";
import { BRAND } from "../brand/identity.js";

export const OFFLINE_BUNDLE_MODE = "offline-airgap-bundle";
export const OFFLINE_MANIFEST_FILE = BRAND.offlineManifestFile;
export const OFFLINE_CHECKSUMS_FILE = "SHA256SUMS";
export const OFFLINE_SBOM_FILE = BRAND.offlineSbomFile;
export const OFFLINE_README_FILE = "README.OFFLINE.md";
export const OFFLINE_METRICS_FILE = "observability/offline-bundle.prom";

const MANIFEST_SCHEMA_VERSION = 1;
const DEFAULT_BUNDLE_NAME = BRAND.offlineBundleName;
const DEFAULT_CREATED_AT = "1970-01-01T00:00:00.000Z";
const DEFAULT_ALLOWED_ENVELOPE_FILES = Object.freeze([
  OFFLINE_MANIFEST_FILE,
  "release-attestation.hexshield.json",
]);
const TEXT_EXTENSIONS = new Set([
  ".cjs",
  ".css",
  ".dot",
  ".html",
  ".js",
  ".json",
  ".md",
  ".mjs",
  ".sh",
  ".txt",
  ".yaml",
  ".yml",
]);

const DEFAULT_INCLUDE_PATHS = Object.freeze([
  "AGENTS.md",
  "docs/codex/CODEX_START_HERE.md",
  "IMPLEMENTATION_STATUS.md",
  "Makefile",
  "README.md",
  "docs/testing/HEXSHIELD_TEST_STRATEGY.md",
  "WORK_QUEUE.md",
  "cmd",
  "deploy",
  "docs",
  "examples",
  "internal",
  "kubernetes",
  "package-lock.json",
  "package.json",
  "packaging",
  "schemas",
  "scripts",
  "sdk",
  "test",
  "trackers",
]);

export class OfflinePackagingError extends Error {
  constructor({ code = "offline_packaging_error", message = "offline packaging failed", details = {} } = {}) {
    super(redactSensitive(message));
    this.name = "OfflinePackagingError";
    this.code = code;
    this.details = redactObject(details);
  }

  toJSON() {
    return redactObject({
      name: this.name,
      code: this.code,
      message: this.message,
      details: this.details,
    });
  }
}

export function createOfflineBundle(input = {}) {
  const context = normalizeCreateContext(input);
  rmSync(context.bundleDir, { force: true, recursive: true });
  mkdirSync(context.bundleDir, { recursive: true });

  const sourceFiles = collectBundleSourceFiles(context.sourceRoot, context.includePaths);
  const artifactRecords = [];

  for (const file of sourceFiles) {
    const destination = resolveInside(context.bundleDir, file.relativePath);
    mkdirSync(dirname(destination), { recursive: true });
    copyFileSync(file.absolutePath, destination);
    chmodSync(destination, file.mode);
    artifactRecords.push(hashBundleFile(context.bundleDir, file.relativePath, "source"));
  }

  writeFileSync(resolveInside(context.bundleDir, OFFLINE_README_FILE), renderOfflineReadme(context), "utf8");
  artifactRecords.push(hashBundleFile(context.bundleDir, OFFLINE_README_FILE, "generated-doc"));

  const sbom = buildSbom(context, artifactRecords);
  writeJsonFile(resolveInside(context.bundleDir, OFFLINE_SBOM_FILE), sbom);
  artifactRecords.push(hashBundleFile(context.bundleDir, OFFLINE_SBOM_FILE, "sbom"));

  const metricsText = renderOfflineBundleMetrics({
    bundleName: context.bundleName,
    artifactCount: artifactRecords.length,
    totalBytes: sumBytes(artifactRecords),
  });
  writeTextFile(resolveInside(context.bundleDir, OFFLINE_METRICS_FILE), metricsText);
  artifactRecords.push(hashBundleFile(context.bundleDir, OFFLINE_METRICS_FILE, "observability"));

  const checksumsText = renderChecksums(artifactRecords);
  writeFileSync(resolveInside(context.bundleDir, OFFLINE_CHECKSUMS_FILE), checksumsText, "utf8");
  const checksumsRecord = hashBundleFile(context.bundleDir, OFFLINE_CHECKSUMS_FILE, "checksums");
  const finalArtifacts = [...artifactRecords, checksumsRecord];

  const manifest = buildManifest(context, finalArtifacts, checksumsRecord, sbom);
  writeJsonFile(resolveInside(context.bundleDir, OFFLINE_MANIFEST_FILE), manifest);

  return redactObject({
    ok: true,
    mode: OFFLINE_BUNDLE_MODE,
    action: "create",
    bundleDir: context.bundleDir,
    manifestPath: resolveInside(context.bundleDir, OFFLINE_MANIFEST_FILE),
    checksumsPath: resolveInside(context.bundleDir, OFFLINE_CHECKSUMS_FILE),
    sbomPath: resolveInside(context.bundleDir, OFFLINE_SBOM_FILE),
    metricsPath: resolveInside(context.bundleDir, OFFLINE_METRICS_FILE),
    summary: summarizeManifest(manifest),
    security: manifest.security,
    observability: manifest.observability,
  });
}

export function verifyOfflineBundle(input = {}) {
  const context = normalizeVerifyContext(input);
  const manifestPath = resolveInside(context.bundleDir, OFFLINE_MANIFEST_FILE);
  const manifest = readJsonFile(manifestPath, "offline bundle manifest");
  const issues = validateManifestShape(manifest);
  const artifactIssues = [];

  if (issues.length === 0) {
    artifactIssues.push(...verifyBundleMembership(context.bundleDir, manifest));

    for (const artifact of manifest.artifacts) {
      const issue = verifyArtifact(context.bundleDir, artifact);
      if (issue) {
        artifactIssues.push(issue);
      }
    }

    artifactIssues.push(...verifyChecksumsFile(context.bundleDir, manifest));
  }

  const allIssues = [...issues, ...artifactIssues];
  const ok = allIssues.length === 0;
  const metricsText = renderOfflineBundleMetrics({
    bundleName: manifest.bundle?.name ?? DEFAULT_BUNDLE_NAME,
    artifactCount: Array.isArray(manifest.artifacts) ? manifest.artifacts.length : 0,
    totalBytes: Array.isArray(manifest.artifacts) ? sumBytes(manifest.artifacts) : 0,
    verificationOk: ok,
  });

  return redactObject({
    ok,
    mode: OFFLINE_BUNDLE_MODE,
    action: "verify",
    bundleDir: context.bundleDir,
    manifestPath,
    checkedAt: context.checkedAt,
    filesChecked: Array.isArray(manifest.artifacts) ? manifest.artifacts.length : 0,
    issues: allIssues,
    security: {
      externalNetworkAccessed: false,
      externalNetworkRequired: false,
      rawSecretsPrinted: false,
      rawDns01ValuesPrinted: false,
      privateKeysPrinted: false,
    },
    observability: {
      format: "prometheus-text-0.0.4",
      metricsText,
    },
    summary: summarizeManifest(manifest),
  });
}

export function readOfflineBundleMetrics(input = {}) {
  const verification = verifyOfflineBundle(input);
  return {
    ok: verification.ok,
    mode: OFFLINE_BUNDLE_MODE,
    action: "metrics",
    format: "prometheus-text-0.0.4",
    metricsText: verification.observability.metricsText,
    issues: verification.issues,
  };
}

export function collectBundleSourceFiles(sourceRoot, includePaths = DEFAULT_INCLUDE_PATHS) {
  const root = resolve(sourceRoot);
  const files = [];

  for (const includePath of includePaths) {
    const relativePath = normalizeBundlePath(includePath);
    const absolutePath = resolveInside(root, relativePath);
    let stats;
    try {
      stats = statSync(absolutePath);
    } catch {
      continue;
    }

    if (stats.isDirectory()) {
      files.push(...collectDirectoryFiles(root, absolutePath));
    } else if (stats.isFile()) {
      files.push({
        absolutePath,
        relativePath,
        mode: stats.mode & 0o777,
      });
    }
  }

  return dedupeAndSortFiles(files);
}

export function renderOfflineBundleMetrics(input = {}) {
  return renderPrometheusText(buildOfflineBundleMetrics(input));
}

function normalizeCreateContext(input) {
  const sourceRoot = resolve(input.sourceRoot ?? process.cwd());
  const bundleDir = resolve(requiredString(input.bundleDir, "bundle-dir"));

  if (bundleDir === sourceRoot) {
    throw new OfflinePackagingError({
      code: "offline_bundle_dir_invalid",
      message: "offline bundle directory must not be the repository root",
    });
  }

  return {
    sourceRoot,
    bundleDir,
    includePaths: Array.isArray(input.includePaths) && input.includePaths.length > 0
      ? input.includePaths
      : DEFAULT_INCLUDE_PATHS,
    bundleName: normalizeName(input.bundleName ?? DEFAULT_BUNDLE_NAME, "bundle-name"),
    createdAt: normalizeDate(input.createdAt ?? input.now ?? new Date()).toISOString(),
  };
}

function normalizeVerifyContext(input) {
  return {
    bundleDir: resolve(requiredString(input.bundleDir, "bundle-dir")),
    checkedAt: normalizeDate(input.checkedAt ?? input.now ?? new Date()).toISOString(),
  };
}

function collectDirectoryFiles(root, directory) {
  const files = [];
  const entries = readdirSync(directory, { withFileTypes: true })
    .filter((entry) => !entry.name.startsWith("."))
    .sort((left, right) => left.name.localeCompare(right.name));

  for (const entry of entries) {
    const absolutePath = join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectDirectoryFiles(root, absolutePath));
    } else if (entry.isFile()) {
      const relativePath = normalizeBundlePath(relative(root, absolutePath));
      files.push({
        absolutePath,
        relativePath,
        mode: statSync(absolutePath).mode & 0o777,
      });
    }
  }

  return files;
}

function dedupeAndSortFiles(files) {
  const byPath = new Map();
  for (const file of files) {
    byPath.set(file.relativePath, file);
  }

  return [...byPath.values()].sort((left, right) => left.relativePath.localeCompare(right.relativePath));
}

function buildManifest(context, artifacts, checksumsRecord, sbom) {
  return {
    schemaVersion: MANIFEST_SCHEMA_VERSION,
    mode: OFFLINE_BUNDLE_MODE,
    generatedAt: context.createdAt,
    product: {
      name: BRAND.packageName,
      version,
      runtime: "node >=20",
    },
    bundle: {
      name: context.bundleName,
      installEntryPoint: BRAND.commandPath,
      verificationCommand: `node ${BRAND.commandPath} package verify --bundle-dir <bundle-dir> --json`,
      externalNetworkRequired: false,
      qaStatus: "QA_PENDING",
    },
    artifacts,
    checksums: {
      algorithm: "sha256",
      path: OFFLINE_CHECKSUMS_FILE,
      sha256: checksumsRecord.sha256,
    },
    sbom: {
      format: BRAND.minimalSbomFormat,
      path: OFFLINE_SBOM_FILE,
      componentCount: sbom.components.length,
      externalDependencies: sbom.externalDependencies,
    },
    observability: {
      metricsPath: OFFLINE_METRICS_FILE,
      format: "prometheus-text-0.0.4",
      metrics: [
        `${BRAND.metricPrefix}_offline_bundle_artifacts_total`,
        `${BRAND.metricPrefix}_offline_bundle_bytes_total`,
        `${BRAND.metricPrefix}_offline_bundle_external_network_required`,
        `${BRAND.metricPrefix}_offline_bundle_verify_ok`,
      ],
      logsRedacted: true,
    },
    security: {
      noExternalCallsInOfflinePath: true,
      productionTrafficRequiresHttpsOrMtls: true,
      rawDns01ValuesIncluded: false,
      rawDns01ValuesPrinted: false,
      privateKeysPrinted: false,
      directPowerDnsAccess: false,
      directHexDnsPostgresAccess: false,
      zoneFileWrites: false,
      broadDnsAdminPermissionsRequired: false,
      secretEvidence: REDACTED,
    },
    runbooks: [
      "docs/runbooks/OFFLINE_AIRGAP_PACKAGING.md",
      "docs/runbooks/CERTIFICATE_MATERIAL_AND_ROTATION.md",
    ],
  };
}

function buildSbom(context, artifacts) {
  const packageJsonPath = resolveInside(context.sourceRoot, "package.json");
  const packageJson = readJsonFile(packageJsonPath, "package metadata");
  const dependencies = {
    ...packageJson.dependencies,
    ...packageJson.optionalDependencies,
  };

  return {
    bomFormat: `${BRAND.productName} minimal SBOM`,
    specVersion: "1.0",
    generatedAt: context.createdAt,
    externalNetworkRequired: false,
    components: [
      {
        type: "application",
        name: packageJson.name ?? BRAND.packageName,
        version: packageJson.version ?? version,
        purl: `pkg:npm/${packageJson.name ?? BRAND.packageName}@${packageJson.version ?? version}`,
        fileCount: artifacts.length,
      },
      ...Object.entries(dependencies).map(([name, dependencyVersion]) => ({
        type: "library",
        name,
        version: String(dependencyVersion),
        scope: "runtime",
      })),
    ],
    externalDependencies: Object.keys(dependencies).sort(),
    files: artifacts.map((artifact) => ({
      path: artifact.path,
      sha256: artifact.sha256,
      bytes: artifact.bytes,
    })),
  };
}

function renderOfflineReadme(context) {
  return [
    `# ${BRAND.productName} Offline Bundle`,
    "",
    `Bundle: ${context.bundleName}`,
    `Generated: ${context.createdAt}`,
    "",
    `This bundle is intended for on-prem and air-gapped ${BRAND.productName} installation review.`,
    "It contains the CLI bootstrap, schemas, renderers, Kubernetes templates, docs, tests,",
    "tracker evidence, checksums, a minimal SBOM, and Prometheus text metrics.",
    "",
    "## Verify Before Install",
    "",
    "```bash",
    `node ${BRAND.commandPath} package verify --bundle-dir . --json`,
    "```",
    "",
    "Verification reads only local bundle files, checks SHA-256 values, and does not require",
    "public internet, public DNS, public CAs, direct PowerDNS access, direct HexDNS",
    "PostgreSQL access, or zone-file writes.",
    "",
    "## Install Boundary",
    "",
    "Use this bundle as an installable artifact source after local verification passes.",
    "Keep live certificate material, private keys, HexDNS credentials, and step-ca",
    "operator material outside the release bundle.",
    "",
  ].join("\n");
}

function validateManifestShape(manifest) {
  const issues = [];
  if (!manifest || typeof manifest !== "object") {
    return [{
      code: "offline_manifest_invalid",
      message: "manifest must be a JSON object",
    }];
  }

  if (manifest.schemaVersion !== MANIFEST_SCHEMA_VERSION) {
    issues.push({
      code: "offline_manifest_schema_version_unsupported",
      message: "offline bundle manifest schema version is unsupported",
      expected: MANIFEST_SCHEMA_VERSION,
      actual: manifest.schemaVersion,
    });
  }

  if (manifest.mode !== OFFLINE_BUNDLE_MODE) {
    issues.push({
      code: "offline_manifest_mode_invalid",
      message: "offline bundle manifest mode is invalid",
    });
  }

  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length === 0) {
    issues.push({
      code: "offline_manifest_artifacts_missing",
      message: "offline bundle manifest must list artifacts",
    });
  } else {
    const seenPaths = new Set();
    for (const [index, artifact] of manifest.artifacts.entries()) {
      if (!artifact || typeof artifact !== "object") {
        issues.push({
          code: "offline_manifest_artifact_invalid",
          message: "offline bundle manifest artifact entry must be an object",
          index,
        });
        continue;
      }

      let artifactPath;
      try {
        artifactPath = normalizeBundlePath(artifact.path);
      } catch (error) {
        issues.push({
          code: "offline_manifest_artifact_path_invalid",
          message: error.message,
          index,
        });
        continue;
      }

      if (seenPaths.has(artifactPath)) {
        issues.push({
          code: "offline_manifest_artifact_duplicate",
          message: "offline bundle manifest must not list duplicate artifact paths",
          path: artifactPath,
        });
      }
      seenPaths.add(artifactPath);

      if (typeof artifact.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(artifact.sha256)) {
        issues.push({
          code: "offline_manifest_artifact_hash_invalid",
          message: "offline bundle manifest artifact must include a SHA-256 hash",
          path: artifactPath,
        });
      }

      if (!Number.isSafeInteger(artifact.bytes) || artifact.bytes < 0) {
        issues.push({
          code: "offline_manifest_artifact_size_invalid",
          message: "offline bundle manifest artifact must include a safe byte count",
          path: artifactPath,
        });
      }
    }
  }

  if (manifest.bundle?.externalNetworkRequired !== false) {
    issues.push({
      code: "offline_manifest_network_flag_invalid",
      message: "offline bundle manifest must not require external network access",
    });
  }

  if (manifest.security?.noExternalCallsInOfflinePath !== true) {
    issues.push({
      code: "offline_manifest_security_flag_invalid",
      message: "offline bundle manifest must declare no external calls in offline path",
    });
  }

  return issues;
}

function verifyBundleMembership(bundleDir, manifest) {
  const issues = [];
  const allowedPaths = new Set([
    ...DEFAULT_ALLOWED_ENVELOPE_FILES,
    ...manifest.artifacts.map((artifact) => normalizeBundlePath(artifact.path)),
  ]);
  const members = collectBundleMembers(bundleDir, bundleDir);

  for (const member of members) {
    if (member.type === "symlink") {
      issues.push({
        code: "offline_bundle_symlink_rejected",
        message: "offline bundle must not contain symlinks",
        path: member.path,
      });
      continue;
    }

    if (member.type !== "file") {
      issues.push({
        code: "offline_bundle_member_type_invalid",
        message: "offline bundle member must be a regular file",
        path: member.path,
      });
      continue;
    }

    if (!allowedPaths.has(member.path)) {
      issues.push({
        code: "offline_bundle_unmanifested_member",
        message: "offline bundle contains a file that is not bound by the manifest",
        path: member.path,
      });
    }
  }

  return issues;
}

function collectBundleMembers(root, directory) {
  const members = [];
  const entries = readdirSync(directory, { withFileTypes: true })
    .sort((left, right) => left.name.localeCompare(right.name));

  for (const entry of entries) {
    const absolutePath = join(directory, entry.name);
    const memberPath = normalizeBundlePath(relative(root, absolutePath));
    if (entry.isDirectory()) {
      members.push(...collectBundleMembers(root, absolutePath));
    } else if (entry.isSymbolicLink()) {
      members.push({ path: memberPath, type: "symlink" });
    } else if (entry.isFile()) {
      members.push({ path: memberPath, type: "file" });
    } else {
      members.push({ path: memberPath, type: "unsupported" });
    }
  }

  return members;
}

function verifyArtifact(bundleDir, artifact) {
  if (!artifact || typeof artifact !== "object") {
    return {
      code: "offline_artifact_invalid",
      message: "artifact entry must be an object",
    };
  }

  let artifactPath;
  try {
    artifactPath = normalizeBundlePath(artifact.path);
  } catch (error) {
    return {
      code: "offline_artifact_path_invalid",
      message: error.message,
    };
  }

  const absolutePath = resolveInside(bundleDir, artifactPath);
  let linkStats;
  try {
    linkStats = lstatSync(absolutePath);
  } catch {
    return {
      code: "offline_artifact_missing",
      message: "offline bundle artifact is missing",
      path: artifactPath,
    };
  }

  if (linkStats.isSymbolicLink()) {
    return {
      code: "offline_artifact_symlink_rejected",
      message: "offline bundle artifact must not be a symlink",
      path: artifactPath,
    };
  }

  const stats = statSync(absolutePath);
  if (!stats.isFile()) {
    return {
      code: "offline_artifact_not_file",
      message: "offline bundle artifact must be a file",
      path: artifactPath,
    };
  }

  const sha256 = sha256File(absolutePath);
  if (sha256 !== artifact.sha256 || stats.size !== artifact.bytes) {
    return {
      code: "offline_artifact_checksum_mismatch",
      message: "offline bundle artifact checksum or size does not match manifest",
      path: artifactPath,
      expectedSha256: artifact.sha256,
      actualSha256: sha256,
      expectedBytes: artifact.bytes,
      actualBytes: stats.size,
    };
  }

  return null;
}

function verifyChecksumsFile(bundleDir, manifest) {
  const issues = [];
  const checksumsPath = manifest.checksums?.path ?? OFFLINE_CHECKSUMS_FILE;
  const absolutePath = resolveInside(bundleDir, normalizeBundlePath(checksumsPath));
  let text;
  try {
    text = readFileSync(absolutePath, "utf8");
  } catch {
    return [{
      code: "offline_checksums_missing",
      message: "offline bundle checksum file is missing",
      path: checksumsPath,
    }];
  }

  const byPath = new Map(
    manifest.artifacts
      .filter((artifact) => artifact.path !== checksumsPath)
      .map((artifact) => [artifact.path, artifact.sha256]),
  );
  const lines = text.trim().split(/\r?\n/).filter(Boolean);

  for (const line of lines) {
    const match = line.match(/^([a-f0-9]{64})  (.+)$/);
    if (!match) {
      issues.push({
        code: "offline_checksums_line_invalid",
        message: "offline bundle checksum line is invalid",
      });
      continue;
    }

    const [, sha256, artifactPath] = match;
    if (byPath.get(artifactPath) !== sha256) {
      issues.push({
        code: "offline_checksums_line_mismatch",
        message: "offline bundle checksum file does not match manifest",
        path: artifactPath,
      });
    }

    byPath.delete(artifactPath);
  }

  for (const artifactPath of byPath.keys()) {
    issues.push({
      code: "offline_checksums_artifact_missing",
      message: "offline bundle checksum file does not include manifest artifact",
      path: artifactPath,
    });
  }

  return issues;
}

function hashBundleFile(bundleDir, relativePath, kind) {
  const path = normalizeBundlePath(relativePath);
  const absolutePath = resolveInside(bundleDir, path);
  const stats = statSync(absolutePath);

  return {
    path,
    kind,
    bytes: stats.size,
    sha256: sha256File(absolutePath),
    mediaType: detectMediaType(path),
  };
}

function sha256File(filePath) {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

function renderChecksums(artifacts) {
  return `${artifacts.map((artifact) => `${artifact.sha256}  ${artifact.path}`).join("\n")}\n`;
}

function summarizeManifest(manifest) {
  const artifacts = Array.isArray(manifest.artifacts) ? manifest.artifacts : [];
  return {
    product: manifest.product,
    bundle: manifest.bundle,
    artifactCount: artifacts.length,
    totalBytes: sumBytes(artifacts),
    checksums: manifest.checksums,
    sbom: manifest.sbom,
  };
}

function sumBytes(artifacts) {
  return artifacts.reduce((sum, artifact) => sum + Number(artifact.bytes ?? 0), 0);
}

function detectMediaType(path) {
  const extension = path.includes(".") ? path.slice(path.lastIndexOf(".")).toLowerCase() : "";
  if (extension === ".json") {
    return "application/json";
  }

  if (extension === ".yaml" || extension === ".yml") {
    return "application/yaml";
  }

  if (TEXT_EXTENSIONS.has(extension) || path === "Makefile") {
    return "text/plain";
  }

  return "application/octet-stream";
}

function writeJsonFile(filePath, data) {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, `${JSON.stringify(redactObject(data), null, 2)}\n`, "utf8");
}

function writeTextFile(filePath, data) {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, data, "utf8");
}

function readJsonFile(filePath, label) {
  try {
    return JSON.parse(readFileSync(filePath, "utf8"));
  } catch (error) {
    throw new OfflinePackagingError({
      code: "offline_json_read_failed",
      message: `could not read ${label}`,
      details: {
        file: filePath,
        error: error.message,
      },
    });
  }
}

function requiredString(input, name) {
  const output = String(input ?? "").trim();
  if (!output) {
    throw new OfflinePackagingError({
      code: "offline_option_required",
      message: `${name} is required`,
      details: { option: name },
    });
  }

  return output;
}

function normalizeName(input, name) {
  const output = requiredString(input, name);
  if (!/^[a-zA-Z0-9._-]+$/.test(output)) {
    throw new OfflinePackagingError({
      code: "offline_name_invalid",
      message: `${name} must contain only letters, numbers, dot, underscore, or dash`,
      details: { name },
    });
  }

  return output;
}

function normalizeDate(input) {
  const parsed = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(parsed.getTime())) {
    throw new OfflinePackagingError({
      code: "offline_date_invalid",
      message: "offline bundle timestamp is invalid",
    });
  }

  return parsed;
}

function normalizeBundlePath(input) {
  const value = String(input ?? "").replace(/\\/g, "/").trim();
  if (!value || value.startsWith("/") || value.includes("\0")) {
    throw new OfflinePackagingError({
      code: "offline_path_invalid",
      message: "offline bundle paths must be relative",
    });
  }

  const parts = value.split("/").filter(Boolean);
  if (parts.includes("..")) {
    throw new OfflinePackagingError({
      code: "offline_path_traversal",
      message: "offline bundle paths must not traverse outside the bundle",
    });
  }

  return parts.join("/");
}

function resolveInside(root, relativePath) {
  const normalizedRoot = resolve(root);
  const normalizedPath = normalizeBundlePath(relativePath);
  const absolutePath = resolve(normalizedRoot, normalizedPath.split("/").join(sep));
  const relativePathFromRoot = relative(normalizedRoot, absolutePath);
  if (relativePathFromRoot.startsWith("..") || relativePathFromRoot === "") {
    throw new OfflinePackagingError({
      code: "offline_path_outside_root",
      message: "offline bundle path resolved outside the expected root",
    });
  }

  return absolutePath;
}
