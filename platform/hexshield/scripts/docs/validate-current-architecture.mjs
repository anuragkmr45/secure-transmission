#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, resolve } from "node:path";

const root = resolve(new URL("../..", import.meta.url).pathname);
const packageJson = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8"));
const currentStatePath = resolve(root, "evidence/execution/CURRENT_STATE.json");
const currentState = existsSync(currentStatePath)
  ? JSON.parse(readFileSync(currentStatePath, "utf8"))
  : null;

const EXCLUDED_PREFIXES = [
  ".git/",
  "docs/history/",
  "docs/requirements/",
  "docs/codex/",
  "node_modules/",
];

const EXCLUDED_FILES = new Set([
  "scripts/docs/validate-current-architecture.mjs",
  "test/current-architecture-docs.test.js",
  "trackers/hexshield_dev_verification_tracker.xlsx",
]);

const TEXT_EXTENSIONS = new Set([
  "",
  ".cjs",
  ".csv",
  ".js",
  ".json",
  ".md",
  ".mjs",
  ".sh",
  ".txt",
  ".yaml",
  ".yml",
]);

const STALE_PRODUCT_PATTERNS = [
  {
    pattern: /\bmainly a CLI\b/i,
    message: "active material must not classify HexShield as mainly a CLI",
  },
  {
    pattern: /\bCLI-only product\b/i,
    message: "active material must not classify HexShield as a CLI-only product",
  },
  {
    pattern: /\bcontrol-plane prototype\b/i,
    message: "active material must not call the current control plane a prototype",
  },
  {
    pattern: /\bstatic renderer is the product\b/i,
    message: "active material must not reduce HexShield to static renderers",
  },
  {
    pattern: /\bdoes not run Envoy\b/i,
    message: "active material must not say the current Docker path does not run Envoy",
  },
  {
    pattern: /\bdry-run-only HexShield\b/i,
    message: "active material must not call current HexShield dry-run-only",
  },
  {
    pattern: /\bV2 rewrite\b/i,
    message: "active material must not describe a V2 rewrite",
  },
  {
    pattern: /\bfuture control plane\b/i,
    message: "active material must not describe the implemented control plane as future",
  },
  {
    pattern: /Current product classification:\s*dependency-free Node\.js CLI\/toolkit/i,
    message: "current product classification must be Docker-first control plane plus CLI admin/diagnostic surface",
  },
  {
    pattern: /\bdependency-free Node\.js CLI\/toolkit\b/i,
    message: "active current-product text must not use the old CLI/toolkit-only classification",
  },
  {
    pattern: /\bimplementation\s+(?:mostly\s+)?NOT_FOUND\b/i,
    message: "active ADR/status text must not mark already implemented V1 control-plane decisions as NOT_FOUND",
  },
];

const RETIRED_DNS_NAME = ["Aegis", "DNS"].join("");

function trackedFiles() {
  return execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], {
    cwd: root,
    encoding: "utf8",
  })
    .split("\n")
    .map((file) => file.trim())
    .filter(Boolean);
}

function isExcluded(file) {
  if (file.endsWith(".DS_Store")) {
    return true;
  }
  if (EXCLUDED_FILES.has(file)) {
    return true;
  }
  if (EXCLUDED_PREFIXES.some((prefix) => file.startsWith(prefix))) {
    return true;
  }
  if (!TEXT_EXTENSIONS.has(extname(file))) {
    return true;
  }
  const path = resolve(root, file);
  if (!existsSync(path) || statSync(path).isDirectory()) {
    return true;
  }
  return false;
}

function linePermitsHistoricalContext(line) {
  return /\b(historical|retired|old product name|old DNS product name|compatibility|must not|cannot|rejects?|not current|not live|no live|without live|blocked|pending|separate|distinguish|distinct|remains|marked|called|false|TEST_FIXTURE_ONLY)\b/i.test(line);
}

function linePermitsEvidenceBoundaryContext(line) {
  return /\b(must not|cannot|rejects?|not|never|without|blocked|pending|separate|separating|distinguish|distinct|remains|marked|called|false|explicit|excluded?|no|TEST_FIXTURE_ONLY)\b/i.test(line);
}

function readJsonIfPresent(path, issues) {
  if (!existsSync(path)) {
    return null;
  }
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    issues.push(`${path}: invalid JSON: ${error.message}`);
    return null;
  }
}

function checkVersionConsistency(issues) {
  const expectedVersion = packageJson.version;
  const openApi = readJsonIfPresent(resolve(root, "schemas/hexshield-control-plane.openapi.json"), issues);
  if (openApi?.info?.version && openApi.info.version !== expectedVersion) {
    issues.push(
      `product version mismatch: package.json=${expectedVersion} OpenAPI=${openApi.info.version}`,
    );
  }

  const chartPath = resolve(root, "deploy/helm/hexshield/Chart.yaml");
  if (existsSync(chartPath)) {
    const chart = readFileSync(chartPath, "utf8");
    for (const field of ["version", "appVersion"]) {
      const match = chart.match(new RegExp(`^${field}:\\s*(\\S+)`, "m"));
      if (!match) {
        issues.push(`deploy/helm/hexshield/Chart.yaml is missing ${field}`);
      } else if (match[1] !== expectedVersion) {
        issues.push(
          `product version mismatch: package.json=${expectedVersion} deploy/helm/hexshield/Chart.yaml ${field}=${match[1]}`,
        );
      }
    }
  }
}

function extractPathReferences(text) {
  const refs = [];
  for (const match of text.matchAll(/`([^`\n]+)`/g)) {
    const value = match[1].trim();
    if (
      /^(README\.md|IMPLEMENTATION_STATUS\.md|WORK_QUEUE\.md|cmd\/|deploy\/|docs\/|evidence\/|policies\/|schemas\/|trackers\/)/.test(value)
    ) {
      refs.push(value.replace(/[#:].*$/, ""));
    }
  }
  return refs;
}

function checkNavigationPaths(issues) {
  for (const file of ["README.md", "docs/README.md"]) {
    const text = readFileSync(resolve(root, file), "utf8");
    for (const pathRef of extractPathReferences(text)) {
      if (!existsSync(resolve(root, pathRef))) {
        issues.push(`${file}: referenced path does not exist: ${pathRef}`);
      }
    }
  }
}

export function validateCurrentArchitecture({ files = trackedFiles() } = {}) {
  const issues = [];

  for (const file of files) {
    if (isExcluded(file)) {
      continue;
    }
    const text = readFileSync(resolve(root, file), "utf8");
    const lines = text.split(/\r?\n/);
    lines.forEach((line, index) => {
      for (const rule of STALE_PRODUCT_PATTERNS) {
        if (rule.pattern.test(line) && !linePermitsHistoricalContext(line)) {
          issues.push(`${file}:${index + 1}: ${rule.message}`);
        }
      }
      if (line.includes(RETIRED_DNS_NAME) && !linePermitsHistoricalContext(line)) {
        issues.push(`${file}:${index + 1}: active material must use HexDNS, not the retired DNS product name`);
      }
      if (/\bfixture\b.*\b(live evidence|live HexDNS evidence|production evidence)\b|\b(live evidence|live HexDNS evidence|production evidence)\b.*\bfixture\b/i.test(line) && !linePermitsEvidenceBoundaryContext(line)) {
        issues.push(`${file}:${index + 1}: fixture evidence must not be described as live evidence`);
      }
      if (/\bmanual DNS\b.*\bautomated\b|\bautomated\b.*\bmanual DNS\b/i.test(line) && !linePermitsEvidenceBoundaryContext(line)) {
        issues.push(`${file}:${index + 1}: manual DNS must not be described as automated DNS`);
      }
    });
  }

  if (!currentState) {
    issues.push("evidence/execution/CURRENT_STATE.json is missing");
  } else if (currentState.current_version !== packageJson.version) {
    issues.push(
      `product version mismatch: package.json=${packageJson.version} CURRENT_STATE=${currentState.current_version ?? "missing"}`,
    );
  }

  checkVersionConsistency(issues);
  checkNavigationPaths(issues);

  const docsReadme = readFileSync(resolve(root, "docs/README.md"), "utf8");
  for (const required of [
    "Start Here",
    "Product Overview",
    "Current Architecture",
    "Administrator Guide",
    "Historical Archive",
  ]) {
    if (!docsReadme.includes(required)) {
      issues.push(`docs/README.md is missing required navigation section: ${required}`);
    }
  }

  return { ok: issues.length === 0, issues };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const result = validateCurrentArchitecture();
  if (!result.ok) {
    console.error(result.issues.join("\n"));
    process.exitCode = 1;
  } else {
    console.log("current architecture validation passed");
  }
}
