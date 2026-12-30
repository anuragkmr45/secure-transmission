#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const packageLock = JSON.parse(readFileSync("package-lock.json", "utf8"));
const compose = readFileSync("deploy/compose/docker-compose.yml", "utf8");
const helmValues = readFileSync("deploy/helm/hexshield/values.yaml", "utf8");
const stepCaDockerfile = readFileSync("deploy/docker/step-ca.Dockerfile", "utf8");
const nodeRuntimeDockerfile = readFileSync("deploy/docker/node-runtime.Dockerfile", "utf8");
const issues = [];
const releaseBlockers = [];
const approvedBuiltImages = new Map([
  ["hexshield/node-runtime:0.17.2-s17c", "deploy/docker/node-runtime.Dockerfile"],
  ["hexshield/step-ca:0.30.2-go1.26.2-s17c", "deploy/docker/step-ca.Dockerfile"],
]);
const imageInventory = createImageInventory();

if (packageLock.lockfileVersion !== 3) {
  issues.push({ code: "LOCKFILE_VERSION", message: "package-lock v3 is required" });
}
for (const reference of extractFromReferences(stepCaDockerfile)) {
  if (!/^(?:[^/:\s]+\/)?[^:\s]+:[^@\s]+@sha256:[a-f0-9]{64}$/.test(reference)) {
    issues.push({ code: "UNPINNED_BUILD_BASE", path: "deploy/docker/step-ca.Dockerfile", reference });
  }
}
for (const reference of extractFromReferences(nodeRuntimeDockerfile)) {
  if (!/^[^:\s]+:[^@\s]+@sha256:[a-f0-9]{64}$/.test(reference)) {
    issues.push({ code: "UNPINNED_BUILD_BASE", path: "deploy/docker/node-runtime.Dockerfile", reference });
  }
}
for (const match of compose.matchAll(/^\s+image:\s+([^\s#]+)\s*$/gm)) {
  const image = match[1];
  const approvedDockerfile = approvedBuiltImages.get(image);
  if (approvedDockerfile && compose.includes(`dockerfile: ${approvedDockerfile}`)) {
    continue;
  }
  if (image.endsWith(":latest") || !image.includes("@sha256:")) {
    issues.push({ code: "MUTABLE_IMAGE", image });
  }
}
for (const match of helmValues.matchAll(/^\s+image:\s+([^\s#]+)\s*$/gm)) {
  const image = match[1];
  if (!image.includes("@sha256:")) {
    releaseBlockers.push({
      code: "HELM_IMAGE_DIGEST_UNVERIFIED",
      path: "deploy/helm/hexshield/values.yaml",
      image,
      status: "BLOCKED_RELEASE_DIGEST_UNAVAILABLE",
    });
  }
}
for (const path of ["scripts/cp4/keycloak-runtime-smoke.mjs", "scripts/cp4/opa-runtime-smoke.mjs", "scripts/cp4/opa-bundle-rollout-smoke.mjs"]) {
  const text = readFileSync(path, "utf8");
  if (text.includes(":latest")) {
    issues.push({ code: "MUTABLE_SMOKE_IMAGE", path });
  }
}

const audit = spawnSync(process.platform === "win32" ? "npm.cmd" : "npm", ["audit", "--omit=dev", "--json"], {
  encoding: "utf8",
  maxBuffer: 10 * 1024 * 1024,
});
let vulnerabilities = null;
try {
  vulnerabilities = JSON.parse(audit.stdout).metadata?.vulnerabilities ?? null;
} catch {
  issues.push({ code: "AUDIT_UNAVAILABLE", message: "npm audit did not return machine-readable output" });
}
if (vulnerabilities && (vulnerabilities.critical > 0 || vulnerabilities.high > 0)) {
  issues.push({ code: "HIGH_VULNERABILITY", counts: vulnerabilities });
}

const classification = issues.length === 0 ? "PASSED" : "FAILED";
process.stdout.write(`${JSON.stringify({
  schema_version: 1,
  classification,
  lockfile_version: packageLock.lockfileVersion,
  vulnerabilities,
  image_inventory: imageInventory,
  issues,
  release_blockers: releaseBlockers,
  external_scanners: {
    trivy: "BLOCKED_TOOL_UNAVAILABLE",
    grype: "BLOCKED_TOOL_UNAVAILABLE",
    osv_scanner: "BLOCKED_TOOL_UNAVAILABLE",
  },
  contains_human_qa_signoff: false,
  production_gate_eligible: false,
}, null, 2)}\n`);
process.exitCode = classification === "PASSED" ? 0 : 1;

function extractFromReferences(dockerfile) {
  return [...dockerfile.matchAll(/^FROM\s+([^\s]+)(?:\s+AS\s+\S+)?\s*$/gim)].map((match) => match[1]);
}

function createImageInventory() {
  const references = [];
  for (const match of compose.matchAll(/^\s+image:\s+([^\s#]+)\s*$/gm)) {
    references.push({ source: "deploy/compose/docker-compose.yml", kind: "compose_image", reference: match[1] });
  }
  for (const match of helmValues.matchAll(/^\s+image:\s+([^\s#]+)\s*$/gm)) {
    references.push({ source: "deploy/helm/hexshield/values.yaml", kind: "helm_values_image", reference: match[1] });
  }
  for (const [path, text] of [
    ["deploy/docker/node-runtime.Dockerfile", nodeRuntimeDockerfile],
    ["deploy/docker/step-ca.Dockerfile", stepCaDockerfile],
  ]) {
    for (const reference of extractFromReferences(text)) {
      references.push({ source: path, kind: "dockerfile_from", reference });
    }
  }

  const runtimeImages = references.filter((item) => item.kind === "compose_image");
  const helmImages = references.filter((item) => item.kind === "helm_values_image");
  const digestPinnedRuntimeImages = runtimeImages.filter((item) => item.reference.includes("@sha256:"));
  const approvedLocalBuiltRuntimeImages = runtimeImages.filter((item) =>
    approvedBuiltImages.has(item.reference));
  const digestPinnedHelmImages = helmImages.filter((item) => item.reference.includes("@sha256:"));

  return {
    reference_count: references.length,
    runtime_image_count: runtimeImages.length,
    digest_pinned_runtime_image_count: digestPinnedRuntimeImages.length,
    approved_local_built_runtime_image_count: approvedLocalBuiltRuntimeImages.length,
    all_runtime_images_pinned:
      digestPinnedRuntimeImages.length + approvedLocalBuiltRuntimeImages.length === runtimeImages.length,
    helm_image_count: helmImages.length,
    digest_pinned_helm_image_count: digestPinnedHelmImages.length,
    all_helm_images_digest_pinned: digestPinnedHelmImages.length === helmImages.length,
  };
}
