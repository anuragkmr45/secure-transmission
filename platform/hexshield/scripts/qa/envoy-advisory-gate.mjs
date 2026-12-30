#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { resolveRepoInputPath } from "./repo-paths.mjs";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const composePath = resolveRepoInputPath(
  process.env.HEXSHIELD_ENVOY_COMPOSE_FILE ?? "deploy/compose/docker-compose.yml",
  "Envoy advisory Compose input",
);
const serviceName = "envoy-gateway-a";
const patchedImage = {
  repository: "envoyproxy/envoy",
  tag: "v1.38.3",
  digest: "sha256:5f7c43e1147412fdb3af578c651c67478a3df818eae89d2261e707e06c209cdb",
};
const advisory = {
  id: "GHSA-f8x4-rw5x-f3r7",
  cve: "CVE-2026-47778",
  title: "Embedded NUL in TLS DNS SAN truncation in Envoy default TLS certificate validator",
  affected_1_38_tags: ["v1.38.0", "v1.38.1", "v1.38.2"],
  patched_1_38_tag: patchedImage.tag,
};
const expectedReference = `${patchedImage.repository}:${patchedImage.tag}@${patchedImage.digest}`;

let composeText = "";
try {
  composeText = readFileSync(composePath, "utf8");
} catch (error) {
  emit({
    ok: false,
    classification: "FAILED",
    advisory,
    service: serviceName,
    compose_path: printableComposePath(composePath),
    expected_image: expectedReference,
    checks: [
      {
        id: "compose_file_readable",
        ok: false,
        message: error.code === "ENOENT" ? "compose file not found" : "compose file could not be read",
      },
    ],
  });
  process.exit(1);
}

const gatewayBlock = extractComposeServiceBlock(composeText, serviceName);
const imageReference = extractImageReference(gatewayBlock);
const parsedImage = parseImageReference(imageReference);
const checks = [
  {
    id: "gateway_service_present",
    ok: gatewayBlock.length > 0,
  },
  {
    id: "image_reference_present",
    ok: imageReference.length > 0,
  },
  {
    id: "envoy_repository",
    ok: parsedImage?.repository === patchedImage.repository,
    expected: patchedImage.repository,
    observed: parsedImage?.repository ?? null,
  },
  {
    id: "immutable_digest_pin",
    ok: parsedImage?.digest?.startsWith("sha256:") === true,
    expected: "sha256 digest pin",
    observed: parsedImage?.digest ?? null,
  },
  {
    id: "patched_1_38_tag",
    ok: parsedImage?.tag === patchedImage.tag,
    expected: patchedImage.tag,
    observed: parsedImage?.tag ?? null,
  },
  {
    id: "patched_multi_arch_index_digest",
    ok: parsedImage?.digest === patchedImage.digest,
    expected: patchedImage.digest,
    observed: parsedImage?.digest ?? null,
  },
  {
    id: "affected_1_38_line_rejected",
    ok: parsedImage === null ? false : !isAffectedEnvoy138Tag(parsedImage.tag),
    expected: "not v1.38.0, v1.38.1, or v1.38.2",
    observed: parsedImage?.tag ?? null,
  },
];

const ok = checks.every((check) => check.ok === true);
emit({
  schema_version: 1,
  ok,
  classification: ok ? "PASSED" : "FAILED",
  advisory,
  service: serviceName,
  compose_path: printableComposePath(composePath),
  image_reference: imageReference || null,
  expected_image: expectedReference,
  digest_kind: "Docker multi-arch OCI image index",
  security_result: ok
    ? "The active Envoy gateway Compose service is pinned to the patched Envoy 1.38.3 multi-arch index digest."
    : "The active Envoy gateway Compose service is not pinned to the expected patched Envoy advisory baseline.",
  limitations: [
    "This gate is static image-policy evidence and does not independently replay the embedded-NUL certificate advisory path.",
    "Runtime gateway, xDS, SDS, backend mTLS, and outage behavior still require the CP3 runtime smoke suite.",
  ],
  checks,
  contains_secret_material: false,
});
process.exitCode = ok ? 0 : 1;

function extractComposeServiceBlock(compose, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return compose.match(new RegExp(`\\n  ${escaped}:\\n([\\s\\S]*?)(?:\\n  [a-z0-9][^:\\n]*:|\\nnetworks:|\\nvolumes:|$)`))?.[1] ?? "";
}

function extractImageReference(serviceBlock) {
  return serviceBlock.match(/^\s+image:\s+([^\s#]+)\s*$/m)?.[1] ?? "";
}

function parseImageReference(reference) {
  const match = /^(?<repository>[^:@\s]+\/[^:@\s]+):(?<tag>v?\d+\.\d+\.\d+)@(?<digest>sha256:[a-f0-9]{64})$/.exec(reference);
  return match?.groups ?? null;
}

function isAffectedEnvoy138Tag(tag) {
  const match = /^v?1\.38\.(\d+)$/.exec(tag);
  return Boolean(match) && Number(match[1]) < 3;
}

function printableComposePath(path) {
  return printablePath(path, "deploy/compose/docker-compose.yml");
}

function printablePath(path, preferred) {
  if (preferred && path.endsWith(preferred)) {
    return preferred;
  }
  const relativePath = relative(repoRoot, resolve(path));
  if (relativePath.startsWith("..") || relativePath.includes(`..${sep}`)) {
    return "EXTERNAL_TEST_FIXTURE";
  }
  return relativePath;
}

function emit(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}
