import assert from "node:assert/strict";
import test from "node:test";

import {
  analyzeRescan,
  summarizeGrypeResult,
  summarizeSyftSbom,
  summarizeTrivyResult,
} from "../scripts/qa/node-runtime-image-rescan.mjs";

test("node runtime image rescan passes when package-manager surface is absent", () => {
  const syft = summarizeSyftSbom({
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    components: [{ name: "node" }, { name: "busybox" }],
    dependencies: [{ ref: "node" }],
  });
  const trivy = summarizeTrivyResult({
    Results: [
      {
        Target: "node-runtime.tar",
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-TEST-1",
            PkgName: "libcrypto3",
            InstalledVersion: "1.0.0",
            Severity: "HIGH",
            PkgPath: "/lib/apk/db/installed",
          },
        ],
        Secrets: [],
      },
    ],
  });
  const grype = summarizeGrypeResult({
    matches: [
      {
        vulnerability: { id: "CVE-TEST-2", severity: "Medium", fix: { state: "unknown" } },
        artifact: {
          name: "ssl_client",
          version: "1.0.0",
          locations: [{ path: "/bin/ssl_client" }],
        },
      },
    ],
  });

  const summary = analyzeRescan({
    targetImage: "hexshield/node-runtime:0.17.2-s17c",
    imageId: "sha256:abc",
    syft,
    trivy,
    grype,
    commands: [{ status: 0 }, { status: 0 }, { status: 0 }],
  });

  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "NODE_RUNTIME_IMAGE_RESCAN_PASSED");
  assert.equal(summary.advisory_rematch.result, "NO_PACKAGE_MANAGER_SURFACE_MATCHES");
  assert.equal(summary.scanners.trivy.total, 1);
  assert.equal(summary.scanners.trivy.package_manager_related.total, 0);
});

test("node runtime image rescan fails when SBOM still contains package-manager components", () => {
  const summary = analyzeRescan({
    targetImage: "hexshield/node-runtime:0.17.2-s17c",
    imageId: "sha256:abc",
    syft: summarizeSyftSbom({ components: [{ name: "npm" }] }),
    trivy: summarizeTrivyResult({ Results: [] }),
    grype: summarizeGrypeResult({ matches: [] }),
    commands: [{ status: 0 }, { status: 0 }, { status: 0 }],
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.classification, "NODE_RUNTIME_IMAGE_RESCAN_FAILED");
  assert.equal(summary.advisory_rematch.package_manager_components_present, 1);
});

test("node runtime image rescan fails when scanners still match package-manager paths", () => {
  const trivy = summarizeTrivyResult({
    Results: [
      {
        Target: "usr/local/lib/node_modules/npm/node_modules/cross-spawn/package.json",
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-TEST-NPM",
            PkgName: "cross-spawn",
            Severity: "CRITICAL",
            PkgPath: "/usr/local/lib/node_modules/npm/node_modules/cross-spawn/package.json",
          },
        ],
      },
    ],
  });
  const grype = summarizeGrypeResult({
    matches: [
      {
        vulnerability: { id: "GHSA-TEST", severity: "High", fix: { state: "fixed" } },
        artifact: {
          name: "semver",
          version: "1.0.0",
          locations: [{ path: "/usr/local/lib/node_modules/corepack/dist/index.js" }],
        },
      },
    ],
  });

  const summary = analyzeRescan({
    targetImage: "hexshield/node-runtime:0.17.2-s17c",
    imageId: "sha256:abc",
    syft: summarizeSyftSbom({ components: [] }),
    trivy,
    grype,
    commands: [{ status: 0 }, { status: 0 }, { status: 0 }],
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.advisory_rematch.package_manager_related_scanner_matches, 2);
  assert.deepEqual(summary.scanners.trivy.package_manager_related.ids, ["CVE-TEST-NPM"]);
  assert.deepEqual(summary.scanners.grype.package_manager_related.ids, ["GHSA-TEST"]);
});

test("node runtime image rescan fails when a scanner command fails", () => {
  const summary = analyzeRescan({
    targetImage: "hexshield/node-runtime:0.17.2-s17c",
    imageId: "sha256:abc",
    syft: summarizeSyftSbom({ components: [] }),
    trivy: summarizeTrivyResult({ Results: [] }),
    grype: summarizeGrypeResult({ matches: [] }),
    commands: [{ status: 0 }, { status: 1 }],
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.classification, "NODE_RUNTIME_IMAGE_RESCAN_FAILED");
});
