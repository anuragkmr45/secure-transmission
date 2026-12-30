import assert from "node:assert/strict";
import test from "node:test";

import {
  analyzeRescan,
  summarizeGrypeResult,
  summarizeSyftSbom,
  summarizeTrivyResult,
} from "../scripts/qa/step-ca-image-rescan.mjs";

const validBinaryMetadata = {
  "step-ca": {
    ok: true,
    go_version: "go1.26.2",
    module_path: "github.com/smallstep/certificates",
    module_version: "v0.30.2",
  },
  step: {
    ok: true,
    go_version: "go1.26.2",
    module_path: "github.com/smallstep/cli",
    module_version: "v0.30.2",
  },
};

test("step-ca image rescan passes when advisory does not rematch and binaries use patched Go", () => {
  const summary = analyzeRescan({
    targetImage: "hexshield/step-ca:0.30.2-go1.26.2-s17c",
    imageId: "sha256:abc",
    binaryMetadata: validBinaryMetadata,
    syft: summarizeSyftSbom({ components: [{ name: "step-ca" }, { name: "busybox" }] }),
    trivy: summarizeTrivyResult({
      Results: [
        {
          Target: "step-ca.tar",
          Vulnerabilities: [
            {
              VulnerabilityID: "CVE-OTHER",
              PkgName: "libcrypto3",
              InstalledVersion: "1.0.0",
              Severity: "HIGH",
              PkgPath: "/lib/apk/db/installed",
            },
          ],
          Secrets: [],
        },
      ],
    }),
    grype: summarizeGrypeResult({ matches: [] }),
    commands: [{ status: 0 }, { status: 0 }, { status: 0 }],
  });

  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "STEP_CA_IMAGE_RESCAN_PASSED");
  assert.equal(summary.advisory.result, "NO_KEYUPDATE_ADVISORY_REMATCH");
  assert.equal(summary.scanners.trivy.total, 1);
  assert.equal(summary.scanners.trivy.advisory_matches.total, 0);
  assert.equal(summary.production_gate_eligible, false);
});

test("step-ca image rescan fails when scanners still report the KeyUpdate advisory", () => {
  const summary = analyzeRescan({
    targetImage: "hexshield/step-ca:0.30.2-go1.26.2-s17c",
    imageId: "sha256:abc",
    binaryMetadata: validBinaryMetadata,
    syft: summarizeSyftSbom({ components: [] }),
    trivy: summarizeTrivyResult({
      Results: [
        {
          Vulnerabilities: [
            {
              VulnerabilityID: "GO-2026-4870",
              PkgName: "stdlib",
              Severity: "CRITICAL",
            },
          ],
        },
      ],
    }),
    grype: summarizeGrypeResult({
      matches: [
        {
          vulnerability: { id: "CVE-2026-32283", severity: "High", fix: { state: "fixed" } },
          artifact: { name: "go", version: "1.26.1", locations: [{ path: "/usr/local/bin/step-ca" }] },
        },
      ],
    }),
    commands: [{ status: 0 }, { status: 0 }, { status: 0 }],
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.classification, "STEP_CA_IMAGE_RESCAN_FAILED");
  assert.equal(summary.advisory.result, "KEYUPDATE_ADVISORY_STILL_MATCHED");
  assert.deepEqual(summary.advisory.matched_ids, ["CVE-2026-32283", "GO-2026-4870"]);
});

test("step-ca image rescan fails when binary metadata is not patched", () => {
  const summary = analyzeRescan({
    targetImage: "hexshield/step-ca:0.30.2-go1.26.2-s17c",
    imageId: "sha256:abc",
    binaryMetadata: {
      ...validBinaryMetadata,
      "step-ca": {
        ...validBinaryMetadata["step-ca"],
        ok: false,
        go_version: "go1.26.1",
      },
    },
    syft: summarizeSyftSbom({ components: [] }),
    trivy: summarizeTrivyResult({ Results: [] }),
    grype: summarizeGrypeResult({ matches: [] }),
    commands: [{ status: 0 }, { status: 0 }, { status: 0 }],
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.classification, "STEP_CA_IMAGE_RESCAN_FAILED");
});

test("step-ca image rescan fails when a scanner command fails", () => {
  const summary = analyzeRescan({
    targetImage: "hexshield/step-ca:0.30.2-go1.26.2-s17c",
    imageId: "sha256:abc",
    binaryMetadata: validBinaryMetadata,
    syft: summarizeSyftSbom({ components: [] }),
    trivy: summarizeTrivyResult({ Results: [] }),
    grype: summarizeGrypeResult({ matches: [] }),
    commands: [{ status: 0 }, { status: 1 }],
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.classification, "STEP_CA_IMAGE_RESCAN_FAILED");
});
