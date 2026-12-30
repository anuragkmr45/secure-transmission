import { test } from "node:test";
import assert from "node:assert/strict";

import { inspectPqTlsPolicy, parseOpenSslVersion } from "../internal/pqc/index.js";

test("parses OpenSSL version output", () => {
  assert.equal(parseOpenSslVersion("OpenSSL 3.5.0 8 Apr 2025"), "3.5.0");
});

test("detects OpenSSL 3.5 hybrid and signature capabilities from mocked output", () => {
  const result = inspectPqTlsPolicy(pqConfig("prefer-hybrid"), {
    versionOutput: "OpenSSL 3.5.0 8 Apr 2025",
    groupOutput: "X25519MLKEM768\nX25519\n",
    kemOutput: "ML-KEM-768\n",
    signatureOutput: "ML-DSA-65\nSLH-DSA-SHA2-128s\n",
  });

  assert.equal(result.pq_tls.runtime.version, "3.5.0");
  assert.equal(result.pq_tls.runtime.supportsX25519MLKEM768, true);
  assert.equal(result.pq_tls.runtime.supportsMlKem, true);
  assert.equal(result.pq_tls.runtime.supportsMlDsa, true);
  assert.equal(result.pq_tls.runtime.supportsSlhDsa, true);
});

test("audit-only PQC does not fail when OpenSSL is missing", () => {
  const result = inspectPqTlsPolicy(pqConfig("audit-only"), {
    commandRunner: () => ({ ok: false, stdout: "", stderr: "not found", status: 127 }),
  });

  assert.equal(result.pq_tls.status, "NOT_VERIFIED");
  assert.ok(result.pq_tls.findings.some((entry) => entry.code === "pq_runtime_not_verified"));
});

test("require-hybrid fails without OpenSSL 3.5 and negotiated group evidence", () => {
  const result = inspectPqTlsPolicy(pqConfig("require-hybrid"), {
    versionOutput: "OpenSSL 3.4.0 1 Jan 2025",
    groupOutput: "X25519\n",
    kemOutput: "",
    signatureOutput: "",
  });

  assert.equal(result.pq_tls.status, "FAIL");
  assert.ok(result.pq_tls.findings.some((entry) => entry.code === "pq_openssl_version_not_verified"));
  assert.ok(result.pq_tls.findings.some((entry) => entry.code === "pq_negotiated_group_missing"));
  assert.equal(result.pq_tls.negotiatedGroupEvidence.present, false);
});

test("require-hybrid passes with mocked capability and negotiated hybrid evidence", () => {
  const result = inspectPqTlsPolicy(pqConfig("require-hybrid"), {
    versionOutput: "OpenSSL 3.5.0 8 Apr 2025",
    groupOutput: "X25519MLKEM768\nX25519\n",
    negotiatedGroupEvidence: {
      group: "X25519MLKEM768",
      source: "fixture",
    },
  });

  assert.equal(result.pq_tls.status, "PASS");
  assert.equal(result.pq_tls.negotiatedGroupEvidence.group, "X25519MLKEM768");
});

function pqConfig(mode) {
  return {
    app_id: "pq-api",
    environment: "lab",
    profile: "pq-tls-experimental",
    tls_policy: {
      min_version: "TLS1.3",
    },
    pq_tls: {
      enabled: true,
      experimental: true,
      mode,
      provider: "openssl",
      min_tls_version: "TLSv1.3",
      preferred_groups: ["X25519MLKEM768", "X25519"],
      allow_classical_fallback: mode !== "require-hybrid",
      require_runtime_capability: mode !== "audit-only",
      require_negotiated_group_evidence: mode === "require-hybrid",
      signature_algorithms: {
        mode: "audit-only",
        allowed: ["ML-DSA", "SLH-DSA"],
      },
      openssl: {
        min_version: "3.5.0",
        require_default_provider: true,
      },
    },
  };
}
