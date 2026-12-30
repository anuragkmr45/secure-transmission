import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateSecurityBaselineEvidence } from "../scripts/evidence/validate-security-baseline.mjs";

test("security baseline accepts unavailable scanners and honestly bounded fixture runtime", () => {
  const root = fixtureRoot();
  try {
    writeBaseline(root, validBaseline(), validRuntime());
    const result = validateSecurityBaselineEvidence({ root });
    assert.equal(result.ok, true, result.issues.join("\n"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security baseline rejects an unavailable scanner represented as passing", () => {
  const root = fixtureRoot();
  try {
    const baseline = validBaseline();
    baseline.scanners.semgrep.result = "PASS_WITH_TOOLING_GAPS";
    baseline.executed_commands.push({
      command: "semgrep scan --config auto",
      result: "PASS",
      summary: "TOOLING_UNAVAILABLE",
    });
    writeBaseline(root, baseline, validRuntime());

    const result = validateSecurityBaselineEvidence({ root });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /unavailable scanner semgrep is represented as passed/);
    assert.match(result.issues.join("\n"), /unavailable scanner semgrep has a passing executed-command result/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security baseline rejects fixture evidence promoted to runtime or live proof", () => {
  const root = fixtureRoot();
  try {
    const runtime = validRuntime();
    runtime.classification = "RUNTIME_VERIFIED";
    runtime.result.services = ["mock"];
    runtime.result.claim = "The mock service is LIVE_EVIDENCE.";
    writeBaseline(root, validBaseline(), runtime);

    const result = validateSecurityBaselineEvidence({ root });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /represents mock or fixture evidence as runtime, live, production, or QA_FULL evidence/);
    assert.match(issues, /fixture-backed runtime cannot use a runtime-verified, live, production, or QA_FULL classification/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security baseline requires an explicit no-live boundary for a fixture-backed runtime", () => {
  const root = fixtureRoot();
  try {
    const baseline = validBaseline();
    baseline.security_assertions.no_live_hexdns_evidence = false;
    writeBaseline(root, baseline, validRuntime());

    const result = validateSecurityBaselineEvidence({ root });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /fixture-backed runtime requires no_live_hexdns_evidence=true/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security baseline rejects retained raw scanner output and an incomplete cleanup claim", () => {
  const root = fixtureRoot();
  try {
    const scannerSummary = validScannerSummary();
    scannerSummary.retention.raw_secret_candidate_output_retained = true;
    scannerSummary.retention.raw_scanner_output_retained = true;
    scannerSummary.retention.temporary_workspace_cleanup_required = true;
    scannerSummary.retention.temporary_workspace_cleanup_result = "PENDING";
    scannerSummary.security_assertions.raw_secret_values_retained = true;
    scannerSummary.security_assertions.secret_candidates_verified_against_external_services = true;
    writeBaseline(root, validBaseline(), validRuntime(), scannerSummary);

    const result = validateSecurityBaselineEvidence({ root });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /raw secret candidate output must not be retained/);
    assert.match(issues, /raw scanner output must not be retained/);
    assert.match(issues, /temporary scanner workspace cleanup must be complete/);
    assert.match(issues, /temporary scanner workspace cleanup result must be recorded/);
    assert.match(issues, /raw_secret_values_retained must be false/);
    assert.match(issues, /secret candidates must not be verified against external services/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security baseline rejects a non-ten or duplicate runtime image set", () => {
  const root = fixtureRoot();
  try {
    const scannerSummary = validScannerSummary();
    scannerSummary.runtime_image_results.images.pop();
    scannerSummary.runtime_image_results.images[1].image =
      scannerSummary.runtime_image_results.images[0].image;
    writeBaseline(root, validBaseline(), validRuntime(), scannerSummary);

    const result = validateSecurityBaselineEvidence({ root });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /expected ten exact runtime and smoke image results/);
    assert.match(issues, /runtime image results must be unique/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security baseline rejects invalid scanner counts and aggregate hashes", () => {
  const root = fixtureRoot();
  try {
    const scannerSummary = validScannerSummary();
    scannerSummary.runtime_image_results.images[0].trivy_secret_candidates = -1;
    scannerSummary.runtime_image_results.images[0].trivy.total = "many";
    scannerSummary.runtime_image_results.images[0].grype.high = -1;
    scannerSummary.runtime_image_results.trivy_sanitized_precursor_sha256 = "not-a-hash";
    scannerSummary.runtime_image_results.grype_sanitized_precursor_sha256 = "d".repeat(63);
    writeBaseline(root, validBaseline(), validRuntime(), scannerSummary);

    const result = validateSecurityBaselineEvidence({ root });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /invalid secret-candidate count/);
    assert.match(issues, /trivy.total must be a non-negative integer/);
    assert.match(issues, /grype.high must be a non-negative integer/);
    assert.match(issues, /trivy_sanitized_precursor_sha256 must be a SHA-256/);
    assert.match(issues, /grype_sanitized_precursor_sha256 must be a SHA-256/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security baseline rejects missing and duplicate mapped finding IDs", () => {
  const root = fixtureRoot();
  try {
    const scannerSummary = validScannerSummary();
    scannerSummary.mapped_findings = ["HS-SEC-9999", "HS-SEC-9999", "not-a-finding"];
    writeBaseline(root, validBaseline(), validRuntime(), scannerSummary);

    const result = validateSecurityBaselineEvidence({ root });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /mapped_findings contains duplicates/);
    assert.match(issues, /mapped finding does not exist/);
    assert.match(issues, /has an invalid finding ID/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function fixtureRoot() {
  const root = mkdtempSync(join(tmpdir(), "hexshield-security-baseline-"));
  mkdirSync(join(root, "evidence", "security", "baseline"), { recursive: true });
  mkdirSync(join(root, "evidence", "security", "scanners"), { recursive: true });
  return root;
}

function writeBaseline(root, baseline, runtime, scannerSummary = validScannerSummary()) {
  writeFileSync(
    join(root, "evidence", "security", "baseline", "SEC-M1-BASELINE.json"),
    `${JSON.stringify(baseline, null, 2)}\n`,
  );
  writeFileSync(
    join(root, "evidence", "security", "baseline", "SEC-M1-CONTAINER-RUNTIME.json"),
    `${JSON.stringify(runtime, null, 2)}\n`,
  );
  writeFileSync(
    join(root, "evidence", "security", "scanners", "SEC-M1-SCANNER-SUMMARY.json"),
    `${JSON.stringify(scannerSummary, null, 2)}\n`,
  );
}

function validBaseline() {
  return {
    executed_commands: [
      {
        command: "semgrep --version",
        result: "TOOLING_UNAVAILABLE",
        summary: "The optional scanner was not installed.",
      },
      {
        command: "npm test",
        result: "PASS",
      },
    ],
    scanners: {
      semgrep: {
        status: "TOOLING_UNAVAILABLE",
        database_freshness: "UNAVAILABLE",
      },
    },
    security_assertions: {
      no_live_hexdns_evidence: true,
    },
    scanner_evidence: "evidence/security/scanners/SEC-M1-SCANNER-SUMMARY.json",
  };
}

function validRuntime() {
  return {
    classification: "LOCAL_DEV_LAB_RUNTIME_ONLY",
    result: {
      services: ["hexshield-hexdns-fixture"],
      summary: "The disposable fixture is not live HexDNS evidence.",
    },
    limitations: [
      "This local dev/lab run is not production evidence or QA_FULL.",
    ],
  };
}

function validScannerSummary() {
  return {
    retention: {
      raw_secret_candidate_output_retained: false,
      raw_scanner_output_retained: false,
      temporary_workspace_cleanup_required: false,
      temporary_workspace_cleanup_result: "PASS: exact temporary workspace removed",
    },
    runtime_image_results: {
      images: Array.from({ length: 10 }, (_, index) => ({
        image: `example.invalid/security-image-${index}@sha256:${"a".repeat(64)}`,
        trivy: { total: 0, critical: 0, high: 0 },
        grype: { total: 0, critical: 0, high: 0 },
        trivy_secret_candidates: 0,
      })),
      trivy_sanitized_precursor_sha256: "b".repeat(64),
      grype_sanitized_precursor_sha256: "c".repeat(64),
    },
    security_assertions: {
      raw_secret_values_retained: false,
      secret_candidates_verified_against_external_services: false,
    },
    mapped_findings: [],
  };
}
