import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { FINDING_GROUPS, validateFindingEvidence } from "../scripts/evidence/validate-findings.mjs";

test("finding evidence validator accepts complete closed evidence", () => {
  const root = fixtureRoot();
  try {
    writeAllFindings(root);
    const result = validateFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, true, result.issues.join("\n"));
    assert.equal(result.findings, Object.values(FINDING_GROUPS).flat().length);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("finding evidence validator rejects unsupported closure claims", () => {
  const root = fixtureRoot();
  try {
    writeAllFindings(root, {
      "SEC-001": {
        original_reproduction: "",
        security_regression: "SKIPPED",
        verification_results: ["mandatory test skipped"],
        commit_shas: ["missing"],
      },
      "PERF-001": {
        benchmark_before: {},
        benchmark_after: { workload: { errors: 2 } },
      },
    });
    const result = validateFindingEvidence({ root, commitExists: (commit) => commit !== "missing" });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /closed finding lacks original_reproduction/);
    assert.match(result.issues.join("\n"), /skipped mandatory verification/);
    assert.match(result.issues.join("\n"), /lacks passing negative security regression/);
    assert.match(result.issues.join("\n"), /commit missing does not exist/);
    assert.match(result.issues.join("\n"), /requires before and after benchmark/);
    assert.match(result.issues.join("\n"), /errors 2 exceed accepted 0/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function fixtureRoot() {
  const root = mkdtempSync(join(tmpdir(), "hexshield-finding-evidence-"));
  for (const group of Object.keys(FINDING_GROUPS)) {
    mkdirSync(join(root, "evidence", group), { recursive: true });
  }
  return root;
}

function writeAllFindings(root, overrides = {}) {
  for (const [group, findingIds] of Object.entries(FINDING_GROUPS)) {
    for (const findingId of findingIds) {
      const finding = {
        finding_id: findingId,
        classification: "CONFIRMED_SECURITY_WEAKNESS",
        severity: "P2_MEDIUM",
        original_reproduction: "reproduction command",
        original_result: "unsafe result",
        root_cause: "verified root cause",
        files_changed: ["file.js"],
        tests_added: ["test.js"],
        verification_commands: ["node --test test.js"],
        verification_results: ["PASS"],
        benchmark_before: group === "performance" ? { workload: { p95_ms: 100, errors: 0 } } : {},
        benchmark_after: group === "performance" ? { workload: { p95_ms: 10, errors: 0 } } : {},
        accepted_thresholds: { max_errors: 0 },
        security_regression: group === "security" ? "PASSED" : "NOT_APPLICABLE",
        failure_regression: group === "reliability" ? "PASSED" : "NOT_APPLICABLE",
        performance_regression: group === "performance" ? "PASSED" : "NOT_APPLICABLE",
        known_limitations: [],
        external_blockers: [],
        commit_shas: ["abcdef0"],
        verified_at: "2026-07-24T00:00:00Z",
        status: "CLOSED",
        evidence_scope: "LOCAL_AUTOMATED",
        contains_production_evidence: false,
        contains_human_signoff: false,
        ...(overrides[findingId] ?? {}),
      };
      writeFileSync(
        join(root, "evidence", group, `${findingId}.json`),
        `${JSON.stringify(finding, null, 2)}\n`,
      );
    }
  }
}
