import assert from "node:assert/strict";
import test from "node:test";

import { validateSecurityFindingTrackerReconciliation } from "../scripts/tracker/validate.mjs";

test("significant confirmed and remediation lifecycle states require a finding tracker row", () => {
  const statuses = [
    "CONFIRMED",
    "FIX_PLANNED",
    "FIXING",
    "FIXED_PENDING_RETEST",
    "RETESTING",
    "REOPENED",
    "FIXED_DEV",
    "INDEPENDENT_RETEST",
    "RETEST_FAILED",
    "RETEST_PASSED",
    "ACCEPTED_RISK",
    "CLOSED",
  ];
  const findings = statuses.map((status, index) => finding(index + 1, {
    severity: index % 2 === 0 ? "P1_HIGH" : "P2_MEDIUM",
    status,
  }));

  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [],
    securityFindings: findings,
  });

  assert.equal(issues.length, statuses.length);
  statuses.forEach((status) => assert.ok(issues.some((issue) => issue.includes(`in ${status} status requires a dedicated tracker row`))));
});

test("a macro evidence-path reference does not replace the dedicated finding row", () => {
  const securityFinding = finding(20, { status: "CONFIRMED" });
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [trackerRow("SEC-FINDING-ROW", {
      evidenceFiles: "`evidence/security/findings/HS-SEC-0020.json`",
    })],
    securityFindings: [securityFinding],
  });

  assert.ok(issues.some((issue) => /requires a dedicated tracker row/.test(issue)));
});

test("a tracker row cannot be DONE while its finding remains open", () => {
  const securityFinding = finding(20, { status: "CONFIRMED" });
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [trackerRow("HS-SEC-0020", { implementationStatus: "DONE_DEV_VERIFIED" })],
    securityFindings: [securityFinding],
  });

  assert.ok(issues.some((issue) => /tracker row cannot be DONE while finding status is CONFIRMED/.test(issue)));
});

test("open P0 and P1 or unaccepted P2 findings block maturity and campaign closure", () => {
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [
      trackerRow("SEC-M3", { implementationStatus: "DONE_DEV_VERIFIED", feature: "Security campaign closure" }),
      trackerRow("SEC-M4", { implementationStatus: "DONE_QA_VERIFIED", feature: "Independent local security maturity" }),
      trackerRow("HS-SEC-0002", { implementationStatus: "DONE_DEV_VERIFIED" }),
    ],
    securityFindings: [
      finding(1, { severity: "P0_CRITICAL", status: "BLOCKED_EXTERNAL" }),
      finding(2, { severity: "P1_HIGH", status: "ACCEPTED_RISK" }),
      finding(3, { severity: "P2_MEDIUM", status: "REPRODUCING" }),
    ],
  });

  assert.equal(issues.length, 2);
  for (const issue of issues) {
    assert.match(issue, /HS-SEC-0001, HS-SEC-0002, HS-SEC-0003/);
  }
});

test("closed P0/P1 and explicitly accepted P2 permit a structural maturity claim", () => {
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [
      trackerRow("SEC-M4", {
        implementationStatus: "DONE_DEV_VERIFIED",
        feature: "Independent local security maturity",
      }),
      trackerRow("HS-SEC-0001", { implementationStatus: "DONE_DEV_VERIFIED" }),
      trackerRow("HS-SEC-0003", { implementationStatus: "DONE_DEV_VERIFIED" }),
    ],
    securityFindings: [
      finding(1, { severity: "P0_CRITICAL", status: "CLOSED" }),
      finding(2, { severity: "P1_HIGH", status: "NOT_APPLICABLE" }),
      finding(3, { severity: "P2_MEDIUM", status: "ACCEPTED_RISK" }),
    ],
  });

  assert.deepEqual(issues, []);
});

test("an individual closed finding row does not imply whole-campaign closure", () => {
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [trackerRow("HS-SEC-0004", {
      sliceId: "SEC-M3",
      implementationStatus: "DONE_DEV_VERIFIED",
      feature: "Remediate one finding",
    })],
    securityFindings: [
      finding(4, { severity: "P2_MEDIUM", status: "CLOSED" }),
      finding(5, { severity: "P1_HIGH", status: "REPRODUCING" }),
    ],
  });

  assert.deepEqual(issues, []);
});

test("SEC tracker result fields reject an unavailable scanner represented as passing", () => {
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [trackerRow("SEC-M1", {
      testsPassed: "Semgrep status TOOLING_UNAVAILABLE: PASS_WITH_TOOLING_GAPS",
    })],
    securityFindings: [],
  });

  assert.ok(issues.some((issue) => /Tests passed represents unavailable scanner tooling as passed/.test(issue)));
});

test("SEC tracker result fields reject fixture evidence promoted to runtime or live proof", () => {
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [trackerRow("HS-SEC-0001", {
      testsRequired: "Mock service contract",
      securityChecks: "RUNTIME_VERIFIED.",
      notes: "The HexDNS fixture is LIVE_EVIDENCE.",
      qaStatus: "QA_FULL",
    })],
    securityFindings: [],
  });

  assert.ok(issues.some((issue) => /Security checks represents mock or fixture evidence as runtime/.test(issue)));
  assert.ok(issues.some((issue) => /Notes represents mock or fixture evidence as runtime, live/.test(issue)));
  assert.ok(issues.some((issue) => /QA status represents mock or fixture evidence as runtime, live/.test(issue)));
});

test("SEC tracker result fields permit explicit unavailable and fixture boundaries", () => {
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [trackerRow("SEC-M1", {
      testsPassed: "The unavailable scanner was not recorded as passed.",
      securityChecks: "The fixture is not runtime or live evidence.",
      docsUpdated: "`docs/security/PENETRATION_TEST_RUNBOOK.md`",
    })],
    securityFindings: [],
  });

  assert.deepEqual(issues, []);
});

test("DONE remediation requires a negative regression reference and executed result", () => {
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [trackerRow("HS-SEC-0004", {
      implementationStatus: "DONE_DEV_VERIFIED",
      testsRequired: "Positive workflow",
      testsPassed: "Positive workflow passed",
    })],
    securityFindings: [finding(4, { status: "CLOSED" })],
  });

  assert.ok(issues.some((issue) => /negative regression reference in Tests required/.test(issue)));
  assert.ok(issues.some((issue) => /executed negative regression result in Tests passed/.test(issue)));
});

test("DONE remediation rejects a target document as implementation proof", () => {
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [trackerRow("SEC-M3", {
      implementationStatus: "DONE_DEV_VERIFIED",
      evidenceFiles: "`docs/security/REMEDIATION_PLAN.md`; `docs/security/PENETRATION_TEST_RUNBOOK.md`",
    })],
    securityFindings: [],
  });

  assert.ok(issues.some((issue) => /target documentation cannot serve as implementation proof in Evidence files/.test(issue)));
});

test("DONE remediation permits documentation and runbook refs when implementation proof is separate", () => {
  const issues = validateSecurityFindingTrackerReconciliation({
    trackerRows: [trackerRow("SEC-M3", {
      implementationStatus: "DONE_DEV_VERIFIED",
      evidenceFiles: "`internal/control-plane/authorization.js`; `test/security-regression.test.js`",
      docsUpdated: "`docs/security/REMEDIATION_PLAN.md`; `docs/security/PENETRATION_TEST_RUNBOOK.md`",
    })],
    securityFindings: [],
  });

  assert.deepEqual(issues, []);
});

function finding(number, overrides = {}) {
  return {
    finding_id: `HS-SEC-${String(number).padStart(4, "0")}`,
    severity: "P2_MEDIUM",
    status: "REPRODUCING",
    evidence_path: `evidence/security/findings/HS-SEC-${String(number).padStart(4, "0")}.json`,
    ...overrides,
  };
}

function trackerRow(rowId, options = {}) {
  const {
    sliceId = "SEC-M1",
    implementationStatus = "IN_PROGRESS",
    feature = "Finding reconciliation",
    evidenceFiles,
    testsRequired,
    testsPassed,
    securityChecks = "",
    userPerspectiveCheck = "",
    qaStatus = "QA_PENDING",
    docsUpdated = "",
    notes = "",
  } = options;
  const done = ["DONE_DEV_VERIFIED", "DONE_QA_VERIFIED"].includes(implementationStatus);
  return {
    "Row ID": rowId,
    "Slice ID": sliceId,
    Feature: feature,
    "Implementation status": implementationStatus,
    "Tests required": testsRequired ?? (done ? "Negative unauthorized-request regression" : ""),
    "Tests passed": testsPassed ?? (done ? "PASS: negative unauthorized request was rejected" : ""),
    "QA status": qaStatus,
    "Security checks": securityChecks,
    "User perspective check": userPerspectiveCheck,
    "Docs updated": docsUpdated,
    "Evidence files": evidenceFiles ?? (done
      ? "`internal/control-plane/authorization.js`; `test/security-regression.test.js`"
      : ""),
    Notes: notes,
  };
}
