import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  REQUIRED_SECURITY_FINDING_FIELDS,
  SECURITY_FINDING_SCHEMA,
  validateSecurityFindingEvidence,
} from "../scripts/evidence/validate-security-findings.mjs";

test("security finding schema exposes every campaign-required field", () => {
  assert.deepEqual(REQUIRED_SECURITY_FINDING_FIELDS, [
    "finding_id",
    "title",
    "classification",
    "severity",
    "cvss_version",
    "cvss_vector",
    "cvss_score",
    "business_impact",
    "affected_assets",
    "affected_components",
    "trust_boundary",
    "cwe",
    "capec",
    "owasp_asvs",
    "owasp_api_top10",
    "wstg",
    "stride",
    "attack_preconditions",
    "deployment_assumptions",
    "reproduction_environment",
    "reproduction_commands",
    "observed_result",
    "expected_secure_result",
    "exploitability",
    "blast_radius",
    "detection_result",
    "recovery_complexity",
    "root_cause",
    "affected_paths",
    "proposed_fix",
    "tests_required",
    "status",
    "fix_commits",
    "retest_commands",
    "retest_results",
    "regression_results",
    "residual_risk",
    "external_blockers",
    "verified_at",
    "verified_by_role",
    "lifecycle_history",
  ]);
  assert.equal(SECURITY_FINDING_SCHEMA.properties.cvss_version.const, "4.0");
  assert.equal(SECURITY_FINDING_SCHEMA.properties.finding_id.pattern, "^HS-SEC-[0-9]{4}$");
  assert.equal(REQUIRED_SECURITY_FINDING_FIELDS.includes("mitre_attack"), false);
  assert.equal(SECURITY_FINDING_SCHEMA.properties.mitre_attack.$ref, "#/$defs/mitreAttackArray");
  assert.equal(SECURITY_FINDING_SCHEMA.properties.lifecycle_history.minItems, 1);
  assert.ok(SECURITY_FINDING_SCHEMA.properties.status.enum.includes("REOPENED"));
  assert.deepEqual(SECURITY_FINDING_SCHEMA.properties.risk_acceptance.required, [
    "authorized_by",
    "authorized_role",
    "rationale",
    "compensating_controls",
    "review_at",
  ]);
});

test("security finding validator accepts a sanitized suspected finding", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, suspectedFinding());
    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, true, result.issues.join("\n"));
    assert.equal(result.findings, 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator enforces identifiers, enums, types, and required fields", () => {
  const root = fixtureRoot();
  try {
    const finding = suspectedFinding();
    delete finding.title;
    finding.classification = "DEFENSE_IN_DEPTH";
    finding.severity = "HIGH";
    finding.cvss_score = 5;
    finding.affected_assets = "gateway";
    writeFinding(root, finding, "HS-SEC-9999.json");

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /finding_id must match its file name/);
    assert.match(result.issues.join("\n"), /missing required field title/);
    assert.match(result.issues.join("\n"), /classification is not allowed/);
    assert.match(result.issues.join("\n"), /severity is not allowed/);
    assert.match(result.issues.join("\n"), /affected_assets must be an array/);
    assert.match(result.issues.join("\n"), /cvss_score must be null when cvss_vector is empty/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator rejects chapter-only ASVS and WSTG mappings", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, suspectedFinding({
      owasp_asvs: ["OWASP ASVS 5.0.0 V3"],
      wstg: ["WSTG-v42-ATHZ"],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /exact OWASP ASVS 5\.0\.0 requirement ID/);
    assert.match(result.issues.join("\n"), /exact WSTG v4\.2 test ID/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator rejects unredacted evidence without echoing it", () => {
  const root = fixtureRoot();
  try {
    const finding = suspectedFinding({
      status: "REPRODUCING",
      reproduction_environment: "Bounded localhost fixture.",
      reproduction_commands: [
        `${["Author", "ization"].join("")}: Bearer ${["synthetic", "canary", "credential"].join("-")}`,
      ],
      expected_secure_result: "Credential material remains confined.",
    });
    writeFinding(root, finding);

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /unredacted credential header/);
    assert.doesNotMatch(result.issues.join("\n"), /synthetic-canary-credential/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator permits an exact local CSPRNG assignment without disclosure", () => {
  const root = fixtureRoot();
  try {
    const databaseSecret = ["HEXSHIELD", "DB", "SECRET"].join("_");
    writeFinding(root, suspectedFinding({
      status: "REPRODUCING",
      reproduction_environment: "Disposable localhost fixture.",
      reproduction_commands: [
        `task_db_secret="$(openssl rand -hex 32)" && ${databaseSecret}="$task_db_secret" node --test test/security-regression.test.js && unset task_db_secret`,
      ],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, true, result.issues.join("\n"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator rejects literal, generic-substitution, and echoed sensitive assignments", () => {
  const root = fixtureRoot();
  try {
    const databaseSecret = ["HEXSHIELD", "DB", "SECRET"].join("_");
    const literal = ["unsafe", "literal"].join("-");
    writeFinding(root, suspectedFinding({
      status: "REPRODUCING",
      reproduction_environment: "Disposable localhost fixture.",
      reproduction_commands: [
        `${databaseSecret}="${literal}" node --test test/security-regression.test.js`,
        `${databaseSecret}="$(date +%s)" node --test test/security-regression.test.js`,
        `${databaseSecret}="$(openssl rand -hex 32)" && echo "$${databaseSecret}"`,
      ],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.equal(
      result.issues.filter((issue) => /contains an unredacted sensitive assignment/.test(issue)).length,
      3,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator accepts complete independently retested closure evidence", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, closedFinding());
    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, true, result.issues.join("\n"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator permits explicit CVSS non-applicability for a reliability defect", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, closedFinding({
      classification: "CONFIRMED_RELIABILITY_DEFECT",
      cvss_vector: "",
      cvss_score: null,
      cvss_not_applicable_reason: "The defect is local portability behavior without an adversarial security impact.",
    }));
    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, true, result.issues.join("\n"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator requires honest deployment and recovery metadata while keeping ATT&CK optional", () => {
  const validRoot = fixtureRoot();
  const invalidRoot = fixtureRoot();
  try {
    const valid = suspectedFinding({ mitre_attack: ["T1190", "T1552.001"] });
    writeFinding(validRoot, valid);
    const validResult = validateSecurityFindingEvidence({ root: validRoot, commitExists: () => true });
    assert.equal(validResult.ok, true, validResult.issues.join("\n"));

    const invalid = suspectedFinding({ mitre_attack: ["TA0001"] });
    delete invalid.deployment_assumptions;
    delete invalid.recovery_complexity;
    writeFinding(invalidRoot, invalid);
    const invalidResult = validateSecurityFindingEvidence({ root: invalidRoot, commitExists: () => true });
    assert.equal(invalidResult.ok, false);
    const issues = invalidResult.issues.join("\n");
    assert.match(issues, /missing required field deployment_assumptions/);
    assert.match(issues, /missing required field recovery_complexity/);
    assert.match(issues, /mitre_attack\[0\] must use MITRE ATT&CK technique or sub-technique ID syntax/);
  } finally {
    rmSync(validRoot, { recursive: true, force: true });
    rmSync(invalidRoot, { recursive: true, force: true });
  }
});

test("security finding validator requires a non-empty lifecycle history for every record", () => {
  const missingRoot = fixtureRoot();
  const emptyRoot = fixtureRoot();
  try {
    const missing = suspectedFinding();
    delete missing.lifecycle_history;
    writeFinding(missingRoot, missing);
    const missingResult = validateSecurityFindingEvidence({ root: missingRoot, commitExists: () => true });
    assert.equal(missingResult.ok, false);
    assert.match(missingResult.issues.join("\n"), /missing required field lifecycle_history/);
    assert.match(missingResult.issues.join("\n"), /lifecycle_history must be a non-empty array/);

    writeFinding(emptyRoot, suspectedFinding({ lifecycle_history: [] }));
    const emptyResult = validateSecurityFindingEvidence({ root: emptyRoot, commitExists: () => true });
    assert.equal(emptyResult.ok, false);
    assert.match(emptyResult.issues.join("\n"), /lifecycle_history must be a non-empty array/);
  } finally {
    rmSync(missingRoot, { recursive: true, force: true });
    rmSync(emptyRoot, { recursive: true, force: true });
  }
});

test("security finding validator requires strict lifecycle order and current-state termination", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, suspectedFinding({
      status: "REPRODUCING",
      reproduction_environment: "Disposable localhost fixture.",
      reproduction_commands: ["node --test test/security-regression.test.js"],
      lifecycle_history: [
        historyEntry("SUSPECTED", 0, "Security reviewer"),
        historyEntry("REPRODUCING", 0, "Security reviewer"),
        historyEntry("BLOCKED_EXTERNAL", 1, "Security reviewer"),
      ],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /lifecycle_history timestamps must be strictly chronological/);
    assert.match(issues, /lifecycle_history must end at the current status/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator supports explicit correction and reopen transitions", () => {
  const falsePositiveRoot = fixtureRoot();
  const closedRoot = fixtureRoot();
  try {
    writeFinding(falsePositiveRoot, suspectedFinding({
      status: "REPRODUCING",
      reproduction_environment: "Disposable localhost fixture.",
      reproduction_commands: ["node --test test/security-regression.test.js"],
      lifecycle_history: [
        historyEntry("SUSPECTED", 0, "Security reviewer"),
        historyEntry("REPRODUCING", 1, "Security reviewer"),
        historyEntry("FALSE_POSITIVE", 2, "Security reviewer"),
        historyEntry("REOPENED", 3, "Security reviewer"),
        historyEntry("REPRODUCING", 4, "Security reviewer"),
      ],
    }));
    const falsePositiveResult = validateSecurityFindingEvidence({
      root: falsePositiveRoot,
      commitExists: () => true,
    });
    assert.equal(falsePositiveResult.ok, true, falsePositiveResult.issues.join("\n"));

    const reopenedHistory = [
      ...closedFinding().lifecycle_history,
      historyEntry("REOPENED", 9, "Security reviewer"),
      historyEntry("REPRODUCING", 10, "Security reviewer"),
    ];
    writeFinding(closedRoot, closedFinding({
      status: "REPRODUCING",
      verified_at: "2026-08-03T00:00:10Z",
      verified_by_role: "Security reviewer",
      lifecycle_history: reopenedHistory,
    }));
    const closedResult = validateSecurityFindingEvidence({ root: closedRoot, commitExists: () => true });
    assert.equal(closedResult.ok, true, closedResult.issues.join("\n"));
  } finally {
    rmSync(falsePositiveRoot, { recursive: true, force: true });
    rmSync(closedRoot, { recursive: true, force: true });
  }
});

test("security finding validator rejects a terminal correction that skips REOPENED", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, closedFinding({
      status: "REPRODUCING",
      verified_at: "2026-08-03T00:00:09Z",
      verified_by_role: "Security reviewer",
      lifecycle_history: [
        ...closedFinding().lifecycle_history,
        historyEntry("REPRODUCING", 9, "Security reviewer"),
      ],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /lifecycle_history contains a disallowed status transition/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator requires ordered remediation prerequisites", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, closedFinding({
      status: "FIXED_DEV",
      verified_at: "2026-08-03T00:00:05Z",
      verified_by_role: "Implementation engineer",
      lifecycle_history: [
        historyEntry("SUSPECTED", 0, "Security reviewer"),
        historyEntry("REPRODUCING", 1, "Security reviewer"),
        historyEntry("CONFIRMED", 2, "Security reviewer"),
        historyEntry("BLOCKED_EXTERNAL", 3, "Security reviewer"),
        historyEntry("FIXING", 4, "Implementation engineer"),
        historyEntry("FIXED_DEV", 5, "Implementation engineer"),
      ],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /FIXED_DEV lifecycle_history lacks FIX_PLANNED ordered prerequisite/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator requires an executed failed-retest result", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, closedFinding({
      status: "RETEST_FAILED",
      verified_at: "2026-08-03T00:00:07Z",
      lifecycle_history: [
        ...closedFinding().lifecycle_history.slice(0, 7),
        historyEntry("RETEST_FAILED", 7, "Independent retest reviewer"),
      ],
      retest_results: ["PENDING: adversarial retest has not run"],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /retest_results lacks an executed result/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator forbids unproven classification after confirmation", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, closedFinding({
      classification: "UNPROVEN_SECURITY_CLAIM",
      status: "FIXED_DEV",
      verified_at: "2026-08-03T00:00:05Z",
      verified_by_role: "Implementation engineer",
      lifecycle_history: closedFinding().lifecycle_history.slice(0, 6),
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /UNPROVEN_SECURITY_CLAIM cannot occupy a confirmed-or-later lifecycle state/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator accepts explicit, authorized, time-bounded risk acceptance", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, acceptedRiskFinding());
    const result = validateSecurityFindingEvidence({
      root,
      commitExists: () => true,
      now: "2026-08-03T00:00:00Z",
    });
    assert.equal(result.ok, true, result.issues.join("\n"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator rejects unauthorised, uncompensated, or expired risk acceptance", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, acceptedRiskFinding({
      risk_acceptance: {
        authorized_by: "",
        authorized_role: "",
        rationale: "",
        compensating_controls: [],
        review_at: "2026-08-02T00:00:00Z",
      },
    }));
    const result = validateSecurityFindingEvidence({
      root,
      commitExists: () => true,
      now: "2026-08-03T00:00:00Z",
    });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /risk_acceptance\.authorized_by/);
    assert.match(issues, /risk_acceptance\.authorized_role/);
    assert.match(issues, /risk_acceptance\.rationale/);
    assert.match(issues, /risk_acceptance\.compensating_controls/);
    assert.match(issues, /review_at must be later than verified_at/);
    assert.match(issues, /risk acceptance is expired/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator rejects ACCEPTED_RISK without an authorization record", () => {
  const root = fixtureRoot();
  try {
    const finding = acceptedRiskFinding();
    delete finding.risk_acceptance;
    delete finding.lifecycle_history;
    writeFinding(root, finding);
    const result = validateSecurityFindingEvidence({
      root,
      commitExists: () => true,
      now: "2026-08-03T00:00:00Z",
    });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /ACCEPTED_RISK status requires a risk_acceptance object/);
    assert.match(result.issues.join("\n"), /missing required field lifecycle_history/);
    assert.match(result.issues.join("\n"), /lifecycle_history must be a non-empty array/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator rejects unsupported and scanner-only closure", () => {
  const root = fixtureRoot();
  try {
    const finding = closedFinding({
      reproduction_commands: ["npm audit --omit=dev"],
      retest_commands: ["trivy fs ."],
      fix_commits: ["abcdef0"],
      verified_by_role: "Implementation engineer",
      retest_results: ["TOOLING_UNAVAILABLE scanner passed"],
      lifecycle_history: [
        historyEntry("SUSPECTED", 0, "Security reviewer"),
        historyEntry("CLOSED", 1, "Implementation engineer"),
      ],
    });
    writeFinding(root, finding);

    const result = validateSecurityFindingEvidence({ root, commitExists: () => false });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /does not identify an existing commit/);
    assert.match(issues, /independent retest reviewer role/);
    assert.match(issues, /records unavailable tooling as passed/);
    assert.match(issues, /scanner commands alone/);
    assert.match(issues, /disallowed status transition/);
    assert.match(issues, /lacks INDEPENDENT_RETEST/);
    assert.match(issues, /lacks RETEST_PASSED/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator requires negative regression reference and executed result after a fix", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, closedFinding({
      tests_required: ["Positive authorization workflow"],
      retest_commands: ["node --test test/security-regression.test.js"],
      regression_results: ["PASS: the positive workflow completed."],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /requires an explicit negative regression reference/);
    assert.match(issues, /requires an explicit executed negative regression result/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator rejects a target document as fixed implementation proof", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, closedFinding({
      affected_paths: ["docs/security/SECURITY_TEST_MATRIX.md"],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /target documentation cannot serve as implementation proof/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator rejects unavailable-pass and fixture-runtime overclaims", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, suspectedFinding({
      observed_result: "TOOLING_UNAVAILABLE scanner PASS",
      detection_result: "RUNTIME_EVIDENCE.",
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    const issues = result.issues.join("\n");
    assert.match(issues, /observed_result represents unavailable tooling as passed/);
    assert.match(issues, /detection_result represents mock or fixture evidence as runtime, live, production, or QA_FULL evidence/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator permits explicit negative evidence boundaries", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, suspectedFinding({
      observed_result: "The unavailable scanner was not recorded as passed.",
      detection_result: "The fixture is not runtime or live evidence.",
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, true, result.issues.join("\n"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator enforces external blockers and safe command boundaries", () => {
  const root = fixtureRoot();
  try {
    writeFinding(root, suspectedFinding({
      status: "BLOCKED_EXTERNAL",
      verified_at: "2026-08-03T00:00:00Z",
      verified_by_role: "Security reviewer",
      external_blockers: [],
      reproduction_commands: ["docker system prune"],
      affected_paths: ["../../outside-repository"],
    }));

    const result = validateSecurityFindingEvidence({ root, commitExists: () => true });
    assert.equal(result.ok, false);
    assert.match(result.issues.join("\n"), /requires non-empty external_blockers/);
    assert.match(result.issues.join("\n"), /repository-relative and traversal-free/);
    assert.match(result.issues.join("\n"), /forbidden broad Docker cleanup command/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("security finding validator reports absent campaign evidence explicitly", () => {
  const root = mkdtempSync(join(tmpdir(), "hexshield-security-finding-empty-"));
  try {
    const missing = validateSecurityFindingEvidence({ root });
    assert.equal(missing.ok, false);
    assert.match(missing.issues.join("\n"), /missing security finding evidence directory/);

    const optional = validateSecurityFindingEvidence({
      root,
      requireDirectory: false,
      requireFindings: false,
    });
    assert.equal(optional.ok, true, optional.issues.join("\n"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function fixtureRoot() {
  const root = mkdtempSync(join(tmpdir(), "hexshield-security-finding-"));
  mkdirSync(join(root, "evidence", "security", "findings"), { recursive: true });
  return root;
}

function writeFinding(root, finding, fileName = `${finding.finding_id}.json`) {
  writeFileSync(
    join(root, "evidence", "security", "findings", fileName),
    `${JSON.stringify(finding, null, 2)}\n`,
  );
}

function suspectedFinding(overrides = {}) {
  const finding = {
    finding_id: "HS-SEC-0001",
    title: "Synthetic trust-boundary assessment",
    classification: "UNPROVEN_SECURITY_CLAIM",
    severity: "P2_MEDIUM",
    cvss_version: "4.0",
    cvss_vector: "",
    cvss_score: null,
    business_impact: "Impact is under evidence-driven assessment.",
    affected_assets: ["Synthetic workload identity"],
    affected_components: ["Test fixture"],
    trust_boundary: "Local test client to fixture",
    cwe: [],
    capec: [],
    owasp_asvs: [],
    owasp_api_top10: [],
    wstg: [],
    stride: ["Spoofing"],
    mitre_attack: [],
    attack_preconditions: ["Authorized local repository access"],
    deployment_assumptions: ["Disposable localhost-only fixture; production reachability is not assumed."],
    reproduction_environment: "",
    reproduction_commands: [],
    observed_result: "",
    expected_secure_result: "The boundary rejects unauthorized input.",
    exploitability: "",
    blast_radius: "",
    detection_result: "",
    recovery_complexity: "Recovery evidence remains under assessment.",
    root_cause: "",
    affected_paths: ["test/fixtures/example.json"],
    proposed_fix: "",
    tests_required: [],
    status: "SUSPECTED",
    fix_commits: [],
    retest_commands: [],
    retest_results: [],
    regression_results: [],
    residual_risk: "",
    external_blockers: [],
    verified_at: "",
    verified_by_role: "",
    ...overrides,
  };
  if (!Object.hasOwn(overrides, "lifecycle_history")) {
    finding.lifecycle_history = defaultLifecycleHistory(finding.status);
  }
  return finding;
}

function defaultLifecycleHistory(status) {
  const statuses = status === "BLOCKED_EXTERNAL"
    ? ["SUSPECTED", "REPRODUCING", "BLOCKED_EXTERNAL"]
    : status === "REPRODUCING"
      ? ["SUSPECTED", "REPRODUCING"]
      : ["SUSPECTED"];
  return statuses.map((lifecycleStatus, index) =>
    historyEntry(lifecycleStatus, index, "Security reviewer"));
}

function acceptedRiskFinding(overrides = {}) {
  return closedFinding({
    status: "ACCEPTED_RISK",
    fix_commits: [],
    retest_commands: [],
    retest_results: [],
    regression_results: [],
    residual_risk: "The bounded local fixture risk remains until the authorization review date.",
    verified_at: "2026-08-03T00:00:03Z",
    verified_by_role: "Security risk owner",
    risk_acceptance: {
      authorized_by: "Synthetic risk owner",
      authorized_role: "Authorized product security owner",
      rationale: "The bounded fixture cannot reach production and remediation is scheduled.",
      compensating_controls: [
        "Keep the fixture loopback-only and deny production credentials.",
      ],
      review_at: "2099-08-03T00:00:00Z",
    },
    lifecycle_history: [
      historyEntry("SUSPECTED", 0, "Security reviewer"),
      historyEntry("REPRODUCING", 1, "Security reviewer"),
      historyEntry("CONFIRMED", 2, "Security reviewer"),
      historyEntry("ACCEPTED_RISK", 3, "Authorized product security owner"),
    ],
    ...overrides,
  });
}

function closedFinding(overrides = {}) {
  return suspectedFinding({
    classification: "CONFIRMED_SECURITY_WEAKNESS",
    severity: "P2_MEDIUM",
    cvss_vector: "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    cvss_score: 4.8,
    business_impact: "A local caller could cross the intended fixture boundary.",
    affected_assets: ["Synthetic workload identity"],
    affected_components: ["Test fixture"],
    trust_boundary: "Local test client to fixture",
    cwe: ["CWE-284"],
    capec: ["CAPEC-122"],
    owasp_asvs: [],
    owasp_api_top10: ["API5:2023"],
    wstg: [],
    stride: ["Elevation of Privilege"],
    attack_preconditions: ["Authorized local access to the bounded fixture"],
    reproduction_environment: "Disposable localhost-only fixture.",
    reproduction_commands: ["node --test test/security-regression.test.js"],
    observed_result: "The pre-fix fixture accepted the unauthorized request.",
    expected_secure_result: "The fixture rejects the unauthorized request.",
    exploitability: "Requires local access to the fixture endpoint.",
    blast_radius: "Limited to the disposable fixture.",
    detection_result: "The denial is recorded without credential material.",
    root_cause: "The fixture omitted an authorization guard.",
    affected_paths: ["test/fixtures/example.json"],
    proposed_fix: "Enforce the guard before processing the request.",
    tests_required: ["Negative authorization regression"],
    status: "CLOSED",
    fix_commits: ["abcdef0"],
    retest_commands: ["node --test test/security-regression.test.js"],
    retest_results: ["PASS: the original unauthorized request was rejected."],
    regression_results: ["PASS: the adversarial negative regression completed."],
    residual_risk: "External production qualification remains separate.",
    verified_at: "2026-08-03T00:00:08Z",
    verified_by_role: "Independent retest reviewer",
    lifecycle_history: [
      historyEntry("SUSPECTED", 0, "Security reviewer"),
      historyEntry("REPRODUCING", 1, "Security reviewer"),
      historyEntry("CONFIRMED", 2, "Security reviewer"),
      historyEntry("FIX_PLANNED", 3, "Security architect"),
      historyEntry("FIXING", 4, "Implementation engineer"),
      historyEntry("FIXED_DEV", 5, "Implementation engineer"),
      historyEntry("INDEPENDENT_RETEST", 6, "Independent retest reviewer"),
      historyEntry("RETEST_PASSED", 7, "Independent retest reviewer"),
      historyEntry("CLOSED", 8, "Independent retest reviewer"),
    ],
    ...overrides,
  });
}

function historyEntry(status, seconds, role) {
  return {
    status,
    changed_at: `2026-08-03T00:00:${String(seconds).padStart(2, "0")}Z`,
    changed_by_role: role,
    rationale: `Recorded ${status} evidence state.`,
  };
}
