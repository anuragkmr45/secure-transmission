import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";

const prrFile = new URL("../docs/ga/PRODUCTION_READINESS_REVIEW.md", import.meta.url).pathname;
const goNoGoFile = new URL("../docs/ga/GO_NO_GO_RECORD.md", import.meta.url).pathname;
const evidenceFile = new URL(
  "../evidence/ga-readiness/ga-002-production-readiness-review.json",
  import.meta.url,
).pathname;
const readinessFile = new URL(
  "../evidence/ga-readiness/ga-readiness.template.json",
  import.meta.url,
).pathname;

test("S17C PRR packet covers production readiness responsibilities", () => {
  const text = readFileSync(prrFile, "utf8");
  const requiredTerms = [
    "operational ownership",
    "support path",
    "rollback",
    "go/no-go",
    "air-gap",
    "release signing",
    "isolated install",
    "HTTPS/TLS",
    "mTLS",
    "HexDNS",
    "Manager API",
    "PowerDNS",
    "HexDNS PostgreSQL",
    "zone-file",
  ];

  for (const term of requiredTerms) {
    assert.match(text, new RegExp(escapeRegExp(term), "i"), `missing PRR term: ${term}`);
  }

  assert.match(text, /S17C is ready for product and SRE owner review/);
  assert.match(text, /no-go for GA until the open no-go items have evidence/i);
  assert.doesNotMatch(text, /\|\s*NG-[0-9]+\s*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|\s*CLOSED\s*\|/);
});

test("S17C go/no-go record keeps launch approval pending", () => {
  const text = readFileSync(goNoGoFile, "utf8");

  assert.match(text, /PENDING_OWNER_REVIEW/);
  assert.match(text, /NO_GO_UNTIL_GA_BLOCKERS_CLOSE/);
  assert.match(text, /direct PowerDNS, HexDNS PostgreSQL, or zone-file access/);
  assert.match(text, /does not claim `QA_FULL`/);
  assert.doesNotMatch(text, /\|\s*Decision\s*\|\s*GO\s*\|/);
});

test("S17C evidence marks GA-002 QA pending with open no-go items", () => {
  const evidence = JSON.parse(readFileSync(evidenceFile, "utf8"));
  const readiness = JSON.parse(readFileSync(readinessFile, "utf8"));
  const ga002 = readiness.gates.find((gate) => gate.id === "GA-002");

  assert.equal(evidence.kind, "hexshield-production-readiness-review");
  assert.equal(evidence.gate_id, "GA-002");
  assert.equal(evidence.status, "QA_PENDING");
  assert.equal(evidence.qa_full_claimed, false);
  assert.equal(evidence.prr_owner_signoff, false);
  assert.equal(evidence.go_no_go_decision, "PENDING_OWNER_REVIEW");
  assert.ok(evidence.open_no_go_items.includes("NG-001"));
  assert.ok(evidence.open_no_go_items.includes("NG-008"));
  assert.equal(ga002.status, "QA_PENDING");
  assert.ok(ga002.evidence_files.includes("docs/ga/PRODUCTION_READINESS_REVIEW.md"));
  assert.ok(ga002.blockers.includes("PRR owner signoff not complete"));
});

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
