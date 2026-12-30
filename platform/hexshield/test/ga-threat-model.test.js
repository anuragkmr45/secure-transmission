import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";

const threatModelFile = new URL("../docs/ga/THREAT_MODEL.md", import.meta.url).pathname;
const riskRegisterFile = new URL("../docs/ga/RESIDUAL_RISK_REGISTER.md", import.meta.url).pathname;
const evidenceFile = new URL(
  "../evidence/ga-readiness/ga-001-threat-model-review.json",
  import.meta.url,
).pathname;
const readinessFile = new URL(
  "../evidence/ga-readiness/ga-readiness.template.json",
  import.meta.url,
).pathname;

test("S17B threat model covers required HexShield threat areas", () => {
  const text = readFileSync(threatModelFile, "utf8");
  const requiredTerms = [
    "HexDNS",
    "Manager API",
    "PowerDNS",
    "HexDNS PostgreSQL",
    "zone-file",
    "DNS-01",
    "step-ca",
    "mTLS",
    "private keys",
    "redaction",
    "air-gap",
    "device",
    "audit",
  ];

  for (const term of requiredTerms) {
    assert.match(text, new RegExp(escapeRegExp(term), "i"), `missing threat area: ${term}`);
  }

  assert.match(text, /S17B is ready for security owner review/);
  assert.doesNotMatch(text, /QA_FULL.*claimed/i);
});

test("S17B residual risk register tracks P0 and P1 risks without acceptance", () => {
  const text = readFileSync(riskRegisterFile, "utf8");

  assert.match(text, /RR-001/);
  assert.match(text, /RR-008/);
  assert.match(text, /Historical scope notice/);
  assert.match(text, /docs\/security\/RESIDUAL_RISK_REGISTER\.md/);
  assert.match(text, /SEC-M1 opened additional items/i);
  assert.doesNotMatch(text, /There are no\s+known untracked P0\/P1 residual risks/i);
  assert.doesNotMatch(text, /\|\s*RR-[0-9]+\s*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|\s*ACCEPTED\s*\|/);
});

test("S17B evidence keeps security owner signoff and QA_FULL pending", () => {
  const evidence = JSON.parse(readFileSync(evidenceFile, "utf8"));
  const readiness = JSON.parse(readFileSync(readinessFile, "utf8"));
  const ga001 = readiness.gates.find((gate) => gate.id === "GA-001");

  assert.equal(evidence.kind, "hexshield-threat-model-review");
  assert.equal(evidence.gate_id, "GA-001");
  assert.equal(evidence.status, "QA_PENDING");
  assert.equal(evidence.qa_full_claimed, false);
  assert.equal(evidence.security_owner_signoff, false);
  assert.deepEqual(evidence.untracked_p0_p1_risks, []);
  assert.equal(ga001.status, "QA_PENDING");
  assert.ok(ga001.evidence_files.includes("docs/ga/THREAT_MODEL.md"));
  assert.ok(ga001.blockers.includes("security owner review not complete"));
});

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
