#!/usr/bin/env node
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const commandTimeoutMs = Number(process.env.HEXSHIELD_CP6_FAILURE_GATE_TIMEOUT_MS ?? 180000);

const gates = [
  {
    id: "dns_and_dns01_failures",
    command: "node",
    args: ["--test", "test/dns.test.js", "test/hexdns.test.js", "test/cert-dry-run.test.js"],
    coverage: [
      "non-ACME DNS names rejected",
      "non-TXT DNS-01 requests rejected",
      "broad HexDNS scopes rejected",
      "propagated=false treated as failed self-check",
      "DNS-01 validation failure cleanup path covered",
    ],
  },
  {
    id: "gateway_backend_identity_failures",
    command: "node",
    args: ["--test", "test/cp3-gateway.test.js"],
    coverage: [
      "wrong backend DNS SAN rejected",
      "expired backend certificate rejected",
      "untrusted backend chain rejected",
      "wrong SPIFFE URI SAN rejected",
      "bad SDS/xDS generation and replay rejected",
    ],
  },
  {
    id: "identity_policy_failures",
    command: "node",
    args: ["--test", "test/cp4-auth.test.js", "test/cp4-policy.test.js", "test/cp4-runtime-policy.test.js"],
    coverage: [
      "CSRF/session expiry/revocation fail closed",
      "OIDC token issuer/audience/nonce/expiry validation covered",
      "OPA signed bundle tamper/stale/expired states fail closed",
      "role/MFA/device policy denials covered",
    ],
  },
  {
    id: "certificate_lifecycle_failures",
    command: "node",
    args: ["--test", "test/cp5-certificate-lifecycle.test.js"],
    coverage: [
      "renewal payload without new-key overlap fails closed",
      "renewal issuance retryable failure path covered",
      "revoked and expired certificates block activation",
      "unknown or stale trust-bundle versions rejected",
      "unsafe material failure requires forward recovery",
    ],
  },
  {
    id: "release_integrity_failures",
    command: "node",
    args: ["--test", "test/cp6-release-integrity.test.js"],
    coverage: [
      "unauthorized rollback rejected",
      "explicit rollback target required",
      "signed manifest tamper rejected",
      "provenance hash mismatch rejected",
    ],
  },
];

try {
  const results = [];
  for (const gate of gates) {
    results.push(await runGate(gate));
  }
  const ok = results.every((result) => result.status === "PASSED");
  console.log(JSON.stringify(redactObject({
    ok,
    classification: ok ? "IMPLEMENTED_AND_DEV_VERIFIED" : "IMPLEMENTED_NOT_DEV_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_failure_regression_evidence: true,
    contains_automated_qa_evidence: true,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    gates: results,
    external_gates: [
      {
        id: "live_hexdns_failure_evidence",
        status: "BLOCKED_EXTERNAL",
        reason: "Live HexDNS endpoint, scoped token-file credentials, trust material, authoritative evidence, and approval inputs are not available.",
      },
      {
        id: "human_qa_uat",
        status: "QA_SIGNOFF_PENDING",
        reason: "Independent QA/UAT signoff has not been supplied.",
      },
    ],
    limitations: [
      "This is local automated failure-regression evidence, not independent QA, UAT, live HexDNS evidence, or production readiness.",
      "Skipped or blocked external gates are reported separately and are not converted into passed gates.",
    ],
  }), null, 2));
  process.exitCode = ok ? 0 : 1;
} catch (error) {
  console.log(JSON.stringify(redactObject({
    ok: false,
    classification: "IMPLEMENTED_NOT_DEV_VERIFIED",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    error: {
      name: error.name,
      message: redactSensitive(error.message),
      stdout: limitText(redactSensitive(error.stdout ?? "")),
      stderr: limitText(redactSensitive(error.stderr ?? "")),
    },
  }), null, 2));
  process.exitCode = 1;
}

async function runGate(gate) {
  const started = Date.now();
  try {
    const { stdout, stderr } = await execFileAsync(gate.command, gate.args, {
      cwd: repoRoot,
      env: process.env,
      timeout: commandTimeoutMs,
      maxBuffer: 20 * 1024 * 1024,
    });
    return {
      id: gate.id,
      status: "PASSED",
      command: renderCommand(gate.command, gate.args),
      duration_ms: Date.now() - started,
      coverage: gate.coverage,
      stdout_excerpt: summarizeSuccess(stdout),
      stderr_excerpt: summarizeSuccess(stderr),
    };
  } catch (error) {
    return {
      id: gate.id,
      status: "FAILED",
      command: renderCommand(gate.command, gate.args),
      duration_ms: Date.now() - started,
      coverage: gate.coverage,
      error: {
        code: error.code ?? null,
        message: redactSensitive(error.message),
        stdout_excerpt: limitText(redactSensitive(error.stdout ?? "")),
        stderr_excerpt: limitText(redactSensitive(error.stderr ?? "")),
      },
    };
  }
}

function renderCommand(command, args) {
  return [command, ...args].join(" ");
}

function summarizeSuccess(text) {
  const safe = redactSensitive(text ?? "").trim();
  if (!safe) {
    return "";
  }
  const lines = safe.split(/\r?\n/).filter(Boolean);
  return limitText(lines.slice(-8).join("\n"));
}

function limitText(text) {
  return text.length > 2000 ? `${text.slice(0, 2000)}...` : text;
}
