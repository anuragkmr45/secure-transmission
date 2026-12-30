#!/usr/bin/env node
import { spawn } from "node:child_process";

const commands = [
  ["contract", process.execPath, ["scripts/qa/api-contract-check.mjs"]],
  ["public-api-sequence", process.execPath, ["--test", "test/control-plane.test.js", "test/api-probe-security.test.js", "test/cp4-auth.test.js", "test/cp4-runtime-policy.test.js"]],
  ["contract-negative", process.execPath, ["--test", "test/api-contract-negative.test.js"]],
];

const results = [];
for (const [id, command, args] of commands) {
  const result = await run(id, command, args);
  results.push(result);
  if (!result.ok) {
    break;
  }
}

const output = {
  ok: results.length === commands.length && results.every((result) => result.ok),
  classification: "LOCAL_DEVELOPER_API_SEQUENCE",
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  production_ready_claim: false,
  results,
};
console.log(JSON.stringify(sanitizeReport(output), null, 2));
process.exitCode = output.ok ? 0 : 1;

function run(id, command, args) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { stdio: ["ignore", "pipe", "pipe"] });
    const stdout = [];
    const stderr = [];
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    child.stderr.on("data", (chunk) => stderr.push(chunk));
    child.on("close", (code, signal) => resolve({
      id,
      command: [command, ...args].join(" "),
      ok: code === 0,
      exit_code: code,
      signal,
      stdout: redactAndLimit(Buffer.concat(stdout).toString("utf8")),
      stderr: redactAndLimit(Buffer.concat(stderr).toString("utf8")),
    }));
    child.on("error", (error) => resolve({
      id,
      command: [command, ...args].join(" "),
      ok: false,
      error: redactAndLimit(error.message),
    }));
  });
}

function sanitizeReport(value) {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeReport(item));
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, sanitizeReport(item)]));
  }
  if (typeof value === "string") {
    return redactSensitive(value);
  }
  return value;
}

function redactAndLimit(value) {
  const redacted = redactSensitive(String(value ?? "")).trim();
  return redacted.length > 4000 ? redacted.slice(-4000) : redacted;
}

function redactSensitive(value) {
  return String(value ?? "")
    .replace(/-----BEGIN [^-]+PRIVATE KEY-----[\s\S]*?-----END [^-]+PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]")
    .replace(/"((?:authorization|cookie|set-cookie|client_secret|password|token|secret|private_key|access_token))"\s*:\s*"[^"]*"/gi, "\"$1\":\"[REDACTED]\"")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/g, "Bearer [REDACTED]")
    .replace(/\b(authorization|cookie|set-cookie|client_secret|password|token|secret|private_key|access_token)\b\s*[:=]\s*[^,\s}]+/gi, "$1=[REDACTED]")
    .replace(/_acme-challenge\.[^\s"]+\s+TXT\s+"[^"]+"/gi, "_acme-challenge.[REDACTED] TXT [REDACTED]");
}
