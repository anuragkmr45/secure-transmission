#!/usr/bin/env node
import { spawnSync } from "node:child_process";

const gate = process.argv[2] ?? "security";
const commands = gateCommands(gate);
const startedAt = new Date().toISOString();
const results = [];

for (const command of commands) {
  const result = spawnSync(command.file, command.args, {
    cwd: process.cwd(),
    encoding: "utf8",
    env: process.env,
    maxBuffer: 20 * 1024 * 1024,
  });
  const classification = result.error
    ? result.error.code === "ENOENT" ? "BLOCKED" : "FAILED"
    : result.status === 0 ? "PASSED" : "FAILED";
  results.push({
    command: [command.file, ...command.args].join(" "),
    classification,
    exit_code: result.status,
    output_tail: safeTail(`${result.stdout ?? ""}\n${result.stderr ?? ""}`),
  });
  if (classification !== "PASSED") {
    break;
  }
}

const classification = results.every((result) => result.classification === "PASSED")
  ? "PASSED"
  : results.some((result) => result.classification === "BLOCKED") ? "BLOCKED" : "FAILED";
process.stdout.write(`${JSON.stringify({
  schema_version: 1,
  gate,
  classification,
  started_at: startedAt,
  completed_at: new Date().toISOString(),
  results,
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  production_gate_eligible: false,
}, null, 2)}\n`);
process.exitCode = classification === "PASSED" ? 0 : classification === "BLOCKED" ? 2 : 1;

function gateCommands(name) {
  const test = (...files) => ({ file: process.execPath, args: ["--test", ...files] });
  const npm = (...args) => ({ file: process.platform === "win32" ? "npm.cmd" : "npm", args });
  const gates = {
    m1: [
      test("test/api-probe-security.test.js", "test/xds-sds-security.test.js", "test/oidc-flow.test.js", "test/cp3-gateway.test.js", "test/cp4-auth.test.js", "test/cp4-policy.test.js", "test/cp2-pki.test.js"),
      npm("run", "secret-scan"),
    ],
    m2: [
      npm("run", "qa:worker:runtime"),
      npm("run", "qa:restore:runtime"),
      test("test/xds-sds-security.test.js", "test/cp3-gateway.test.js", "test/cp5-certificate-lifecycle.test.js"),
      npm("run", "secret-scan"),
    ],
    m3: [
      test("test/control-plane.test.js", "test/security-performance.test.js", "test/cp6-observability.test.js"),
      npm("run", "secret-scan"),
    ],
    m4: [
      npm("test"),
      npm("run", "lint"),
      npm("run", "fmt"),
      npm("run", "secret-scan"),
      npm("run", "qa:browser:full"),
      npm("run", "qa:docker:hardening"),
      npm("run", "qa:supply-chain"),
      npm("run", "tracker:validate"),
    ],
    security: [
      test("test/api-probe-security.test.js", "test/xds-sds-security.test.js", "test/oidc-flow.test.js", "test/cp3-gateway.test.js", "test/cp4-auth.test.js", "test/cp4-policy.test.js", "test/cp2-pki.test.js"),
      npm("run", "secret-scan"),
    ],
    failure: [npm("run", "cp6:failure-regression-smoke")],
  };
  if (!gates[name]) {
    throw new Error(`unknown SP gate ${name}`);
  }
  return gates[name];
}

function safeTail(output) {
  return output
    .replaceAll(/(authorization|bearer|token|secret|password|private[_ -]?key|dns01[_ -]?value)[=: ]+[^\s]+/gi, "$1=REDACTED")
    .split("\n")
    .filter(Boolean)
    .slice(-20)
    .join("\n");
}
