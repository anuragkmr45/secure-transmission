#!/usr/bin/env node
import { spawnSync } from "node:child_process";

const rendered = spawnSync("docker", ["compose", "-f", "deploy/compose/docker-compose.yml", "--profile", "*", "config", "--format", "json"], {
  encoding: "utf8",
  env: {
    ...process.env,
    HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "compose-validation-placeholder",
  },
  maxBuffer: 10 * 1024 * 1024,
});
if (rendered.status !== 0) {
  result("BLOCKED", [{ service: "compose", issues: ["Docker Compose configuration unavailable"] }], 2);
} else {
  const compose = JSON.parse(rendered.stdout);
  const findings = [];
  for (const [name, service] of Object.entries(compose.services ?? {})) {
    const issues = [];
    const labels = service.labels ?? {};
    if (!service.user && !labels["com.hexshield.security.runtime-user"]) {
      issues.push("explicit non-root user missing");
    }
    if (service.read_only !== true) {
      issues.push("read-only root filesystem missing");
    }
    if (!(service.cap_drop ?? []).includes("ALL") && !labels["com.hexshield.security.capability-exception"]) {
      issues.push("cap_drop ALL missing");
    }
    const addedCapabilities = [...(service.cap_add ?? [])].sort();
    const allowedCapabilities = name === "hexshield-pki-init"
      ? ["CHOWN", "DAC_OVERRIDE", "FOWNER"]
      : [];
    if (JSON.stringify(addedCapabilities) !== JSON.stringify(allowedCapabilities.sort())) {
      issues.push(`unexpected capability additions: ${addedCapabilities.join(",") || "none"}`);
    }
    if (!(service.security_opt ?? []).includes("no-new-privileges:true")) {
      issues.push("no-new-privileges missing");
    }
    if (!service.deploy?.resources?.limits?.memory) {
      issues.push("memory limit missing");
    }
    if (service.privileged === true || service.network_mode === "host") {
      issues.push("privileged or host-network mode forbidden");
    }
    if ((service.volumes ?? []).some((volume) => String(volume.source ?? volume).includes("/var/run/docker.sock"))) {
      issues.push("Docker socket mount forbidden");
    }
    for (const port of service.ports ?? []) {
      const hostIp = port.host_ip ?? "";
      if (hostIp && hostIp !== "127.0.0.1" && hostIp !== "::1") {
        issues.push("published port is not loopback-bound");
      }
    }
    if (issues.length > 0) {
      findings.push({ service: name, issues });
    }
  }
  result(findings.length === 0 ? "PASSED" : "FAILED", findings, findings.length === 0 ? 0 : 1);
}

function result(classification, findings, exitCode) {
  process.stdout.write(`${JSON.stringify({
    schema_version: 1,
    classification,
    findings,
    contains_runtime_envoy_evidence: false,
    contains_human_qa_signoff: false,
    production_gate_eligible: false,
  }, null, 2)}\n`);
  process.exit(exitCode);
}
