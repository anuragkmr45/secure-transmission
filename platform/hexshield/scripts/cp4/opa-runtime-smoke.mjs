#!/usr/bin/env node
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const execFileAsync = promisify(execFile);
const containerName = process.env.HEXSHIELD_CP4_OPA_CONTAINER ?? "hexshield-cp4-opa-smoke";
const port = Number(process.env.HEXSHIELD_CP4_OPA_PORT ?? 18181);
const image = process.env.HEXSHIELD_CP4_OPA_IMAGE
  ?? "openpolicyagent/opa:1.11.1-static@sha256:81f591a7d2173fd8db7bbdcc266f3410c725eb5e8954662dc07df7c6181d3df6";
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const policyDir = resolve(root, "policies/opa");
const workloadIdentity = "spiffe://hexshield.test/ns/platform/sa/operator";
const allowedWorkloadIdentities = [workloadIdentity];

let started = false;
try {
  await cleanupExisting();
  await docker([
    "run",
    "--rm",
    "-d",
    "--name",
    containerName,
    "-p",
    `127.0.0.1:${port}:8181`,
    "-v",
    `${policyDir}:/policy:ro`,
    "--security-opt",
    "no-new-privileges:true",
    image,
    "run",
    "--server",
    "--addr",
    "0.0.0.0:8181",
    "/policy/hexshield.rego",
  ]);
  started = true;
  await waitForOpa();
  const allowed = await queryOpa("/v1/data/hexshield/authz/allow", {
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    device_revoked: false,
    workload_identity: workloadIdentity,
    allowed_workload_identities: allowedWorkloadIdentities,
  });
  const roleDenied = await queryOpa("/v1/data/hexshield/authz/deny_reason", {
    roles: ["viewer"],
    mfa_level: "mfa",
    device_managed: true,
    device_revoked: false,
    workload_identity: workloadIdentity,
    allowed_workload_identities: allowedWorkloadIdentities,
  });
  const mfaDenied = await queryOpa("/v1/data/hexshield/authz/deny_reason", {
    roles: ["operator"],
    mfa_level: "none",
    device_managed: true,
    device_revoked: false,
    workload_identity: workloadIdentity,
    allowed_workload_identities: allowedWorkloadIdentities,
  });
  const revokedDenied = await queryOpa("/v1/data/hexshield/authz/deny_reason", {
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    device_revoked: true,
    workload_identity: workloadIdentity,
    allowed_workload_identities: allowedWorkloadIdentities,
  });
  const missingWorkloadDenied = await queryOpa("/v1/data/hexshield/authz/deny_reason", {
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    device_revoked: false,
    allowed_workload_identities: allowedWorkloadIdentities,
  });
  const mismatchedWorkloadDenied = await queryOpa("/v1/data/hexshield/authz/deny_reason", {
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    device_revoked: false,
    workload_identity: "spiffe://hexshield.test/ns/platform/sa/other",
    allowed_workload_identities: allowedWorkloadIdentities,
  });
  const ok = allowed.result === true &&
    roleDenied.result === "ROLE_MISSING" &&
    mfaDenied.result === "MFA_REQUIRED" &&
    revokedDenied.result === "DEVICE_REVOKED" &&
    missingWorkloadDenied.result === "WORKLOAD_IDENTITY_REQUIRED" &&
    mismatchedWorkloadDenied.result === "WORKLOAD_IDENTITY_NOT_ALLOWED";
  console.log(JSON.stringify({
    ok,
    mode: "LOCAL_OPA_RUNTIME",
    image,
    container_name: containerName,
    allow_result: allowed.result,
    role_denial: roleDenied.result,
    mfa_denial: mfaDenied.result,
    revoked_denial: revokedDenied.result,
    workload_required_denial: missingWorkloadDenied.result,
    workload_mismatch_denial: mismatchedWorkloadDenied.result,
    contains_local_opa_runtime_evidence: true,
    contains_live_opa_evidence: false,
    contains_production_opa_evidence: false,
    contains_human_qa_signoff: false,
    qa_full_claimed: false,
  }, null, 2));
  process.exitCode = ok ? 0 : 1;
} finally {
  if (started) {
    await docker(["stop", containerName]).catch(() => {});
  }
}

async function waitForOpa() {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/health?plugins`);
      if (response.ok) {
        return;
      }
    } catch {
      // retry until deadline
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error("OPA runtime did not become healthy");
}

async function queryOpa(path, input) {
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ input }),
  });
  if (!response.ok) {
    throw new Error(`OPA query failed with HTTP ${response.status}`);
  }
  return response.json();
}

async function cleanupExisting() {
  const existing = await docker(["ps", "-a", "--filter", `name=^/${containerName}$`, "--format", "{{.Names}}"]);
  if (existing.stdout.trim() === containerName) {
    await docker(["stop", containerName]).catch(() => {});
    await docker(["rm", containerName]).catch(() => {});
  }
}

function docker(args) {
  return execFileAsync("docker", args, { cwd: root, maxBuffer: 1024 * 1024 });
}
