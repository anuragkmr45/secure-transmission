#!/usr/bin/env node
import { generateKeyPairSync } from "node:crypto";
import { execFile } from "node:child_process";
import { copyFile, mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { createSignedPolicyBundle, verifyPolicyBundle } from "../../internal/policy/opa-bundle.js";

const execFileAsync = promisify(execFile);
const containerName = process.env.HEXSHIELD_CP4_OPA_BUNDLE_CONTAINER ?? "hexshield-cp4-opa-bundle-smoke";
const port = Number(process.env.HEXSHIELD_CP4_OPA_BUNDLE_PORT ?? 18182);
const image = process.env.HEXSHIELD_CP4_OPA_IMAGE
  ?? "openpolicyagent/opa:1.11.1-static@sha256:81f591a7d2173fd8db7bbdcc266f3410c725eb5e8954662dc07df7c6181d3df6";
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const policyPath = resolve(root, "policies/opa/hexshield.rego");
const workloadIdentity = "spiffe://hexshield.test/ns/platform/sa/operator";
const allowedWorkloadIdentities = [workloadIdentity];

let tempDir;
let started = false;
try {
  await cleanupExisting();
  const keys = generateKeyPairSync("ed25519");
  const signedBundle = createSignedPolicyBundle({
    keyId: "local-rollout-policy-key-v1",
    signingKey: keys.privateKey,
    payload: {
      bundle_type: "OPA_SIGNED_BUNDLE",
      version: "local-rollout-policy-v1",
      issued_at: "2026-07-24T05:00:00.000Z",
      expires_at: "2026-07-24T23:59:59.000Z",
      policy: {
        default_allow: false,
        required_roles: ["operator"],
        mfa_required: true,
        managed_device_required: true,
        allowed_workload_identities: allowedWorkloadIdentities,
      },
    },
  });
  const verified = verifyPolicyBundle({
    bundle: signedBundle,
    trustedKeys: { "local-rollout-policy-key-v1": keys.publicKey },
    now: new Date("2026-07-24T05:15:00.000Z"),
  });
  assertSmoke(verified.ok, `signed policy bundle verification failed: ${verified.reason}`);

  tempDir = await mkdtemp(join(tmpdir(), "hexshield-cp4-opa-bundle-"));
  const bundleRoot = join(tempDir, "bundle-root");
  const policyDir = join(bundleRoot, "hexshield");
  await mkdir(policyDir, { recursive: true, mode: 0o700 });
  await copyFile(policyPath, join(policyDir, "authz.rego"));
  await writeFile(join(bundleRoot, ".manifest"), JSON.stringify({
    revision: verified.digest,
    roots: ["hexshield"],
  }, null, 2), { mode: 0o600 });
  const bundlePath = join(tempDir, "hexshield-opa-bundle.tar.gz");
  await execFileAsync("tar", ["-czf", bundlePath, "-C", bundleRoot, "."], {
    cwd: root,
    env: { ...process.env, COPYFILE_DISABLE: "1" },
    maxBuffer: 1024 * 1024,
  });

  await docker([
    "run",
    "-d",
    "--name",
    containerName,
    "-p",
    `127.0.0.1:${port}:8181`,
    "-v",
    `${bundlePath}:/bundle/hexshield-opa-bundle.tar.gz:ro`,
    "--security-opt",
    "no-new-privileges:true",
    image,
    "run",
    "--server",
    "--addr",
    "0.0.0.0:8181",
    "--bundle",
    "/bundle/hexshield-opa-bundle.tar.gz",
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
  const unmanagedDenied = await queryOpa("/v1/data/hexshield/authz/deny_reason", {
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: false,
    device_revoked: false,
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
    unmanagedDenied.result === "MANAGED_DEVICE_REQUIRED" &&
    missingWorkloadDenied.result === "WORKLOAD_IDENTITY_REQUIRED" &&
    mismatchedWorkloadDenied.result === "WORKLOAD_IDENTITY_NOT_ALLOWED";
  console.log(JSON.stringify({
    ok,
    mode: "LOCAL_OPA_SIGNED_BUNDLE_ROLLOUT",
    image,
    container_name: containerName,
    signed_bundle_verified: verified.ok === true,
    bundle_version: signedBundle.payload.version,
    bundle_digest: verified.digest,
    opa_bundle_loaded: true,
    allow_result: allowed.result,
    role_denial: roleDenied.result,
    unmanaged_denial: unmanagedDenied.result,
    workload_required_denial: missingWorkloadDenied.result,
    workload_mismatch_denial: mismatchedWorkloadDenied.result,
    contains_local_opa_runtime_evidence: true,
    contains_signed_bundle_rollout_evidence: true,
    contains_live_opa_evidence: false,
    contains_production_opa_evidence: false,
    contains_human_qa_signoff: false,
    qa_full_claimed: false,
  }, null, 2));
  process.exitCode = ok ? 0 : 1;
} finally {
  if (started) {
    await docker(["stop", containerName]).catch(() => {});
    await docker(["rm", containerName]).catch(() => {});
  }
  if (tempDir) {
    await rm(tempDir, { recursive: true, force: true });
  }
}

async function waitForOpa() {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/health`);
      if (response.ok) {
        return;
      }
    } catch {
      // retry until deadline
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  const logs = await docker(["logs", "--tail", "40", containerName]).catch((error) => ({ stdout: "", stderr: error.message }));
  throw new Error(`OPA bundle runtime did not become healthy: ${logs.stdout || logs.stderr}`);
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

function assertSmoke(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}
