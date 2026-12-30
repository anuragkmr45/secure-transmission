#!/usr/bin/env node
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import https from "node:https";
import { loadControlTls } from "./control-client.mjs";
import { promisify } from "node:util";

import { requireHexshieldComposeProject } from "../qa/docker-projects.mjs";

const execFileAsync = promisify(execFile);
const gatewayPort = Number(process.env.HEXSHIELD_GATEWAY_PORT ?? 19443);
const xdsPort = Number(process.env.HEXSHIELD_XDS_PORT ?? 18083);
const caPath = process.env.HEXSHIELD_CP3_ROOT_CA;
const domain = "app.hexshield.test";
const project = requireHexshieldComposeProject(process.env.HEXSHIELD_COMPOSE_PROJECT ?? "hexshield-cp3");
const composeFile = "deploy/compose/docker-compose.yml";
const backendCertPath = "/var/lib/hexshield/pki/live/backend.hexshield.test/backend-server.crt";
const backendKeyPath = "/var/lib/hexshield/pki/live/backend.hexshield.test/backend-server.key";
const backendTrustPath = "/var/lib/hexshield/pki/trust/root_ca.crt";
const expectedSpiffe = "spiffe://hexshield.test/ns/default/sa/backend";
const wrongSpiffe = "spiffe://hexshield.test/ns/default/sa/other-backend";

if (!caPath || !existsSync(caPath)) {
  console.error("HEXSHIELD_CP3_ROOT_CA is required");
  process.exit(1);
}

const ca = await readFile(caPath, "utf8");
const controlTls = await loadControlTls();
const tempDir = await mkdtemp(join(tmpdir(), "hexshield-cp3-backend-spiffe-"));
const originalCert = join(tempDir, "original-backend-server.crt");
const originalKey = join(tempDir, "original-backend-server.key");
const originalTrust = join(tempDir, "original-root-ca.crt");
const spiffeCaCert = join(tempDir, "spiffe-lab-ca.crt");
const spiffeCaKey = join(tempDir, "spiffe-lab-ca.key");
const spiffeBackendKey = join(tempDir, "spiffe-backend.key");
const spiffeBackendCsr = join(tempDir, "spiffe-backend.csr");
const spiffeBackendCert = join(tempDir, "spiffe-backend.crt");

let restored = false;
let cleanupOk = false;

try {
  await composeCp(`hexshield-worker:${backendCertPath}`, originalCert);
  await composeCp(`hexshield-worker:${backendKeyPath}`, originalKey);
  await composeCp(`hexshield-worker:${backendTrustPath}`, originalTrust);

  const baseline = await httpsGateway("/backend-spiffe-baseline");
  await generateSpiffeLabCertificate();
  const originalTrustText = await readFile(originalTrust, "utf8");
  const spiffeCaText = await readFile(spiffeCaCert, "utf8");
  const combinedTrust = join(tempDir, "combined-root-ca.crt");
  await writeFile(combinedTrust, `${originalTrustText.trim()}\n${spiffeCaText.trim()}\n`, { mode: 0o600 });

  await composeCp(combinedTrust, `hexshield-worker:${backendTrustPath}`);
  await composeCp(spiffeBackendCert, `hexshield-worker:${backendCertPath}`);
  await composeCp(spiffeBackendKey, `hexshield-worker:${backendKeyPath}`);
  await repairPkiOwnership();
  await chmodTrustBundle();
  await restartBackend();

  const spiffeRotation = await postXds("/backend-identity", {
    backend_identity_policy: "SPIFFE_URI_SAN",
    backend_identity: expectedSpiffe,
  });
  const spiffeState = await waitForClusterVersion(spiffeRotation.body.version);
  const accepted = await waitForGatewayStatus({ path: "/backend-spiffe-accepted", expectedStatus: 200 });

  const wrongRotation = await postXds("/backend-identity", {
    backend_identity_policy: "SPIFFE_URI_SAN",
    backend_identity: wrongSpiffe,
  });
  const wrongState = await waitForClusterVersion(wrongRotation.body.version);
  const rejected = await waitForGatewayRejection("/backend-spiffe-wrong");

  await restoreOriginalBackendMaterial();
  restored = true;
  const recoveryRotation = await postXds("/backend-identity", {
    backend_identity_policy: "DNS_SAN",
    backend_identity: "backend.hexshield.test",
  });
  const recoveryState = await waitForClusterVersion(recoveryRotation.body.version);
  const recovered = await waitForGatewayStatus({ path: "/backend-spiffe-recovered", expectedStatus: 200 });

  const ok = baseline.statusCode === 200 &&
    spiffeRotation.statusCode === 202 &&
    spiffeState.served === true &&
    accepted.statusCode === 200 &&
    accepted.body.client_authorized === true &&
    accepted.body.policy_authorized === true &&
    wrongRotation.statusCode === 202 &&
    wrongState.served === true &&
    rejected.rejected === true &&
    rejected.statusCode === 503 &&
    recoveryRotation.statusCode === 202 &&
    recoveryState.served === true &&
    recovered.statusCode === 200 &&
    recovered.body.client_authorized === true &&
    recovered.body.client_subject === "gateway-a.hexshield.test" &&
    recovered.body.policy_authorized === true;

  console.log(JSON.stringify({
    ok,
    baseline_status: baseline.statusCode,
    spiffe_rotation_status: spiffeRotation.statusCode,
    spiffe_rotation_version: spiffeRotation.body.version,
    spiffe_rotation_served: spiffeState.served,
    spiffe_rotation_ack: spiffeState.ack,
    spiffe_accepted_status: accepted.statusCode,
    spiffe_backend_mtls_authorized: accepted.body.client_authorized === true,
    spiffe_access_policy_authorized: accepted.body.policy_authorized === true,
    wrong_spiffe_rotation_status: wrongRotation.statusCode,
    wrong_spiffe_rotation_version: wrongRotation.body.version,
    wrong_spiffe_rotation_served: wrongState.served,
    wrong_spiffe_status: rejected.statusCode,
    wrong_spiffe_rejected: rejected.rejected,
    recovery_rotation_status: recoveryRotation.statusCode,
    recovery_rotation_version: recoveryRotation.body.version,
    recovery_rotation_served: recoveryState.served,
    original_material_restored: restored,
    recovered_status: recovered.statusCode,
    backend_mtls_authorized_after_restore: recovered.body.client_authorized === true,
    backend_client_subject_after_restore: recovered.body.client_subject ?? null,
    access_policy_authorized_after_restore: recovered.body.policy_authorized === true,
  }, null, 2));

  process.exitCode = ok ? 0 : 1;
} catch (error) {
  console.log(JSON.stringify({
    ok: false,
    error: error.message,
    original_material_restored: restored,
  }, null, 2));
  process.exitCode = 1;
} finally {
  if (!restored && existsSync(originalCert) && existsSync(originalKey) && existsSync(originalTrust)) {
    try {
      await restoreOriginalBackendMaterial();
      await postXds("/backend-identity", {
        backend_identity_policy: "DNS_SAN",
        backend_identity: "backend.hexshield.test",
      });
      restored = true;
    } catch {
      restored = false;
    }
  }
  try {
    await rm(tempDir, { recursive: true, force: true });
    cleanupOk = true;
  } catch {
    cleanupOk = false;
  }
  if (!cleanupOk) {
    process.exitCode = 1;
  }
}

async function generateSpiffeLabCertificate() {
  await execFileAsync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    spiffeCaKey,
    "-out",
    spiffeCaCert,
    "-subj",
    "/CN=HexShield SPIFFE Lab CA",
    "-days",
    "1",
  ], { timeout: 30000, maxBuffer: 1024 * 1024 });
  await execFileAsync("openssl", [
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    spiffeBackendKey,
    "-out",
    spiffeBackendCsr,
    "-subj",
    "/CN=backend-workload",
    "-addext",
    `subjectAltName=URI:${expectedSpiffe}`,
  ], { timeout: 30000, maxBuffer: 1024 * 1024 });
  await execFileAsync("openssl", [
    "x509",
    "-req",
    "-in",
    spiffeBackendCsr,
    "-CA",
    spiffeCaCert,
    "-CAkey",
    spiffeCaKey,
    "-CAcreateserial",
    "-out",
    spiffeBackendCert,
    "-days",
    "1",
    "-copy_extensions",
    "copy",
  ], { timeout: 30000, maxBuffer: 1024 * 1024 });
}

async function restoreOriginalBackendMaterial() {
  await composeCp(originalTrust, `hexshield-worker:${backendTrustPath}`);
  await composeCp(originalCert, `hexshield-worker:${backendCertPath}`);
  await composeCp(originalKey, `hexshield-worker:${backendKeyPath}`);
  await repairPkiOwnership();
  await chmodTrustBundle();
  await restartBackend();
}

function composeArgs(args) {
  return ["compose", "-f", composeFile, "-p", project, "--profile", "gateway", ...args];
}

async function composeCp(source, destination) {
  await execFileAsync("docker", composeArgs(["cp", source, destination]), {
    env: composeEnv(),
    timeout: 30000,
    maxBuffer: 1024 * 1024,
  });
}

async function restartBackend() {
  await execFileAsync("docker", composeArgs(["restart", "hexshield-test-backend"]), {
    env: composeEnv(),
    timeout: 30000,
    maxBuffer: 1024 * 1024,
  });
}

async function repairPkiOwnership() {
  await execFileAsync("docker", composeArgs(["run", "--rm", "--no-deps", "hexshield-pki-init"]), {
    env: composeEnv(),
    timeout: 30000,
    maxBuffer: 1024 * 1024,
  });
}

async function chmodTrustBundle() {
  await execFileAsync("docker", composeArgs(["exec", "-T", "hexshield-worker", "chmod", "0644", backendTrustPath]), {
    env: composeEnv(),
    timeout: 30000,
    maxBuffer: 1024 * 1024,
  });
}

function composeEnv() {
  return {
    ...process.env,
    HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "hexshield-local-dev-only",
  };
}

function postXds(path, body) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(body));
    const request = https.request({
      method: "POST",
      hostname: "127.0.0.1",
      port: xdsPort,
      path,
      servername: "xds.hexshield.test",
      ca,
      cert: controlTls.cert,
      key: controlTls.key,
      headers: {
        "content-type": "application/json",
        "content-length": payload.length,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({ statusCode: response.statusCode, body: text ? JSON.parse(text) : {} });
    });
    request.on("error", reject);
    request.write(payload);
    request.end();
  });
}

function getXdsState() {
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: xdsPort,
      path: "/state",
      servername: "xds.hexshield.test",
      ca,
      cert: controlTls.cert,
      key: controlTls.key,
      timeout: 1500,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
    });
    request.on("timeout", () => {
      request.destroy();
      reject(new Error("xds state timeout"));
    });
    request.on("error", reject);
    request.end();
  });
}

async function waitForClusterVersion(version) {
  const deadline = Date.now() + 8000;
  let last = null;
  while (Date.now() < deadline) {
    last = await getXdsState();
    const cluster = last.resources?.clusters ?? {};
    if (cluster.last_served_version === version) {
      return { served: true, ack: cluster.last_ack_version ?? null, state: cluster };
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return {
    served: false,
    ack: last?.resources?.clusters?.last_ack_version ?? null,
    state: last?.resources?.clusters ?? null,
  };
}

async function waitForGatewayRejection(path) {
  const attempts = [];
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const result = await httpsGateway(path);
    attempts.push(result.statusCode);
    if (result.statusCode !== 200) {
      return { rejected: true, statusCode: result.statusCode, attempts };
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return { rejected: false, statusCode: attempts.at(-1) ?? null, attempts };
}

async function waitForGatewayStatus({ path, expectedStatus }) {
  const deadline = Date.now() + 10000;
  let last = null;
  while (Date.now() < deadline) {
    last = await httpsGateway(path);
    if (last.statusCode === expectedStatus) {
      return last;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return last ?? { statusCode: null, body: {} };
}

function httpsGateway(path) {
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: gatewayPort,
      path,
      servername: domain,
      ca,
      headers: {
        host: domain,
        connection: "close",
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      let body = {};
      try {
        body = JSON.parse(text);
      } catch {
        body = { text };
      }
      resolve({ statusCode: response.statusCode, body });
    });
    request.on("error", reject);
    request.end();
  });
}
