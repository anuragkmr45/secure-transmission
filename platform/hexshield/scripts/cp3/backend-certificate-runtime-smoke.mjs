#!/usr/bin/env node
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import https from "node:https";
import { promisify } from "node:util";

import { requireHexshieldComposeProject } from "../qa/docker-projects.mjs";

const execFileAsync = promisify(execFile);
const gatewayPort = Number(process.env.HEXSHIELD_GATEWAY_PORT ?? 19443);
const caPath = process.env.HEXSHIELD_CP3_ROOT_CA;
const domain = "app.hexshield.test";
const project = requireHexshieldComposeProject(process.env.HEXSHIELD_COMPOSE_PROJECT ?? "hexshield-cp3");
const composeFile = "deploy/compose/docker-compose.yml";
const backendCertPath = "/var/lib/hexshield/pki/live/backend.hexshield.test/backend-server.crt";
const backendKeyPath = "/var/lib/hexshield/pki/live/backend.hexshield.test/backend-server.key";

if (!caPath || !existsSync(caPath)) {
  console.error("HEXSHIELD_CP3_ROOT_CA is required");
  process.exit(1);
}

const ca = await readFile(caPath, "utf8");
const tempDir = await mkdtemp(join(tmpdir(), "hexshield-cp3-backend-cert-"));
const originalCert = join(tempDir, "original-backend-server.crt");
const originalKey = join(tempDir, "original-backend-server.key");
const expiredCert = join(tempDir, "expired-backend-server.crt");
const expiredKey = join(tempDir, "expired-backend-server.key");
const untrustedCert = join(tempDir, "untrusted-backend-server.crt");
const untrustedKey = join(tempDir, "untrusted-backend-server.key");

let restored = false;
let cleanupOk = false;

try {
  await composeCp(`hexshield-worker:${backendCertPath}`, originalCert);
  await composeCp(`hexshield-worker:${backendKeyPath}`, originalKey);

  const baseline = await httpsGateway("/backend-cert-baseline");
  await generateSelfSignedBackendCert({
    certPath: expiredCert,
    keyPath: expiredKey,
    notBefore: "20200101000000Z",
    notAfter: "20200102000000Z",
  });
  const expired = await installBadCertAndCheck({ certPath: expiredCert, keyPath: expiredKey, path: "/backend-cert-expired" });

  await generateSelfSignedBackendCert({
    certPath: untrustedCert,
    keyPath: untrustedKey,
    notBefore: "20260724000000Z",
    notAfter: "20260725000000Z",
  });
  const untrusted = await installBadCertAndCheck({ certPath: untrustedCert, keyPath: untrustedKey, path: "/backend-cert-untrusted" });

  await restoreOriginalBackendCert();
  restored = true;
  const recovered = await waitForGatewayStatus({ path: "/backend-cert-recovered", expectedStatus: 200 });

  const ok = baseline.statusCode === 200 &&
    expired.rejected === true &&
    expired.statusCode === 503 &&
    untrusted.rejected === true &&
    untrusted.statusCode === 503 &&
    restored === true &&
    recovered.statusCode === 200 &&
    recovered.body.client_authorized === true &&
    recovered.body.client_subject === "gateway-a.hexshield.test" &&
    recovered.body.policy_authorized === true;

  console.log(JSON.stringify({
    ok,
    baseline_status: baseline.statusCode,
    expired_cert_rejected: expired.rejected,
    expired_status: expired.statusCode,
    expired_attempts: expired.attempts,
    untrusted_cert_rejected: untrusted.rejected,
    untrusted_status: untrusted.statusCode,
    untrusted_attempts: untrusted.attempts,
    original_restored: restored,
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
    original_restored: restored,
  }, null, 2));
  process.exitCode = 1;
} finally {
  if (!restored && existsSync(originalCert) && existsSync(originalKey)) {
    try {
      await restoreOriginalBackendCert();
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

async function installBadCertAndCheck({ certPath, keyPath, path }) {
  await composeCp(certPath, `hexshield-worker:${backendCertPath}`);
  await composeCp(keyPath, `hexshield-worker:${backendKeyPath}`);
  await repairPkiOwnership();
  await restartBackend();
  return waitForGatewayRejection(path);
}

async function restoreOriginalBackendCert() {
  await composeCp(originalCert, `hexshield-worker:${backendCertPath}`);
  await composeCp(originalKey, `hexshield-worker:${backendKeyPath}`);
  await repairPkiOwnership();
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

function composeEnv() {
  return {
    ...process.env,
    HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "hexshield-local-dev-only",
  };
}

async function generateSelfSignedBackendCert({ certPath, keyPath, notBefore, notAfter }) {
  await execFileAsync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-subj",
    "/CN=backend.hexshield.test",
    "-addext",
    "subjectAltName=DNS:backend.hexshield.test",
    "-not_before",
    notBefore,
    "-not_after",
    notAfter,
  ], {
    timeout: 30000,
    maxBuffer: 1024 * 1024,
  });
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
