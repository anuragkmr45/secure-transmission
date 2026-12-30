#!/usr/bin/env node
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

import { loadControlTls } from "./control-client.mjs";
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
const expectedBackendIdentity = "backend.hexshield.test";
const craftedSanDisplay = "backend.hexshield.test\\0.attacker.test";
const craftedSanBytes = Buffer.concat([
  Buffer.from(expectedBackendIdentity, "utf8"),
  Buffer.from([0]),
  Buffer.from(".attacker.test", "utf8"),
]);
const craftedSanDerHex = buildDnsSanDer(craftedSanBytes).toString("hex");

if (!caPath || !existsSync(caPath)) {
  console.error("HEXSHIELD_CP3_ROOT_CA is required");
  process.exit(1);
}

const ca = await readFile(caPath, "utf8");
const controlTls = await loadControlTls();
const tempDir = await mkdtemp(join(tmpdir(), "hexshield-cp3-embedded-nul-san-"));
const originalCert = join(tempDir, "original-backend-server.crt");
const originalKey = join(tempDir, "original-backend-server.key");
const originalTrust = join(tempDir, "original-root-ca.crt");
const labCaCert = join(tempDir, "embedded-nul-lab-ca.crt");
const labCaKey = join(tempDir, "embedded-nul-lab-ca.key");
const craftedBackendKey = join(tempDir, "embedded-nul-backend.key");
const craftedBackendCsr = join(tempDir, "embedded-nul-backend.csr");
const craftedBackendCert = join(tempDir, "embedded-nul-backend.crt");
const craftedBackendConfig = join(tempDir, "embedded-nul-backend.cnf");

let restored = false;
let cleanupOk = false;

try {
  await composeCp(`hexshield-worker:${backendCertPath}`, originalCert);
  await composeCp(`hexshield-worker:${backendKeyPath}`, originalKey);
  await composeCp(`hexshield-worker:${backendTrustPath}`, originalTrust);

  const baselineRotation = await postXds("/backend-identity", {
    backend_identity_policy: "DNS_SAN",
    backend_identity: expectedBackendIdentity,
  });
  const baselineState = await waitForClusterVersion(baselineRotation.body.version);
  const baseline = await waitForGatewayStatus({ path: "/embedded-nul-san-baseline", expectedStatus: 200 });

  await generateEmbeddedNulBackendCertificate();
  const craftedSanDerPresent = await certificateContainsCraftedSanDer();
  const originalTrustText = await readFile(originalTrust, "utf8");
  const labCaText = await readFile(labCaCert, "utf8");
  const combinedTrust = join(tempDir, "combined-root-ca.crt");
  await writeFile(combinedTrust, `${originalTrustText.trim()}\n${labCaText.trim()}\n`, { mode: 0o600 });

  await composeCp(combinedTrust, `hexshield-worker:${backendTrustPath}`);
  await composeCp(craftedBackendCert, `hexshield-worker:${backendCertPath}`);
  await composeCp(craftedBackendKey, `hexshield-worker:${backendKeyPath}`);
  await repairPkiOwnership();
  await chmodTrustBundle();
  await restartBackend();

  const craftedRotation = await postXds("/backend-identity", {
    backend_identity_policy: "DNS_SAN",
    backend_identity: expectedBackendIdentity,
  });
  const craftedState = await waitForClusterVersion(craftedRotation.body.version);
  const rejected = await waitForGatewayRejection("/embedded-nul-san-rejected");

  await restoreOriginalBackendMaterial();
  restored = true;
  const recoveryRotation = await postXds("/backend-identity", {
    backend_identity_policy: "DNS_SAN",
    backend_identity: expectedBackendIdentity,
  });
  const recoveryState = await waitForClusterVersion(recoveryRotation.body.version);
  const recovered = await waitForGatewayStatus({ path: "/embedded-nul-san-recovered", expectedStatus: 200 });

  const ok = baselineRotation.statusCode === 202 &&
    baselineState.served === true &&
    baseline.statusCode === 200 &&
    craftedSanDerPresent === true &&
    craftedRotation.statusCode === 202 &&
    craftedState.served === true &&
    rejected.rejected === true &&
    rejected.statusCode === 503 &&
    recoveryRotation.statusCode === 202 &&
    recoveryState.served === true &&
    restored === true &&
    recovered.statusCode === 200 &&
    recovered.body.client_authorized === true &&
    recovered.body.client_subject === "gateway-a.hexshield.test" &&
    recovered.body.policy_authorized === true;

  console.log(JSON.stringify({
    ok,
    baseline_rotation_status: baselineRotation.statusCode,
    baseline_rotation_version: baselineRotation.body.version,
    baseline_rotation_served: baselineState.served,
    baseline_status: baseline.statusCode,
    crafted_san: craftedSanDisplay,
    crafted_san_der_present: craftedSanDerPresent,
    crafted_rotation_status: craftedRotation.statusCode,
    crafted_rotation_version: craftedRotation.body.version,
    crafted_rotation_served: craftedState.served,
    embedded_nul_san_status: rejected.statusCode,
    embedded_nul_san_attempts: rejected.attempts,
    embedded_nul_san_rejected: rejected.rejected,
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
        backend_identity: expectedBackendIdentity,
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

async function generateEmbeddedNulBackendCertificate() {
  await execFileAsync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    labCaKey,
    "-out",
    labCaCert,
    "-subj",
    "/CN=HexShield embedded NUL SAN lab CA",
    "-days",
    "1",
    "-addext",
    "basicConstraints=critical,CA:TRUE",
    "-addext",
    "keyUsage=critical,keyCertSign,cRLSign",
  ], { timeout: 30000, maxBuffer: 1024 * 1024 });
  await execFileAsync("openssl", [
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    craftedBackendKey,
    "-out",
    craftedBackendCsr,
    "-subj",
    "/CN=backend.hexshield.test",
  ], { timeout: 30000, maxBuffer: 1024 * 1024 });
  await writeFile(craftedBackendConfig, [
    "[ext]",
    "basicConstraints=critical,CA:FALSE",
    "keyUsage=critical,digitalSignature,keyEncipherment",
    "extendedKeyUsage=serverAuth",
    `subjectAltName=DER:${craftedSanDerHex}`,
    "",
  ].join("\n"), { mode: 0o600 });
  await execFileAsync("openssl", [
    "x509",
    "-req",
    "-in",
    craftedBackendCsr,
    "-CA",
    labCaCert,
    "-CAkey",
    labCaKey,
    "-CAcreateserial",
    "-out",
    craftedBackendCert,
    "-days",
    "1",
    "-extfile",
    craftedBackendConfig,
    "-extensions",
    "ext",
  ], { timeout: 30000, maxBuffer: 1024 * 1024 });
}

async function certificateContainsCraftedSanDer() {
  const { stdout } = await execFileAsync("openssl", [
    "x509",
    "-in",
    craftedBackendCert,
    "-outform",
    "DER",
  ], { encoding: "buffer", timeout: 10000, maxBuffer: 1024 * 1024 });
  return stdout.includes(Buffer.from(craftedSanDerHex, "hex"));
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

function buildDnsSanDer(dnsNameBytes) {
  const dnsName = Buffer.concat([
    Buffer.from([0x82]),
    encodeDerLength(dnsNameBytes.length),
    dnsNameBytes,
  ]);
  return Buffer.concat([
    Buffer.from([0x30]),
    encodeDerLength(dnsName.length),
    dnsName,
  ]);
}

function encodeDerLength(length) {
  if (length < 0x80) {
    return Buffer.from([length]);
  }
  const bytes = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
