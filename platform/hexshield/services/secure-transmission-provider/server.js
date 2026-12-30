#!/usr/bin/env node
import https from "node:https";
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { createPool } from "../../internal/control-plane/db.js";
import { assertRestoreReady } from "../../internal/control-plane/restore-reconciliation.js";
import {
  authenticateSnapshotReader,
  provisionConfiguredSnapshotReader,
  validateSnapshotRequest,
} from "../../internal/integrations/secure-transmission/auth.js";
import { createSnapshotSigner } from "../../internal/integrations/secure-transmission/signing.js";
import { buildSecureTransmissionSnapshot } from "../../internal/integrations/secure-transmission/snapshot.js";

const SNAPSHOT_PATH = "/api/v1/integrations/secure-transmission/snapshot";

export async function createSecureTransmissionProviderServer({
  env = process.env,
  pool = createPool(undefined, { purpose: "snapshot" }),
  signer = createSnapshotSigner(env),
} = {}) {
  if (env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_ENABLED !== "true" || !signer) {
    throw new Error("Secure Transmission snapshot provider and Ed25519 signing must be enabled");
  }
  if (env.HEXSHIELD_API_TLS_ENABLED !== "true") {
    throw new Error("Secure Transmission snapshot provider requires native TLS with client certificates");
  }
  await assertRestoreReady(pool);
  await provisionConfiguredSnapshotReader(pool, env);
  const tls = {
    key: readTlsFile(env.HEXSHIELD_API_TLS_KEY_FILE, "snapshot provider TLS private key", true),
    cert: readTlsFile(env.HEXSHIELD_API_TLS_CERT_FILE, "snapshot provider TLS certificate", false),
    ca: readTlsFile(env.HEXSHIELD_API_TLS_CLIENT_CA_FILE, "snapshot provider client CA", false),
    requestCert: true,
    rejectUnauthorized: true,
    minVersion: "TLSv1.2",
  };
  return https.createServer(tls, async (request, response) => {
    try {
      const url = new URL(request.url ?? "/", "https://snapshot-provider.invalid");
      if (request.method === "GET" && url.pathname === "/healthz") {
        return send(response, 200, { ok: true });
      }
      if (request.method === "GET" && url.pathname === "/readyz") {
        await pool.query("SELECT 1");
        await assertRestoreReady(pool);
        return send(response, 200, { ok: true });
      }
      if (request.method !== "GET" || url.pathname !== SNAPSHOT_PATH) {
        return send(response, 404, providerError("NOT_FOUND", "provider route was not found", "snapshot-request", false));
      }
      if (request.headers["content-length"] !== undefined || request.headers["transfer-encoding"] !== undefined) {
        return send(response, 400, providerError("INVALID_REQUEST", "snapshot request body is forbidden", request.headers["x-request-id"], false));
      }
      await assertRestoreReady(pool);
      const contract = validateSnapshotRequest(request, url, env);
      if (!contract.ok) return send(response, contract.statusCode, contract.body);
      const authentication = await authenticateSnapshotReader(pool, request, env);
      if (!authentication.ok) return send(response, authentication.statusCode, authentication.body);
      const snapshot = await buildSecureTransmissionSnapshot(pool, {
        afterGeneration: contract.afterGeneration,
        schemaVersion: contract.schemaVersion,
        reader: authentication.reader,
        signer,
        requestId: authentication.requestId,
        validityMs: env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_VALIDITY_MS ?? 120_000,
        maxBodyBytes: env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_MAX_BODY_BYTES ?? 1_048_576,
      });
      return snapshot.ok
        ? send(response, 200, snapshot.body, snapshot.encoded)
        : send(response, snapshot.statusCode, snapshot.body);
    } catch {
      return send(response, 500, providerError("UNEXPECTED_FAILURE", "snapshot provider request failed", request.headers["x-request-id"], true));
    }
  });
}

function readTlsFile(path, label, secret) {
  if (!path || !String(path).startsWith("/")) throw new Error(`${label} requires an absolute file path`);
  const link = lstatSync(path);
  if (link.isSymbolicLink()) throw new Error(`${label} must not be a symbolic link`);
  const realPath = realpathSync(path);
  const status = statSync(realPath);
  if (!status.isFile()) throw new Error(`${label} must be a regular file`);
  if (secret && process.platform !== "win32" && (status.mode & 0o077) !== 0) throw new Error(`${label} permissions must be owner-only`);
  if (secret && typeof process.getuid === "function" && status.uid !== process.getuid()) throw new Error(`${label} must be owned by the service user`);
  return readFileSync(realPath);
}

function providerError(code, message, requestId, retryable) {
  const safeRequestId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(String(requestId ?? ""))
    ? String(requestId)
    : "snapshot-request";
  return { code, message, requestId: safeRequestId, retryable };
}

function send(response, statusCode, body, encoded = undefined) {
  const output = encoded ?? JSON.stringify(body);
  response.writeHead(statusCode, {
    "cache-control": "no-store",
    "content-type": "application/json",
    "content-length": Buffer.byteLength(output),
    "x-content-type-options": "nosniff",
  });
  response.end(output);
}

export async function listen({ env = process.env } = {}) {
  const server = await createSecureTransmissionProviderServer({ env });
  const port = Number(env.HEXSHIELD_SECURE_TRANSMISSION_PROVIDER_PORT ?? 8443);
  const host = env.HEXSHIELD_SECURE_TRANSMISSION_PROVIDER_BIND_HOST ?? "0.0.0.0";
  await new Promise((resolve) => server.listen(port, host, resolve));
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  listen().then(() => console.log("HexShield Secure Transmission snapshot provider listening"));
}
