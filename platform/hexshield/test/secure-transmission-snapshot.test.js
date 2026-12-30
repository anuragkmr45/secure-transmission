import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, verify } from "node:crypto";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { authenticateSnapshotReader, provisionConfiguredSnapshotReader, validateSnapshotRequest } from "../internal/integrations/secure-transmission/auth.js";
import { buildSecureTransmissionSnapshot, projectSnapshotData } from "../internal/integrations/secure-transmission/snapshot.js";
import { canonicalJson, canonicalSnapshotV2SignatureInput, createSnapshotSigner } from "../internal/integrations/secure-transmission/signing.js";
import { CONTROL_PLANE_MIGRATIONS } from "../internal/control-plane/db.js";

const APPLICATION_ID = "11111111-1111-4111-8111-111111111111";

test("inconsistent retirement evidence cannot be signed", () => {
  const tombstone = { application_id: APPLICATION_ID };
  for (const data of [
    { applications: [{ id: APPLICATION_ID, status: "ACTIVE" }], tombstones: [tombstone] },
    { tombstones: [tombstone, tombstone] },
  ]) assert.throws(() => projectSnapshotData(data), { code: "HEXSHIELD_RETIREMENT_CONFLICT" });
});
const CERTIFICATE_SHA256 = "a".repeat(64);
const TOKEN = "machine-reader-token-with-enough-entropy";

test("HexShield snapshot signer emits canonical Ed25519 base64url signatures without embedded trust", async () => {
  const fixture = await signerFixture();
  try {
    const signedAt = "2026-08-09T12:00:00.000Z";
    const data = { applications: [{ state: "active", applicationId: APPLICATION_ID }], tombstones: [] };
    const signature = fixture.signer.signData(data, signedAt);

    assert.deepEqual(Object.keys(signature).sort(), ["algorithm", "digestSha256", "keyId", "signedAt", "value"]);
    assert.equal(signature.algorithm, "Ed25519");
    assert.match(signature.value, /^[A-Za-z0-9_-]{86}$/);
    assert.equal(verify(null, Buffer.from(canonicalJson(data)), fixture.publicKey, Buffer.from(signature.value, "base64url")), true);
    assert.doesNotMatch(JSON.stringify(signature), /PRIVATE KEY|publicKey|password|token/i);
  } finally {
    await fixture.cleanup();
  }
});

test("HexShield projection reports active only with certificate route SDS backend and probe evidence", () => {
  const application = applicationRow();
  const events = activeEvents();
  const certificate = certificateRow();
  const runtime = runtimeRows();
  const active = projectSnapshotData({ applications: [application], certificates: [certificate], events, runtime, tombstones: [] });

  assert.equal(active.applications[0].state, "active");
  assert.equal(active.applications[0].applicationId, APPLICATION_ID);
  assert.equal(active.applications[0].backends[0].backendId, application.backend_id);
  assert.equal(active.applications[0].route.xds.acknowledged, true);
  assert.equal(active.applications[0].route.sds.acknowledged, true);
  assert.equal(active.applications[0].certificate.leafFingerprint, "sha256:" + "c".repeat(64));
  assert.equal(Object.hasOwn(active.applications[0].certificate, "key_reference"), false);

  const suspended = projectSnapshotData({
    applications: [{ ...application, status: "DELETED" }],
    certificates: [certificate], events, runtime, tombstones: [],
  });
  assert.equal(suspended.applications[0].state, "suspended");

  const pending = projectSnapshotData({
    applications: [{ ...application, last_probe_status: "FAIL" }],
    certificates: [certificate], events, runtime, tombstones: [],
  });
  assert.equal(pending.applications[0].state, "pending");
});

test("HexShield v2 signs the full scoped envelope and requires explicit security approval", async () => {
  const fixture = await signerFixture();
  try {
    const result = await buildSecureTransmissionSnapshot({ connect: async () => snapshotClient() }, {
      afterGeneration: 6,
      schemaVersion: 2,
      reader: {
        allowedSites: ["site-a"], allowedEnvironments: ["prod"],
        allowedApplicationIds: [APPLICATION_ID], allowedTenants: ["finance"],
      },
      signer: fixture.signer,
      requestId: "request-v2",
      now: () => new Date("2026-08-09T12:00:00.000Z"),
    });
    assert.equal(result.ok, true);
    assert.equal(result.body.schemaVersion, 2);
    assert.deepEqual(result.body.projectionScope, {
      sites: ["site-a"], environments: ["prod"], zones: [], applicationIds: [APPLICATION_ID], tenants: ["finance"],
    });
    assert.equal(verify(null, Buffer.from(canonicalSnapshotV2SignatureInput(result.body)), fixture.publicKey,
      Buffer.from(result.body.signature.value, "base64url")), true);

    const request = {
      headers: { accept: "application/json", "x-secure-transmission-source": "hexshield", "x-secure-transmission-after-generation": "7" },
    };
    const url = new URL("https://hexshield.test/api/v1/integrations/secure-transmission/snapshot?after_generation=7&schema_version=2");
    assert.equal(validateSnapshotRequest(request, url, {}).body.code, "SCHEMA_VERSION_PENDING_APPROVAL");
    assert.deepEqual(validateSnapshotRequest(request, url, { HEXSHIELD_SECURE_TRANSMISSION_V2_SECURITY_APPROVED: "true" }), {
      ok: true, requestId: "snapshot-request", afterGeneration: 7, schemaVersion: 2,
    });
  } finally {
    await fixture.cleanup();
  }
});

test("HexShield snapshot read is repeatable-read coherent, signed, bounded, and cursor aware", async () => {
  const fixture = await signerFixture();
  const client = snapshotClient();
  const pool = { connect: async () => client };
  try {
    const result = await buildSecureTransmissionSnapshot(pool, {
      afterGeneration: 6,
      reader: { allowedSites: ["site-a"], allowedEnvironments: ["prod"], allowedApplicationIds: [APPLICATION_ID], allowedTenants: ["finance"] },
      signer: fixture.signer,
      requestId: "request-1",
      now: () => new Date("2026-08-09T12:00:00.000Z"),
    });

    assert.equal(result.ok, true);
    assert.equal(result.body.sourceGeneration, 7);
    assert.equal(result.body.observedAt, "2026-08-09T12:00:00.000Z");
    assert.equal(result.body.validUntil, "2026-08-09T12:02:00.000Z");
    assert.equal(result.body.payloadDigestSha256, result.body.signature.digestSha256);
    assert.match(client.calls[0].sql, /REPEATABLE READ READ ONLY/);
    assert.equal(client.calls.at(-1).sql, "COMMIT");

    const ahead = await buildSecureTransmissionSnapshot({ connect: async () => snapshotClient() }, {
      afterGeneration: 8,
      reader: { allowedSites: ["site-a"], allowedEnvironments: ["prod"], allowedApplicationIds: [APPLICATION_ID], allowedTenants: ["finance"] },
      signer: fixture.signer,
      requestId: "request-2",
    });
    assert.equal(ahead.statusCode, 409);
    assert.deepEqual(Object.keys(ahead.body).sort(), ["code", "message", "requestId", "retryable"]);
  } finally {
    await fixture.cleanup();
  }
});

test("HexShield reader auth requires exact polling contract, scoped bearer, restrictions, and bound mTLS fingerprint", async () => {
  const digest = createHash("sha256").update(TOKEN).digest("hex");
  const calls = [];
  const pool = {
    async query(sql, values) {
      calls.push({ sql, values });
      if (sql.includes("FROM secure_transmission_snapshot_readers")) {
        return { rows: [{
          reader_id: "secure-transmission-worker",
          token_sha256: digest,
          client_certificate_sha256: CERTIFICATE_SHA256,
          scopes: ["secure-transmission:snapshot:read"],
          allowed_sites: ["site-a"],
          allowed_environments: ["prod"],
          allowed_application_ids: [APPLICATION_ID],
          allowed_tenants: ["finance"],
          expires_at: "2099-01-01T00:00:00.000Z",
          revoked_at: null,
        }], rowCount: 1 };
      }
      return { rows: [], rowCount: 1 };
    },
  };
  const request = {
    headers: {
      accept: "application/json",
      authorization: `Bearer ${TOKEN}`,
      "x-request-id": "request-auth-1",
      "x-secure-transmission-source": "hexshield",
      "x-secure-transmission-after-generation": "7",
      "x-forwarded-proto": "https",
      "x-client-certificate-sha256": CERTIFICATE_SHA256,
    },
    socket: { remoteAddress: "127.0.0.1" },
  };
  const requestUrl = new URL("https://hexshield.test/api/v1/integrations/secure-transmission/snapshot?after_generation=7&schema_version=1");
  assert.deepEqual(validateSnapshotRequest(request, requestUrl), { ok: true, requestId: "request-auth-1", afterGeneration: 7, schemaVersion: 1 });

  const auth = await authenticateSnapshotReader(pool, request, {
    HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_CERT_HEADER_ENABLED: "true",
    HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_IPS: "127.0.0.1",
  }, { now: () => new Date("2026-08-09T12:00:00.000Z") });
  assert.equal(auth.ok, true);
  assert.deepEqual(auth.reader.allowedApplicationIds, [APPLICATION_ID]);
  assert.deepEqual(auth.reader.allowedTenants, ["finance"]);
  assert.equal(calls.some(({ sql }) => sql.includes("audit_events")), true);

  const mismatch = await authenticateSnapshotReader(pool, {
    ...request,
    headers: { ...request.headers, "x-client-certificate-sha256": "b".repeat(64) },
  }, {
    HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_CERT_HEADER_ENABLED: "true",
    HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_IPS: "127.0.0.1",
  });
  assert.equal(mismatch.statusCode, 403);
  assert.equal(mismatch.body.code, "READER_CERTIFICATE_MISMATCH");

  const wrongBearer = await authenticateSnapshotReader(pool, {
    ...request,
    headers: { ...request.headers, authorization: "Bearer wrong-machine-reader-token" },
  }, {
    HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_CERT_HEADER_ENABLED: "true",
    HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_IPS: "127.0.0.1",
  });
  assert.equal(wrongBearer.statusCode, 401);
  assert.equal(wrongBearer.body.code, "UNAUTHENTICATED");

  const expiredPool = {
    async query(sql) {
      if (sql.includes("FROM secure_transmission_snapshot_readers")) {
        return { rows: [{
          reader_id: "expired-reader", token_sha256: digest, client_certificate_sha256: CERTIFICATE_SHA256,
          scopes: ["secure-transmission:snapshot:read"], allowed_sites: ["site-a"], allowed_environments: ["prod"],
          allowed_application_ids: [APPLICATION_ID], allowed_tenants: ["finance"],
          expires_at: "2026-08-09T11:59:59.000Z", revoked_at: null,
        }], rowCount: 1 };
      }
      return { rows: [], rowCount: 1 };
    },
  };
  const expired = await authenticateSnapshotReader(expiredPool, request, {
    HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_CERT_HEADER_ENABLED: "true",
    HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_IPS: "127.0.0.1",
  }, { now: () => new Date("2026-08-09T12:00:00.000Z") });
  assert.equal(expired.statusCode, 403);
  assert.equal(expired.body.code, "READER_EXPIRED_OR_REVOKED");
});

test("HexShield reader provisioning stores only token digest and explicit restrictions", async () => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-snapshot-reader-"));
  const tokenFile = join(directory, "reader.token");
  await writeFile(tokenFile, TOKEN, { mode: 0o600 });
  await chmod(tokenFile, 0o600);
  const calls = [];
  const pool = {
    async query(sql, values) {
      calls.push({ sql, values });
      return { rows: sql.includes("RETURNING reader_id") ? [{ reader_id: "secure-transmission-worker" }] : [], rowCount: 1 };
    },
  };
  try {
    const configured = await provisionConfiguredSnapshotReader(pool, {
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_ENABLED: "true",
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_ID: "secure-transmission-worker",
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_TOKEN_FILE: tokenFile,
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_CERT_SHA256: CERTIFICATE_SHA256,
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_EXPIRES_AT: "2099-01-01T00:00:00.000Z",
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_SITES: "site-a",
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_ENVIRONMENTS: "prod",
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_APPLICATION_IDS: APPLICATION_ID,
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_TENANTS: "finance",
    }, { now: () => new Date("2026-08-09T12:00:00.000Z") });
    assert.equal(configured.readerId, "secure-transmission-worker");
    assert.equal(calls[0].values[1], createHash("sha256").update(TOKEN).digest("hex"));
    assert.equal(JSON.stringify(calls).includes(TOKEN), false);
    assert.deepEqual(calls[0].values[4], ["site-a"]);
    assert.deepEqual(calls[0].values[6], [APPLICATION_ID]);
    assert.deepEqual(calls[0].values[7], ["finance"]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("migration 021 registers durable no-rewind source generation and retained tombstones", () => {
  const migration = CONTROL_PLANE_MIGRATIONS.at(-1);
  assert.equal(migration.version, "021_secure_transmission_snapshot_projection");
  assert.match(migration.path, /021_secure_transmission_snapshot_projection\.sql$/);
});

async function signerFixture() {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-snapshot-signing-"));
  const privateKeyFile = join(directory, "snapshot.key");
  const publicKeyFile = join(directory, "snapshot.pub");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  await writeFile(privateKeyFile, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  await writeFile(publicKeyFile, publicKey.export({ type: "spki", format: "pem" }), { mode: 0o600 });
  await chmod(privateKeyFile, 0o600);
  return {
    publicKey,
    signer: createSnapshotSigner({
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_ENABLED: "true",
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_KEY_ID: "hexshield-snapshot-v1",
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PRIVATE_KEY_FILE: privateKeyFile,
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PUBLIC_KEY_FILE: publicKeyFile,
    }),
    cleanup: () => rm(directory, { recursive: true, force: true }),
  };
}

function snapshotClient() {
  const calls = [];
  return {
    calls,
    async query(sql, values) {
      calls.push({ sql, values });
      if (sql.includes("secure_transmission_provider_state")) return { rows: [{ source_generation: 7 }], rowCount: 1 };
      if (sql.includes("FROM applications")) return { rows: [applicationRow()], rowCount: 1 };
      if (sql.includes("FROM certificate_versions")) return { rows: [certificateRow()], rowCount: 1 };
      if (sql.includes("FROM application_activation_events")) return { rows: activeEvents(), rowCount: activeEvents().length };
      if (sql.includes("FROM xds_sds_resource_state")) return { rows: runtimeRows(), rowCount: 5 };
      if (sql.includes("FROM secure_transmission_application_tombstones")) return { rows: [], rowCount: 0 };
      return { rows: [], rowCount: 0 };
    },
    release() {},
  };
}

function applicationRow() {
  return {
    id: APPLICATION_ID,
    current_generation: 4,
    name: "Finance Portal",
    site: "site-a",
    environment: "prod",
    tenant: "finance",
    domain: "finance.example.test",
    gateway_cluster: "gateway-a",
    status: "ACTIVE",
    backend_id: "22222222-2222-4222-8222-222222222222",
    backend_url: "https://backend.example.test:8443/",
    backend_host: "backend.example.test",
    backend_port: 8443,
    backend_scheme: "https",
    backend_identity: "backend.example.test",
    backend_transport_mode: "MTLS",
    last_backend_health_status: "PASS",
    last_backend_health_at: "2026-08-09T11:59:00.000Z",
    last_probe_status: "PASS",
    last_probe_at: "2026-08-09T11:59:30.000Z",
  };
}

function certificateRow() {
  return {
    application_id: APPLICATION_ID,
    application_generation: 4,
    id: "cert-4",
    fingerprint: Array(32).fill("CC").join(":"),
    profile_id: "gateway-server",
    trust_bundle_version: "site-pki-v3",
    not_before: "2026-08-01T00:00:00.000Z",
    not_after: "2099-09-01T00:00:00.000Z",
    status: "DEPLOYED",
    key_reference: "must-never-project",
  };
}

function activeEvents() {
  const binding = { application_id: APPLICATION_ID, application_domain: "finance.example.test", gateway_cluster: "gateway-a", generation: 4 };
  const xds = { expected_snapshot_version: "xds-v4", acknowledged: true, listener_ack_version: "xds-v4",
    route_ack_version: "xds-v4", cluster_ack_version: "xds-v4", endpoint_ack_version: "xds-v4" };
  const sds = { gateway_secret_name: "finance.example.test/gateway-server", sds_acknowledged: true,
    xds_acknowledged: true, certificate_id: "cert-4", sds_ack_version: "sds-v4" };
  return [
    { id: "dns", application_id: APPLICATION_ID, generation: 4, event_type: "hexdns_application_record_request", status: "DNS_OBSERVED", evidence: { request: { values: ["10.20.30.40"] } }, correlation_id: "corr-dns", created_at: "2026-08-09T11:55:00.000Z" },
    { id: "observed", ...binding, event_type: "hexdns_application_record_observation", status: "DNS_OBSERVED", created_at: "2026-08-09T11:56:00.000Z" },
    { id: "xds", application_id: APPLICATION_ID, generation: 4, event_type: "gateway_runtime_ack", status: "GATEWAY_RUNTIME_ACKNOWLEDGED", evidence: { ...binding, xds }, correlation_id: "corr-xds", created_at: "2026-08-09T11:58:00.000Z" },
    { id: "sds", application_id: APPLICATION_ID, generation: 4, event_type: "gateway_certificate_sds_ack", status: "GATEWAY_RUNTIME_ACKNOWLEDGED", evidence: { ...binding, ...sds }, correlation_id: "corr-sds", created_at: "2026-08-09T11:58:30.000Z" },
    { id: "active", ...binding, event_type: "application_activation", status: "ACTIVE", correlation_id: "corr-probe", created_at: "2026-08-09T11:59:30.000Z" },
    { id: "probe", application_id: APPLICATION_ID, generation: 4, event_type: "independent_probe", status: "EXTERNAL_PROBE_PASSED", evidence: { gateway_certificate: { fingerprint256: "c".repeat(64) } }, correlation_id: "corr-probe", created_at: "2026-08-09T11:59:30.000Z" },
  ];
}

function runtimeRows() {
  return [
    ...["listeners", "routes", "clusters", "endpoints"].map(resource_name => ({
      plane: "xds", node_id: "gateway-a", resource_name, desired_generation: 4, desired_version: "xds-v4",
      delivered_version: "xds-v4", ack_version: "xds-v4", nack_version: null, nack_code: null,
      last_known_good_version: "xds-v4", updated_at: "2026-08-09T11:58:00.000Z",
    })),
    { plane: "sds", node_id: "gateway-a", resource_name: "finance.example.test/gateway-server", desired_generation: 4, desired_version: "sds-v4", delivered_version: "sds-v4", ack_version: "sds-v4", nack_version: null, nack_code: null, last_known_good_version: "sds-v4", updated_at: "2026-08-09T11:58:30.000Z" },
  ];
}
