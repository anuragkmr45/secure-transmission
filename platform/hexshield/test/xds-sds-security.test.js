import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdtemp, mkdir, readFile, realpath, rename, rm, symlink, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import assert from "node:assert/strict";
import { promisify } from "node:util";

import {
  XDS_CLIENT_IDENTITY,
  authorizeControllerIdentity as authorizeXdsController,
  buildGatewaySnapshot,
  createServer as createXdsServer,
  createXdsState,
  processDiscoveryRequest,
  recoverXdsState,
} from "../services/xds/server.js";
import { serializeXdsState } from "../services/xds/state-store.js";
import {
  SDS_CLIENT_IDENTITY,
  SDS_SECRET_NAME,
  authorizeControllerIdentity as authorizeSdsController,
  buildGatewayServerSecretResponse,
  createHttpServer as createSdsHealthServer,
  createManagementServer as createSdsManagementServer,
  createSdsState,
  processSecretDiscoveryRequest,
  recoverSdsState,
  rotateSdsSecret,
} from "../services/sds/server.js";
import { serializeSdsState } from "../services/sds/state-store.js";

const execFileAsync = promisify(execFile);
const controllerIdentity = "control-plane.hexshield.test";
const sdsServerPath = new URL("../services/sds/server.js", import.meta.url);

test("SEC-005 xDS TLS rejects untrusted identities and scopes gateway/controller endpoints", async (t) => {
  const fixture = await createTlsFixture();
  t.after(() => rm(fixture.directory, { recursive: true, force: true }));

  const state = createXdsState();
  const server = createXdsServer({
    state,
    expectedClientIdentity: XDS_CLIENT_IDENTITY,
    controllerIdentities: [controllerIdentity],
    tlsOptions: fixture.serverOptions,
    stateStore: {
      async save(candidate) {
        if (candidate.current_generation > 1) {
          throw new Error("synthetic database outage");
        }
      },
    },
  });
  await listenEphemeral(server);
  t.after(() => closeServer(server));
  const port = server.address().port;

  const controllerState = await httpsJson({ port, path: "/state", identity: fixture.controller });
  assert.equal(controllerState.statusCode, 200);

  const gatewayState = await httpsJson({ port, path: "/state", identity: fixture.gateway });
  assert.equal(gatewayState.statusCode, 403);
  assert.equal(gatewayState.body.error, "xds_controller_authentication_required");

  const gatewayDiscovery = await httpsJson({
    port,
    method: "POST",
    path: "/v3/discovery:listeners",
    identity: fixture.gateway,
    body: { node: { id: "gateway-a" } },
  });
  assert.equal(gatewayDiscovery.statusCode, 200);

  const controllerDiscovery = await httpsJson({
    port,
    method: "POST",
    path: "/v3/discovery:listeners",
    identity: fixture.controller,
    body: { node: { id: "gateway-a" } },
  });
  assert.equal(controllerDiscovery.statusCode, 403);
  assert.equal(controllerDiscovery.body.error, "xds_node_authentication_required");

  const failedMutation = await httpsJson({
    port,
    method: "POST",
    path: "/backend-identity",
    identity: fixture.controller,
    body: {
      backend_identity_policy: "DNS_SAN",
      backend_identity: "new-backend.hexshield.test",
    },
  });
  assert.equal(failedMutation.statusCode, 503);
  assert.equal(failedMutation.body.code, "xds_durability_unavailable");
  assert.equal(state.current_generation, 1);
  assert.equal(state.backend_identity, "backend.hexshield.test");

  await assert.rejects(
    httpsJson({ port, path: "/healthz", ca: fixture.ca }),
    /certificate required|alert certificate required|socket hang up|ECONNRESET/i,
  );
  await assert.rejects(
    httpsJson({ port, path: "/healthz", identity: fixture.other }),
    /socket hang up|ECONNRESET|closed/i,
  );
});

test("SEC-005 SDS exposes plaintext health only and requires scoped mTLS for management", async (t) => {
  const fixture = await createTlsFixture();
  t.after(() => rm(fixture.directory, { recursive: true, force: true }));

  const healthServer = createSdsHealthServer();
  await listenEphemeral(healthServer);
  t.after(() => closeServer(healthServer));
  const healthPort = healthServer.address().port;
  assert.equal((await httpJson({ port: healthPort, path: "/healthz" })).statusCode, 200);
  assert.equal((await httpJson({ port: healthPort, path: "/state" })).statusCode, 404);
  assert.equal((await httpJson({ port: healthPort, method: "POST", path: "/inject-invalid" })).statusCode, 404);

  const managementServer = createSdsManagementServer({
    state: createSdsState(),
    controllerIdentities: [controllerIdentity],
    tlsOptions: fixture.serverOptions,
  });
  await listenEphemeral(managementServer);
  t.after(() => closeServer(managementServer));
  const managementPort = managementServer.address().port;

  const controllerState = await httpsJson({
    port: managementPort,
    path: "/state",
    identity: fixture.controller,
  });
  assert.equal(controllerState.statusCode, 200);
  assert.equal(controllerState.body.service, "hexshield-sds");

  await assert.rejects(
    httpsJson({ port: managementPort, path: "/state", identity: fixture.gateway }),
    /socket hang up|ECONNRESET|closed/i,
  );
  await assert.rejects(
    httpsJson({ port: managementPort, path: "/state", ca: fixture.ca }),
    /certificate required|alert certificate required|socket hang up|ECONNRESET/i,
  );
});

test("SEC-005 controller authorization is exact and never defaults to a gateway identity", () => {
  assert.equal(authorizeXdsController(controllerIdentity, [controllerIdentity]), true);
  assert.equal(authorizeXdsController(XDS_CLIENT_IDENTITY, [controllerIdentity]), false);
  assert.equal(authorizeXdsController(controllerIdentity, []), false);
  assert.equal(authorizeSdsController(controllerIdentity, [controllerIdentity]), true);
  assert.equal(authorizeSdsController(SDS_CLIENT_IDENTITY, [controllerIdentity]), false);
  assert.equal(authorizeSdsController(controllerIdentity, []), false);
});

test("HS-SEC-0007 xDS rejects malformed or resource-heavy discovery bodies predictably", async () => {
  const server = createXdsServer({
    state: createXdsState(),
    env: {
      HEXSHIELD_XDS_JSON_MAX_BYTES: "1024",
      HEXSHIELD_XDS_JSON_TIMEOUT_MS: "25",
    },
  });
  await listenEphemeral(server);
  const port = server.address().port;

  try {
    const wrongMedia = await httpRaw({
      port,
      method: "POST",
      path: "/v3/discovery:listeners",
      body: Buffer.from("{}"),
      headers: { "content-type": "text/plain" },
    });
    assert.equal(wrongMedia.statusCode, 415);
    assert.equal(wrongMedia.body.code, "content_type_unsupported");

    const malformed = await httpRaw({
      port,
      method: "POST",
      path: "/v3/discovery:listeners",
      body: Buffer.from("{"),
      headers: { "content-type": "application/json" },
    });
    assert.equal(malformed.statusCode, 400);
    assert.equal(malformed.body.code, "json_invalid");

    const oversized = await httpRaw({
      port,
      method: "POST",
      path: "/v3/discovery:listeners",
      body: Buffer.alloc(1025, "a"),
      headers: { "content-type": "application/json" },
    });
    assert.equal(oversized.statusCode, 413);
    assert.equal(oversized.body.code, "request_body_too_large");

    const timedOut = await httpSlowJson({ port, path: "/v3/discovery:listeners" });
    assert.equal(timedOut.statusCode, 408);
    assert.equal(timedOut.body.code, "request_body_timeout");
  } finally {
    await closeServer(server);
  }
});

test("xDS snapshot runtime failures return stable safe codes without dependency detail", async () => {
  const server = createXdsServer({
    state: createXdsState(),
    snapshotProvider: () => {
      const error = new Error("xDS snapshot dependency failed");
      error.code = `${"token"}=xds-runtime-secret`;
      throw error;
    },
  });
  await listenEphemeral(server);
  const port = server.address().port;

  try {
    const response = await httpJson({
      port,
      method: "POST",
      path: "/v3/discovery:listeners",
      body: { node: { id: "gateway-a" } },
    });
    const serialized = JSON.stringify(response.body);

    assert.equal(response.statusCode, 500);
    assert.equal(response.body.error, "xds_server_error");
    assert.equal(response.body.code, "xds_no_last_known_good");
    assert.doesNotMatch(serialized, /xds-runtime-secret|Bearer|Authorization|client_secret|private_key/i);
  } finally {
    await closeServer(server);
  }
});

test("SEC-005 SDS registers push streams only after the node-scoped request is authorized", async () => {
  const source = await readFile(sdsServerPath, "utf8");
  const streamHandler = source.slice(
    source.indexOf("StreamSecrets(call)"),
    source.indexOf("FetchSecrets(call"),
  );
  assert.ok(streamHandler.indexOf("result.statusCode !== 200") < streamHandler.indexOf("registerStream(state, call,"));
  assert.doesNotMatch(
    streamHandler.slice(0, streamHandler.indexOf('call.on("data"')),
    /registerStream\(state, call\)/,
  );
});

test("REL-003 xDS recovers desired, delivered, ACK, NACK, and last-known-good state", async () => {
  let document = null;
  const stateStore = {
    async load() {
      return document;
    },
    async save(state) {
      document = structuredClone(serializeXdsState(state));
    },
  };
  const state = createXdsState({ currentGeneration: 7 });
  const node = { id: "gateway-a" };
  const first = processDiscoveryRequest({ kind: "routes", body: { node }, state });
  processDiscoveryRequest({
    kind: "routes",
    body: { node, version_info: first.body.version_info, response_nonce: first.body.nonce },
    state,
  });
  const invalidCandidate = processDiscoveryRequest({
    kind: "clusters",
    body: { node },
    state,
    snapshotProvider: () => buildGatewaySnapshot({ version: "rejected-v8" }),
  });
  assert.equal(invalidCandidate.statusCode, 200);
  processDiscoveryRequest({
    kind: "clusters",
    body: {
      node,
      version_info: invalidCandidate.body.version_info,
      response_nonce: invalidCandidate.body.nonce,
      error_detail: { code: 13 },
    },
    state,
  });
  await stateStore.save(state);

  const recovered = await recoverXdsState({ stateStore });
  assert.equal(recovered.current_generation, 7);
  assert.equal(recovered.snapshot_version, "gateway-a-v1");
  assert.equal(recovered.resources.routes.last_served_version, "gateway-a-v1");
  assert.equal(recovered.resources.routes.last_ack_version, "gateway-a-v1");
  assert.equal(recovered.resources.clusters.last_nack_version, "rejected-v8");
  assert.equal(recovered.resources.clusters.last_nack_code, 13);
  assert.equal(recovered.resources.routes.last_known_good_version, "gateway-a-v1");
  assert.equal(recovered.last_known_good.version, "gateway-a-v1");
});

test("REL-003 SDS recovers desired, delivered, ACK, NACK, and binary last-known-good state", async () => {
  let document = null;
  const stateStore = {
    async load() {
      return document;
    },
    async save(state) {
      document = structuredClone(serializeSdsState(state));
    },
  };
  const state = createSdsState({ currentGeneration: 4 });
  const node = { id: "gateway-a" };
  const provider = async () => ({
    version_info: "gateway-a-sds-v1",
    resources: [{ type_url: "synthetic", value: Buffer.from("filename-reference-only") }],
    type_url: "synthetic",
    nonce: "gateway-a-sds-v1:gateway",
  });
  const first = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_SECRET_NAME] },
    state,
    secretProvider: provider,
    stateStore,
  });
  await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
      version_info: first.body.version_info,
      response_nonce: first.body.nonce,
    },
    state,
    secretProvider: provider,
    stateStore,
  });
  const invalidCandidate = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
    },
    state,
    secretProvider: async () => ({
      version_info: "rejected-secret",
      resources: [{ type_url: "synthetic", value: Buffer.from("invalid-filename-reference-only") }],
      type_url: "synthetic",
      nonce: "ignored",
    }),
    stateStore,
  });
  assert.equal(invalidCandidate.statusCode, 200);
  await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
      version_info: invalidCandidate.body.version_info,
      response_nonce: invalidCandidate.body.nonce,
      error_detail: { code: 13 },
    },
    state,
    secretProvider: provider,
    stateStore,
  });

  const recovered = await recoverSdsState({ stateStore });
  const secret = recovered.secrets[SDS_SECRET_NAME];
  assert.equal(recovered.current_generation, 4);
  assert.equal(recovered.current_secrets[SDS_SECRET_NAME].version, "gateway-a-sds-v1");
  assert.equal(secret.last_served_version, "gateway-a-sds-v1");
  assert.equal(secret.last_ack_version, "gateway-a-sds-v1");
  assert.equal(secret.last_nack_version, "rejected-secret");
  assert.equal(secret.last_nack_code, 13);
  assert.equal(secret.last_known_good_version, "gateway-a-sds-v1");
  assert.equal(Buffer.isBuffer(recovered.last_known_good[SDS_SECRET_NAME].resources[0].value), true);
});

test("REL-003 SDS defaults discovery and recovery to the configured tenant gateway secret", async () => {
  let document = null;
  const stateStore = {
    async load() {
      return document;
    },
    async save(state) {
      document = structuredClone(serializeSdsState(state));
    },
  };
  const secretName = "tenant.hexshield.test/gateway-server";
  const state = createSdsState({ currentGeneration: 2, secretName: "Tenant.HexShield.Test/Gateway-Server" });
  const response = await processSecretDiscoveryRequest({
    body: { node: { id: "gateway-a" } },
    state,
    secretProvider: async () => ({
      version_info: "tenant-sds-v1",
      resources: [{ type_url: "synthetic", value: Buffer.from("tenant-filename-reference-only") }],
      type_url: "synthetic",
      nonce: `tenant-sds-v1:${secretName}`,
    }),
    stateStore,
  });

  assert.equal(response.statusCode, 200);
  assert.equal(response.body.nonce.startsWith(`tenant-sds-v1:${secretName}:n`), true);
  assert.equal(state.secrets[secretName].requests, 1);
  assert.equal(state.current_secrets[secretName].secretName, secretName);

  const recovered = await recoverSdsState({ stateStore });
  assert.equal(recovered.secret_name, secretName);
  assert.equal(recovered.secrets[secretName].requests, 1);
  assert.equal(recovered.current_secrets[secretName].secretName, secretName);
  assert.throws(
    () => createSdsState({ secretName: "*.hexshield.test/gateway-server" }),
    /SDS gateway secret name must be <dns-name>\/gateway-server/,
  );
});

test("REL-003 configured durability fails closed when recovery is unavailable", async () => {
  const unavailable = {
    async load() {
      throw new Error("synthetic database outage");
    },
  };
  await assert.rejects(
    recoverXdsState({ stateStore: unavailable }),
    (error) => error.code === "xds_durability_unavailable",
  );
  await assert.rejects(
    recoverSdsState({ stateStore: unavailable }),
    (error) => error.code === "sds_durability_unavailable",
  );

  const state = createSdsState();
  let pushes = 0;
  state.streams.add({ write: () => pushes += 1 });
  await assert.rejects(
    rotateSdsSecret({
      state,
      validateFiles: false,
      stateStore: { async save() { throw new Error("synthetic database outage"); } },
    }),
    (error) => error.code === "sds_durability_unavailable",
  );
  assert.equal(state.secrets[SDS_SECRET_NAME].current_version, "gateway-a-sds-v1");
  assert.equal(state.secrets[SDS_SECRET_NAME].successful_rotations, 0);
  assert.equal(pushes, 0);
});

test("HS-SEC-0018 SDS rejects unsafe certificate material before state promotion", async (t) => {
  const fixture = await createSdsMaterialFixture();
  t.after(() => fixture.cleanup());
  const state = createSdsState();

  await assert.rejects(
    rotateSdsSecret({
      state,
      certPath: fixture.valid.certPath,
      keyPath: fixture.mismatch.keyPath,
      allowedRoot: fixture.root,
    }),
    (error) => error.code === "sds_certificate_key_mismatch",
  );
  assert.equal(state.current_generation, 1);
  assert.equal(state.secrets[SDS_SECRET_NAME].current_version, "gateway-a-sds-v1");

  await assert.rejects(
    rotateSdsSecret({
      state,
      certPath: fixture.wrongSan.certPath,
      keyPath: fixture.wrongSan.keyPath,
      allowedRoot: fixture.root,
    }),
    (error) => error.code === "sds_certificate_dns_san_mismatch",
  );
  assert.equal(state.current_generation, 1);
  assert.equal(state.secrets[SDS_SECRET_NAME].current_version, "gateway-a-sds-v1");

  await chmod(fixture.valid.keyPath, 0o644);
  await assert.rejects(
    rotateSdsSecret({
      state,
      certPath: fixture.valid.certPath,
      keyPath: fixture.valid.keyPath,
      allowedRoot: fixture.root,
    }),
    (error) => error.code === "sds_private_key_mode_invalid",
  );
  assert.equal(state.current_generation, 1);
  await chmod(fixture.valid.keyPath, 0o600);

  await assert.rejects(
    rotateSdsSecret({
      state,
      certPath: fixture.valid.certSymlink,
      keyPath: fixture.valid.keyPath,
      allowedRoot: fixture.root,
    }),
    (error) => error.code === "sds_material_symlink_forbidden",
  );
  assert.equal(state.current_generation, 1);

  await assert.rejects(
    rotateSdsSecret({
      state,
      certPath: fixture.outside.certPath,
      keyPath: fixture.outside.keyPath,
      allowedRoot: fixture.root,
    }),
    (error) => error.code === "sds_material_outside_allowed_root",
  );
  assert.equal(state.current_generation, 1);

  if (typeof process.getuid === "function") {
    await assert.rejects(
      rotateSdsSecret({
        state,
        certPath: fixture.valid.certPath,
        keyPath: fixture.valid.keyPath,
        allowedRoot: fixture.root,
        requiredOwnerUid: String(process.getuid() + 1),
      }),
      (error) => error.code === "sds_material_owner_invalid",
    );
    assert.equal(state.current_generation, 1);
  }

  await assert.rejects(
    rotateSdsSecret({
      state,
      certPath: fixture.valid.certPath,
      keyPath: fixture.valid.keyPath,
      allowedRoot: fixture.root,
      requiredOwnerUid: "not-a-uid",
    }),
    (error) => error.code === "sds_material_owner_policy_invalid",
  );
  assert.equal(state.current_generation, 1);

  await assert.rejects(
    rotateSdsSecret({
      state,
      certPath: fixture.clientOnly.certPath,
      keyPath: fixture.clientOnly.keyPath,
      trustBundlePath: fixture.trustBundlePath,
      allowedRoot: fixture.root,
    }),
    (error) => error.code === "sds_certificate_server_eku_missing",
  );
  assert.equal(state.current_generation, 1);

  await assert.rejects(
    rotateSdsSecret({
      state,
      certPath: fixture.wrongChain.certPath,
      keyPath: fixture.wrongChain.keyPath,
      trustBundlePath: fixture.trustBundlePath,
      allowedRoot: fixture.root,
    }),
    (error) => error.code === "sds_certificate_chain_untrusted",
  );
  assert.equal(state.current_generation, 1);
});

test("HS-SEC-0018 SDS promotes validated certificate material only", async (t) => {
  const fixture = await createSdsMaterialFixture();
  t.after(() => fixture.cleanup());
  const state = createSdsState();
  let pushes = 0;
  state.streams.add({ write: () => pushes += 1 });

  const result = await rotateSdsSecret({
    state,
    certPath: fixture.valid.certPath,
    keyPath: fixture.valid.keyPath,
    trustBundlePath: fixture.trustBundlePath,
    allowedRoot: fixture.root,
    requiredOwnerUid: "current",
  });

  assert.equal(result.statusCode, 202);
  assert.equal(result.body.ok, true);
  assert.equal(pushes, 1);
  assert.equal(state.current_generation, 2);
  assert.equal(state.secrets[SDS_SECRET_NAME].current_version, "gateway-a-sds-v2");
  assert.equal(state.secrets[SDS_SECRET_NAME].successful_rotations, 1);
  const manifest = state.current_secrets[SDS_SECRET_NAME].generation_manifest;
  assert.equal(manifest.kind, "sds-secret-generation-manifest");
  assert.equal(manifest.secret_kind, "gateway-certificate");
  assert.equal(manifest.secret_name, SDS_SECRET_NAME);
  assert.equal(manifest.generation, 2);
  assert.equal(manifest.version, "gateway-a-sds-v2");
  assert.equal(manifest.validation_state, "validated");
  assert.equal(manifest.checks.path_custody_validated, true);
  assert.equal(manifest.checks.certificate_key_pair_validated, true);
  assert.equal(manifest.checks.dns_san_validated, true);
  assert.equal(manifest.checks.current_validity_validated, true);
  assert.equal(manifest.checks.server_eku_validated, true);
  assert.equal(manifest.checks.trust_chain_validated, true);
  assert.equal(manifest.checks.owner_uid_validated, true);
  assert.equal(manifest.checks.private_key_bytes_recorded, false);
  assert.match(manifest.certificate_sha256, /^[a-f0-9]{64}$/);
  assert.match(manifest.trust_bundle_sha256, /^[a-f0-9]{64}$/);
  assert.match(manifest.required_owner_uid_sha256, /^[a-f0-9]{64}$/);
  assert.match(manifest.public_key_spki_sha256, /^[a-f0-9]{64}$/);
  assert.match(manifest.key_reference_sha256, /^[a-f0-9]{64}$/);
  assert.match(manifest.manifest_digest, /^[a-f0-9]{64}$/);
  const keyPem = await readFile(fixture.valid.keyPath, "utf8");
  assert.equal(JSON.stringify(manifest).includes(keyPem.trim()), false);
});

test("HS-SEC-0018 SDS preserves prior generation when persistence fails after validation", async (t) => {
  const fixture = await createSdsMaterialFixture();
  t.after(() => fixture.cleanup());
  const state = createSdsState();
  let saves = 0;
  let pushes = 0;
  state.streams.add({ write: () => pushes += 1 });
  for (const secret of Object.values(state.secrets)) {
    secret.active_streams = state.streams.size;
  }
  const previous = serializeSdsState(state);

  await assert.rejects(
    rotateSdsSecret({
      state,
      certPath: fixture.valid.certPath,
      keyPath: fixture.valid.keyPath,
      trustBundlePath: fixture.trustBundlePath,
      allowedRoot: fixture.root,
      stateStore: {
        async save(candidate) {
          saves += 1;
          assert.equal(candidate.current_generation, 2);
          assert.equal(candidate.current_secrets[SDS_SECRET_NAME].generation_manifest.validation_state, "validated");
          throw new Error("synthetic durable-state crash");
        },
      },
    }),
    (error) => error.code === "sds_durability_unavailable",
  );

  assert.equal(saves, 1);
  assert.equal(pushes, 0);
  assert.deepEqual(serializeSdsState(state), previous);
  assert.equal(state.current_generation, 1);
  assert.equal(state.secrets[SDS_SECRET_NAME].current_version, "gateway-a-sds-v1");
  assert.equal(state.current_secrets[SDS_SECRET_NAME].generation_manifest, undefined);
});

test("HS-SEC-0018 SDS rejects runtime manifests whose hashes do not match validated material", async (t) => {
  const fixture = await createSdsMaterialFixture();
  t.after(() => fixture.cleanup());
  const root = await realpath(fixture.root);
  const { generationId, generationDir, manifestPath, certificatePath, keyPath } = runtimeManifestPaths(root);
  await mkdir(generationDir, { recursive: true, mode: 0o700 });
  await writeFile(certificatePath, await readFile(fixture.valid.certPath, "utf8"), { mode: 0o644 });
  await writeFile(keyPath, await readFile(fixture.valid.keyPath, "utf8"), { mode: 0o600 });
  const manifest = runtimeArtifactManifest({
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity: "app.hexshield.test",
    artifact_name: "gateway-server",
    generation_id: generationId,
    certificate_path: certificatePath,
    key_path: keyPath,
    certificate_sha256: sha256Hex("not-the-live-certificate"),
    key_reference_sha256: sha256Hex(`file:${keyPath}`),
    private_key_bytes_recorded: false,
  });
  await writeFile(manifestPath, JSON.stringify(manifest));

  await assert.rejects(
    buildGatewayServerSecretResponse({
      manifestPath,
      trustBundlePath: fixture.trustBundlePath,
      allowedRoot: root,
      requiredOwnerUid: "current",
    }),
    (error) => error.code === "sds_runtime_manifest_material_mismatch",
  );
});

test("HS-SEC-0018 SDS rejects runtime manifests that point outside the declared generation", async (t) => {
  const fixture = await createSdsMaterialFixture();
  t.after(() => fixture.cleanup());
  const root = await realpath(fixture.root);
  const { generationId, liveDir, manifestPath } = runtimeManifestPaths(root);
  const forgedDir = join(liveDir, "forged");
  const certificatePath = join(forgedDir, "gateway-server.crt");
  const keyPath = join(forgedDir, "gateway-server.key");
  await mkdir(forgedDir, { recursive: true, mode: 0o700 });
  await writeFile(certificatePath, await readFile(fixture.valid.certPath, "utf8"), { mode: 0o644 });
  await writeFile(keyPath, await readFile(fixture.valid.keyPath, "utf8"), { mode: 0o600 });
  const manifest = runtimeArtifactManifest({
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity: "app.hexshield.test",
    artifact_name: "gateway-server",
    generation_id: generationId,
    certificate_path: certificatePath,
    key_path: keyPath,
    certificate_sha256: sha256Hex(await readFile(certificatePath, "utf8")),
    key_reference_sha256: sha256Hex(`file:${keyPath}`),
    private_key_bytes_recorded: false,
  });
  await writeFile(manifestPath, JSON.stringify(manifest));

  await assert.rejects(
    buildGatewayServerSecretResponse({
      manifestPath,
      trustBundlePath: fixture.trustBundlePath,
      allowedRoot: root,
      requiredOwnerUid: "current",
    }),
    (error) => error.code === "sds_runtime_manifest_pointer_invalid",
  );
});

test("HS-SEC-0018 SDS runtime manifest readers observe only coherent old-or-new generations", async (t) => {
  const fixture = await createSdsMaterialFixture();
  t.after(() => fixture.cleanup());
  const root = await realpath(fixture.root);
  const firstPaths = runtimeManifestPaths(root, { generationId: "gateway-server-generation-old" });
  const secondPaths = runtimeManifestPaths(root, { generationId: "gateway-server-generation-new" });
  await mkdir(firstPaths.generationDir, { recursive: true, mode: 0o700 });
  await mkdir(secondPaths.generationDir, { recursive: true, mode: 0o700 });
  await writeFile(firstPaths.certificatePath, await readFile(fixture.valid.certPath, "utf8"), { mode: 0o644 });
  await writeFile(firstPaths.keyPath, await readFile(fixture.valid.keyPath, "utf8"), { mode: 0o600 });
  await writeFile(secondPaths.certificatePath, await readFile(fixture.valid.certPath, "utf8"), { mode: 0o644 });
  await writeFile(secondPaths.keyPath, await readFile(fixture.valid.keyPath, "utf8"), { mode: 0o600 });
  const firstManifest = runtimeArtifactManifest({
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity: "app.hexshield.test",
    artifact_name: "gateway-server",
    generation_id: firstPaths.generationId,
    certificate_path: firstPaths.certificatePath,
    key_path: firstPaths.keyPath,
    certificate_sha256: sha256Hex(await readFile(firstPaths.certificatePath, "utf8")),
    key_reference_sha256: sha256Hex(`file:${firstPaths.keyPath}`),
    private_key_bytes_recorded: false,
  });
  const secondManifest = runtimeArtifactManifest({
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity: "app.hexshield.test",
    artifact_name: "gateway-server",
    generation_id: secondPaths.generationId,
    certificate_path: secondPaths.certificatePath,
    key_path: secondPaths.keyPath,
    certificate_sha256: sha256Hex(await readFile(secondPaths.certificatePath, "utf8")),
    key_reference_sha256: sha256Hex(`file:${secondPaths.keyPath}`),
    private_key_bytes_recorded: false,
  });
  await writeFile(firstPaths.manifestPath, JSON.stringify(firstManifest), { mode: 0o644 });

  const observations = [];
  async function observe() {
    const response = await buildGatewayServerSecretResponse({
      manifestPath: firstPaths.manifestPath,
      trustBundlePath: fixture.trustBundlePath,
      allowedRoot: root,
      requiredOwnerUid: "current",
    });
    const secretBytes = response.resources[0].value.toString("utf8");
    const generationId = secretBytes.includes(firstPaths.generationId)
      ? firstPaths.generationId
      : secretBytes.includes(secondPaths.generationId)
        ? secondPaths.generationId
        : "unknown";
    observations.push({
      generationId,
      secretBytes,
      responseJson: JSON.stringify(response),
    });
  }

  let stopReaders = false;
  const readers = Array.from({ length: 8 }, async () => {
    while (!stopReaders) {
      await observe();
      await new Promise((resolve) => setImmediate(resolve));
    }
  });
  await Promise.all(Array.from({ length: 16 }, () => observe()));
  await writeAtomicJson(firstPaths.manifestPath, secondManifest);
  await Promise.all(Array.from({ length: 16 }, () => observe()));
  stopReaders = true;
  await Promise.all(readers);

  assert.ok(observations.some((observation) => observation.generationId === firstPaths.generationId));
  assert.ok(observations.some((observation) => observation.generationId === secondPaths.generationId));
  for (const observation of observations) {
    assert.equal([firstPaths.generationId, secondPaths.generationId].includes(observation.generationId), true);
    assert.doesNotMatch(observation.responseJson, /BEGIN [A-Z ]*PRIVATE KEY/);
    if (observation.generationId === firstPaths.generationId) {
      assert.match(observation.secretBytes, new RegExp(escapeRegExp(firstPaths.certificatePath)));
      assert.match(observation.secretBytes, new RegExp(escapeRegExp(firstPaths.keyPath)));
      assert.doesNotMatch(observation.secretBytes, new RegExp(escapeRegExp(secondPaths.keyPath)));
    } else {
      assert.match(observation.secretBytes, new RegExp(escapeRegExp(secondPaths.certificatePath)));
      assert.match(observation.secretBytes, new RegExp(escapeRegExp(secondPaths.keyPath)));
      assert.doesNotMatch(observation.secretBytes, new RegExp(escapeRegExp(firstPaths.keyPath)));
    }
  }
});

async function createTlsFixture() {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-xds-sds-tls-"));
  const caKey = join(directory, "ca.key");
  const caCert = join(directory, "ca.crt");
  await execFileAsync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", caKey, "-out", caCert, "-days", "1", "-sha256",
    "-subj", "/CN=HexShield focused test CA",
  ]);

  const issue = async (name, extendedKeyUsage) => {
    const key = join(directory, `${name}.key`);
    const csr = join(directory, `${name}.csr`);
    const cert = join(directory, `${name}.crt`);
    const extensions = join(directory, `${name}.ext`);
    await writeFile(extensions, `subjectAltName=DNS:${name}\nextendedKeyUsage=${extendedKeyUsage}\n`);
    await execFileAsync("openssl", [
      "req", "-new", "-newkey", "rsa:2048", "-nodes",
      "-keyout", key, "-out", csr, "-subj", `/CN=${name}`,
    ]);
    await execFileAsync("openssl", [
      "x509", "-req", "-in", csr, "-CA", caCert, "-CAkey", caKey,
      "-CAcreateserial", "-out", cert, "-days", "1", "-sha256", "-extfile", extensions,
    ]);
    return { key: await readFile(key), cert: await readFile(cert) };
  };

  const server = await issue("control.test", "serverAuth");
  const gateway = await issue(XDS_CLIENT_IDENTITY, "clientAuth");
  const controller = await issue(controllerIdentity, "clientAuth");
  const other = await issue("other.hexshield.test", "clientAuth");
  const ca = await readFile(caCert);
  for (const identity of [gateway, controller, other]) {
    identity.ca = ca;
  }
  return {
    directory,
    serverOptions: {
      ...server,
      ca,
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: "TLSv1.3",
    },
    gateway,
    controller,
    other,
    ca,
  };
}

async function createSdsMaterialFixture() {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-sds-material-"));
  const root = join(directory, "pki");
  const outsideRoot = join(directory, "outside");
  await mkdir(root, { recursive: true });
  await mkdir(outsideRoot, { recursive: true });
  const ca = await createCertificateAuthority({ directory: root, name: "trusted-ca" });
  const otherCa = await createCertificateAuthority({ directory: root, name: "untrusted-ca" });
  const valid = await issueFileCertificate({ directory: root, name: "valid", dnsName: "app.hexshield.test", ca });
  const wrongSan = await issueFileCertificate({ directory: root, name: "wrong-san", dnsName: "wrong.hexshield.test", ca });
  const mismatch = await issueFileCertificate({ directory: root, name: "mismatch", dnsName: "app.hexshield.test", ca });
  const clientOnly = await issueFileCertificate({
    directory: root,
    name: "client-only",
    dnsName: "app.hexshield.test",
    ca,
    extendedKeyUsage: "clientAuth",
  });
  const wrongChain = await issueFileCertificate({
    directory: root,
    name: "wrong-chain",
    dnsName: "app.hexshield.test",
    ca: otherCa,
  });
  const outside = await issueFileCertificate({ directory: outsideRoot, name: "outside", dnsName: "app.hexshield.test" });
  valid.certSymlink = join(root, "valid-link.crt");
  await symlink(valid.certPath, valid.certSymlink);
  return {
    directory,
    root,
    trustBundlePath: ca.certPath,
    valid,
    wrongSan,
    mismatch,
    clientOnly,
    wrongChain,
    outside,
    cleanup: () => rm(directory, { recursive: true, force: true }),
  };
}

async function createCertificateAuthority({ directory, name }) {
  const keyPath = join(directory, `${name}.key`);
  const certPath = join(directory, `${name}.crt`);
  await execFileAsync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "1", "-sha256",
    "-subj", `/CN=${name}`,
  ]);
  await chmod(keyPath, 0o600);
  await chmod(certPath, 0o644);
  return { keyPath, certPath };
}

async function issueFileCertificate({ directory, name, dnsName, ca = null, extendedKeyUsage = "serverAuth" }) {
  const keyPath = join(directory, `${name}.key`);
  const csrPath = join(directory, `${name}.csr`);
  const certPath = join(directory, `${name}.crt`);
  const extensionsPath = join(directory, `${name}.ext`);
  await writeFile(extensionsPath, `subjectAltName=DNS:${dnsName}\nextendedKeyUsage=${extendedKeyUsage}\n`);
  await execFileAsync("openssl", [
    "req", "-new", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", csrPath, "-subj", `/CN=${dnsName}`,
  ]);
  const signerArgs = ca
    ? ["-CA", ca.certPath, "-CAkey", ca.keyPath, "-CAcreateserial"]
    : ["-signkey", keyPath];
  await execFileAsync("openssl", [
    "x509", "-req", "-in", csrPath, ...signerArgs,
    "-out", certPath, "-days", "1", "-sha256", "-extfile", extensionsPath,
  ]);
  await chmod(keyPath, 0o600);
  await chmod(certPath, 0o644);
  return { keyPath, certPath };
}

function listenEphemeral(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(resolve));
}

function runtimeArtifactManifest(body) {
  const fullBody = {
    ...body,
    selection_pointer_authoritative: true,
    compatibility_artifacts_authoritative: false,
  };
  return {
    ...fullBody,
    manifest_digest: sha256Hex(JSON.stringify(fullBody, Object.keys(fullBody).sort())),
  };
}

async function writeAtomicJson(path, value) {
  const temporaryPath = `${path}.tmp-${process.pid}-${Date.now()}`;
  await writeFile(temporaryPath, JSON.stringify(value), { mode: 0o644 });
  await rename(temporaryPath, path);
}

function runtimeManifestPaths(root, {
  identity = "app.hexshield.test",
  artifactName = "gateway-server",
  generationId = `${artifactName}-generation-one`,
} = {}) {
  const liveDir = join(root, "live", identity);
  const generationDir = join(liveDir, ".generations", generationId);
  return {
    generationId,
    liveDir,
    generationDir,
    manifestPath: join(liveDir, `${artifactName}.current.json`),
    certificatePath: join(generationDir, `${artifactName}.crt`),
    keyPath: join(generationDir, `${artifactName}.key`),
  };
}

function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function httpJson({ port, method = "GET", path, body = null }) {
  return requestJson(http, { port, method, path, body });
}

function httpRaw({ port, method = "GET", path, body = Buffer.alloc(0), headers = {} }) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: { ...headers, "content-length": body.length },
      timeout: 2000,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({
        statusCode: response.statusCode,
        body: text ? JSON.parse(text) : null,
      });
    });
    request.on("timeout", () => request.destroy(new Error("request timeout")));
    request.on("error", reject);
    if (body.length > 0) {
      request.write(body);
    }
    request.end();
  });
}

function httpSlowJson({ port, path }) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      method: "POST",
      hostname: "127.0.0.1",
      port,
      path,
      headers: { "content-type": "application/json", "transfer-encoding": "chunked" },
      timeout: 2000,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
      request.destroy();
    });
    request.on("timeout", () => request.destroy(new Error("request timeout")));
    request.on("error", reject);
    request.write("{");
  });
}

function httpsJson({ port, method = "GET", path, identity = null, body = null, ca = identity?.ca }) {
  return requestJson(https, {
    port,
    method,
    path,
    body,
    ca,
    cert: identity?.cert,
    key: identity?.key,
    servername: "control.test",
  });
}

function requestJson(protocol, options) {
  return new Promise((resolve, reject) => {
    const request = protocol.request({
      hostname: "127.0.0.1",
      ...options,
      headers: options.body ? { "content-type": "application/json" } : {},
      timeout: 2000,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({
        statusCode: response.statusCode,
        body: text ? JSON.parse(text) : null,
      });
    });
    request.on("timeout", () => request.destroy(new Error("request timeout")));
    request.on("error", reject);
    request.end(options.body ? JSON.stringify(options.body) : undefined);
  });
}
