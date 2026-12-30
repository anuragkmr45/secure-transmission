#!/usr/bin/env node
import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import { access, lstat, readFile, realpath } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import grpc from "@grpc/grpc-js";
import protoLoader from "@grpc/proto-loader";
import protobuf from "protobufjs";

import { BACKEND_IDENTITY_POLICIES } from "../../internal/control-plane/backend-identity.js";
import {
  createIssuedResponseState,
  markIssuedResponseAcknowledged,
  nextIssuedResponseNonce,
  recordIssuedResponse,
  validateIssuedResponseAcknowledgement,
} from "../../internal/control-plane/issued-response-ledger.js";
import { safePublicErrorCode } from "../../internal/logging/redaction.js";
import { createSdsStateStore, deserializeSdsState, serializeSdsState } from "./state-store.js";

export const SDS_VERSION = "gateway-a-sds-v1";
export const SDS_TRUST_BUNDLE_VERSION = "gateway-a-trust-v1";
export const SDS_NODE_ID = "gateway-a";
export const SDS_CLIENT_IDENTITY = "gateway-a.hexshield.test";
export const SDS_SECRET_NAME = "app.hexshield.test/gateway-server";
export const SDS_TRUST_BUNDLE_SECRET_NAME = "hexshield.test/backend-trust-bundle";
export const SDS_SECRET_TYPE_URL = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret";
export const SDS_BAD_ROTATION_VERSION = "gateway-a-sds-bad-v1";
const SDS_SECRET_DNS_PATTERN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;

const repoRoot = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const protoRoot = join(repoRoot, "proto");
const sdsProtoPath = join(protoRoot, "envoy/service/secret/v3/sds.proto");
const secretProtoPath = join(protoRoot, "envoy/extensions/transport_sockets/tls/v3/secret.proto");

const defaultPaths = {
  ca: "/step-ca/certs/root_ca.crt",
  serviceCert: "/var/lib/hexshield/pki/live/sds.hexshield.test/sds-server.crt",
  serviceKey: "/var/lib/hexshield/pki/live/sds.hexshield.test/sds-server.key",
  gatewayCert: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.crt",
  gatewayKey: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.key",
  rotatedGatewayCert: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server-v2.crt",
  rotatedGatewayKey: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server-v2.key",
  trustBundle: "/var/lib/hexshield/pki/trust/root_ca.crt",
};

let secretTypePromise;

export function createSdsState({
  currentGeneration = 1,
  lastKnownGood = {},
  secretHistory = [],
  processedRequestIds = [],
  issuedResponses = [],
  issuedResponseSequence = 0,
  secretName = SDS_SECRET_NAME,
  trustBundleSecretName = SDS_TRUST_BUNDLE_SECRET_NAME,
} = {}) {
  const issuedResponseState = createIssuedResponseState({ issuedResponses, issuedResponseSequence });
  const normalizedSecretName = normalizeInitialSdsSecretName(secretName, {
    expectedArtifact: "gateway-server",
    code: "sds_gateway_secret_name_invalid",
    message: "SDS gateway secret name must be <dns-name>/gateway-server",
  });
  const normalizedTrustBundleSecretName = normalizeInitialSdsSecretName(trustBundleSecretName, {
    expectedArtifact: "backend-trust-bundle",
    code: "sds_trust_bundle_secret_name_invalid",
    message: "SDS trust-bundle secret name must be <dns-name>/backend-trust-bundle",
  });
  return {
    started_at: new Date().toISOString(),
    allowed_node_id: SDS_NODE_ID,
    expected_client_identity: SDS_CLIENT_IDENTITY,
    transport: "grpc-mtls",
    current_generation: currentGeneration,
    processed_request_ids: [...processedRequestIds],
    secret_history: [...secretHistory],
    secret_name: normalizedSecretName,
    trust_bundle_secret_name: normalizedTrustBundleSecretName,
    secrets: {
      [normalizedSecretName]: createSecretStats(SDS_VERSION),
      [normalizedTrustBundleSecretName]: createSecretStats(SDS_TRUST_BUNDLE_VERSION),
    },
    current_secrets: {
      [normalizedSecretName]: initialGatewaySecretConfig({ version: SDS_VERSION, secretName: normalizedSecretName }),
      [normalizedTrustBundleSecretName]: initialTrustBundleConfig({ version: SDS_TRUST_BUNDLE_VERSION, secretName: normalizedTrustBundleSecretName }),
    },
    last_known_good: { ...lastKnownGood },
    ...issuedResponseState,
    streams: new Set(),
  };
}

function normalizeInitialSdsSecretName(value, { expectedArtifact, code, message }) {
  const normalized = String(value ?? "").trim().toLowerCase();
  if (secretArtifactName(normalized) !== expectedArtifact || !SDS_SECRET_DNS_PATTERN.test(secretDnsName(normalized))) {
    throw Object.assign(new Error(message), { code });
  }
  return normalized;
}

export async function processSecretDiscoveryRequest({
  body,
  state,
  secretProvider = null,
  allowedNodeId = SDS_NODE_ID,
  expectedClientIdentity = null,
  authenticatedIdentity = null,
  secretName = null,
  respondOnAck = true,
  stateStore = null,
} = {}) {
  const effectiveSecretName = secretName ?? state.secret_name ?? SDS_SECRET_NAME;
  const nodeId = body?.node?.id;
  if (nodeId !== allowedNodeId) {
    return { statusCode: 403, body: { error: "sds_node_not_authorized" } };
  }
  if (expectedClientIdentity && authenticatedIdentity !== expectedClientIdentity) {
    return { statusCode: 403, body: { error: "sds_node_authentication_required" } };
  }

  const requestedNames = requestedSecretNames(body, state, effectiveSecretName);
  if (requestedNames.length === 0) {
    const empty = {
      version_info: SDS_VERSION,
      resources: [],
      type_url: SDS_SECRET_TYPE_URL,
      nonce: `${SDS_VERSION}:empty`,
    };
    return { statusCode: 200, body: empty };
  }

  const replayOrStale = rejectReplayOrStaleGeneration({ body, state, requestedNames });
  if (replayOrStale) {
    return replayOrStale;
  }

  for (const name of requestedNames) {
    state.secrets[name].requests += 1;
    if (authenticatedIdentity) {
      state.secrets[name].authenticated_requests += 1;
      state.secrets[name].last_authenticated_identity = authenticatedIdentity;
    }
  }

  if (body?.error_detail) {
    const validation = validateSdsAcknowledgement({ body, state, nodeId, requestedNames, mode: "nack" });
    if (!validation.ok) {
      return sdsAcknowledgementRejection(validation.reason);
    }
    markIssuedResponseAcknowledged(validation.entry, "NACKED");
    for (const name of requestedNames) {
      const secretState = state.secrets[name];
      secretState.last_nack_version = validation.entry.version;
      secretState.last_nack_response_nonce = body.response_nonce ?? null;
      secretState.last_nack_rejected_version = rejectedVersionFromNonce(body.response_nonce);
      secretState.last_nack_code = body.error_detail.code ?? "unknown";
    }
    if (requestedNames.every((name) => state.last_known_good[name])) {
      const response = issueSecretDiscoveryResponse({
        state,
        nodeId,
        response: combineSecretResponses(requestedNames.map((name) => state.last_known_good[name])),
        secretNames: requestedNames,
        secretResponsesByName: Object.fromEntries(requestedNames.map((name) => [name, state.last_known_good[name]])),
      });
      for (const name of requestedNames) {
        state.secrets[name].last_known_good_served += 1;
      }
      await persistState(stateStore, state);
      return { statusCode: 200, body: response };
    }
    await persistState(stateStore, state);
    return { statusCode: 409, body: { error: "sds_no_last_known_good" } };
  } else if (body?.response_nonce) {
    const validation = validateSdsAcknowledgement({ body, state, nodeId, requestedNames, mode: "ack" });
    if (!validation.ok) {
      return sdsAcknowledgementRejection(validation.reason);
    }
    markIssuedResponseAcknowledged(validation.entry, "ACKED");
    promoteIssuedSdsResponseToLastKnownGood({ state, entry: validation.entry, secretNames: requestedNames });
    for (const name of requestedNames) {
      state.secrets[name].last_ack_version = validation.entry.version;
    }
    if (!respondOnAck) {
      await persistState(stateStore, state);
      return { statusCode: 200, body: null };
    }
  }

  const { response, secretResponsesByName } = await loadSecretsWithLastKnownGood({ state, secretProvider, secretNames: requestedNames });
  const issuedResponse = issueSecretDiscoveryResponse({
    state,
    nodeId,
    response,
    secretNames: requestedNames,
    secretResponsesByName,
  });
  await persistState(stateStore, state);
  return { statusCode: 200, body: issuedResponse };
}

function validateSdsAcknowledgement({ body, state, nodeId, requestedNames, mode }) {
  return validateIssuedResponseAcknowledgement({
    state,
    plane: "sds",
    resourceKind: "secrets",
    nodeId,
    typeUrl: SDS_SECRET_TYPE_URL,
    versionInfo: body?.version_info,
    responseNonce: body?.response_nonce,
    resourceNames: requestedNames,
    generation: body?.hexshield_generation,
    expectedDigest: body?.hexshield_resource_digest,
    mode,
  });
}

function sdsAcknowledgementRejection(reason) {
  return {
    statusCode: 409,
    body: {
      error: reason,
    },
  };
}

function rejectReplayOrStaleGeneration({ body, state, requestedNames }) {
  const generation = Number(body?.hexshield_generation);
  if (Number.isInteger(generation) && generation < state.current_generation) {
    for (const name of requestedNames) {
      state.secrets[name].stale_generation_rejections += 1;
    }
    return {
      statusCode: 409,
      body: {
        error: "sds_stale_generation_rejected",
        current_generation: state.current_generation,
      },
    };
  }
  const requestId = typeof body?.hexshield_request_id === "string" ? body.hexshield_request_id.trim() : "";
  if (!requestId) {
    return null;
  }
  if (state.processed_request_ids.includes(requestId)) {
    for (const name of requestedNames) {
      state.secrets[name].replay_rejections += 1;
    }
    return {
      statusCode: 409,
      body: {
        error: "sds_replay_rejected",
      },
    };
  }
  state.processed_request_ids.push(requestId);
  return null;
}

function recordSecretHistory({ state, secretName, version, response }) {
  state.secret_history.push({
    secret_name: secretName,
    version,
    resource_count: response.resources.length,
    served_at: new Date().toISOString(),
  });
  while (state.secret_history.length > 20) {
    state.secret_history.shift();
  }
}

export async function buildGatewayServerSecretResponse({
  version = SDS_VERSION,
  secretName = SDS_SECRET_NAME,
  manifestPath = process.env.HEXSHIELD_SDS_GATEWAY_MATERIAL_MANIFEST,
  certPath = process.env.HEXSHIELD_SDS_GATEWAY_CERT ?? defaultPaths.gatewayCert,
  keyPath = process.env.HEXSHIELD_SDS_GATEWAY_KEY ?? defaultPaths.gatewayKey,
  trustBundlePath = process.env.HEXSHIELD_SDS_GATEWAY_TRUST_BUNDLE,
  allowedRoot = process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT ?? "/var/lib/hexshield/pki",
  requiredOwnerUid = process.env.HEXSHIELD_SDS_REQUIRED_OWNER_UID,
  expectedDnsName = process.env.HEXSHIELD_SDS_GATEWAY_DNS_NAME ?? secretDnsName(secretName),
  validateFiles = true,
} = {}) {
  const selectedManifestPath = await selectGatewayMaterialManifest({ manifestPath, allowedRoot, secretName });
  const material = await resolveGatewayMaterialReference({
    manifestPath: selectedManifestPath,
    certPath,
    keyPath,
    allowedRoot,
    secretName,
  });
  let validation = null;
  if (validateFiles) {
    validation = await validateGatewaySecretMaterial({
      certPath: material.certPath,
      keyPath: material.keyPath,
      trustBundlePath,
      allowedRoot,
      requiredOwnerUid,
      expectedDnsName,
    });
    validateRuntimeManifestMaterial({ manifest: material.manifest, validation });
  }
  const secret = await buildGatewayServerSecretAny({ secretName, certPath: material.certPath, keyPath: material.keyPath });
  return {
    version_info: version,
    resources: [secret],
    type_url: SDS_SECRET_TYPE_URL,
    nonce: `${version}:${secretName}`,
  };
}

async function selectGatewayMaterialManifest({ manifestPath, allowedRoot, secretName }) {
  if (typeof manifestPath === "string" && manifestPath.trim()) {
    return manifestPath;
  }
  const candidate = defaultGatewayMaterialManifestPath({ allowedRoot, secretName });
  try {
    await access(candidate);
    return candidate;
  } catch {
    return null;
  }
}

function defaultGatewayMaterialManifestPath({ allowedRoot, secretName }) {
  const root = resolve(nonEmptyString(allowedRoot, "SDS allowed root"));
  return join(
    root,
    "live",
    secretDnsName(secretName),
    `${secretArtifactName(secretName)}.current.json`,
  );
}

async function resolveGatewayMaterialReference({ manifestPath, certPath, keyPath, allowedRoot, secretName }) {
  if (!manifestPath) {
    return { certPath, keyPath, manifest: null };
  }
  const manifestFile = await validateSdsMaterialFile({
    filePath: manifestPath,
    allowedRoot,
    requiredOwnerUid: null,
    kind: "runtime-artifact-manifest",
  });
  let manifest;
  try {
    manifest = JSON.parse(await readFile(manifestFile.realPath, "utf8"));
  } catch {
    throw sdsMaterialError("sds_runtime_manifest_invalid");
  }
  if (
    manifest?.schema_version !== 1
    || manifest.kind !== "hexshield-runtime-artifact-manifest"
    || manifest.identity !== secretDnsName(secretName)
    || manifest.artifact_name !== secretArtifactName(secretName)
    || typeof manifest.generation_id !== "string"
    || typeof manifest.certificate_path !== "string"
    || typeof manifest.key_path !== "string"
    || !/^[a-f0-9]{64}$/.test(String(manifest.certificate_sha256 ?? ""))
    || !/^[a-f0-9]{64}$/.test(String(manifest.key_reference_sha256 ?? ""))
    || manifest.private_key_bytes_recorded !== false
    || manifest.selection_pointer_authoritative !== true
    || manifest.compatibility_artifacts_authoritative !== false
    || !/^[a-f0-9]{64}$/.test(String(manifest.manifest_digest ?? ""))
  ) {
    throw sdsMaterialError("sds_runtime_manifest_invalid");
  }
  if (runtimeArtifactManifestDigest(manifest) !== manifest.manifest_digest) {
    throw sdsMaterialError("sds_runtime_manifest_digest_mismatch");
  }
  await validateRuntimeManifestPointer({
    manifest,
    manifestPath: manifestFile.realPath,
    allowedRoot,
    secretName,
  });
  return {
    certPath: manifest.certificate_path,
    keyPath: manifest.key_path,
    manifest,
  };
}

async function validateRuntimeManifestPointer({ manifest, manifestPath, allowedRoot, secretName }) {
  const rootRealPath = await realpath(resolve(nonEmptyString(allowedRoot, "SDS allowed root")));
  const identity = secretDnsName(secretName);
  const artifactName = secretArtifactName(secretName);
  const generationId = String(manifest.generation_id ?? "");
  if (!generationId.startsWith(`${artifactName}-`) || !/^[a-z0-9][a-z0-9.-]{0,160}$/i.test(generationId)) {
    throw sdsMaterialError("sds_runtime_manifest_invalid");
  }
  const expectedManifestPath = join(rootRealPath, "live", identity, `${artifactName}.current.json`);
  const expectedGenerationDir = join(rootRealPath, "live", identity, ".generations", generationId);
  const expectedCertificatePath = join(expectedGenerationDir, `${artifactName}.crt`);
  const expectedKeyPath = join(expectedGenerationDir, `${artifactName}.key`);
  if (
    resolve(manifestPath) !== expectedManifestPath
    || resolve(manifest.certificate_path) !== expectedCertificatePath
    || resolve(manifest.key_path) !== expectedKeyPath
  ) {
    throw sdsMaterialError("sds_runtime_manifest_pointer_invalid");
  }
}

function validateRuntimeManifestMaterial({ manifest, validation }) {
  if (!manifest || !validation) {
    return;
  }
  if (
    manifest.certificate_sha256 !== validation.certificate_sha256
    || manifest.key_reference_sha256 !== validation.key_reference_sha256
  ) {
    throw sdsMaterialError("sds_runtime_manifest_material_mismatch");
  }
}

export async function buildGatewayServerSecretAny({ secretName = SDS_SECRET_NAME, certPath, keyPath }) {
  const Secret = await loadSecretType();
  const message = Secret.create({
    name: secretName,
    tls_certificate: {
      certificate_chain: {
        filename: certPath,
      },
      ...keyDataSource(keyPath),
    },
  });
  return {
    type_url: SDS_SECRET_TYPE_URL,
    value: Secret.encode(message).finish(),
  };
}

export async function buildTrustBundleSecretResponse({
  version = SDS_TRUST_BUNDLE_VERSION,
  secretName = SDS_TRUST_BUNDLE_SECRET_NAME,
  trustBundlePath = process.env.HEXSHIELD_SDS_TRUST_BUNDLE ?? defaultPaths.trustBundle,
  allowedRoot = process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT ?? "/var/lib/hexshield/pki",
  requiredOwnerUid = process.env.HEXSHIELD_SDS_REQUIRED_OWNER_UID,
  validateFiles = true,
} = {}) {
  if (validateFiles) {
    await validateTrustBundleMaterial({ trustBundlePath, allowedRoot, requiredOwnerUid });
  }
  const secret = await buildTrustBundleSecretAny({ secretName, trustBundlePath });
  return {
    version_info: version,
    resources: [secret],
    type_url: SDS_SECRET_TYPE_URL,
    nonce: `${version}:${secretName}`,
  };
}

export async function buildTrustBundleSecretAny({
  secretName = SDS_TRUST_BUNDLE_SECRET_NAME,
  trustBundlePath,
}) {
  const Secret = await loadSecretType();
  const message = Secret.create({
    name: secretName,
    validation_context: {
      trusted_ca: {
        filename: trustBundlePath,
      },
    },
  });
  return {
    type_url: SDS_SECRET_TYPE_URL,
    value: Secret.encode(message).finish(),
  };
}

async function prepareGatewaySecretRotation({
  generation,
  version,
  secretName,
  certPath,
  keyPath,
  trustBundlePath,
  allowedRoot,
  requiredOwnerUid,
  expectedDnsName,
  validateFiles,
} = {}) {
  const validation = validateFiles
    ? await validateGatewaySecretMaterial({ certPath, keyPath, trustBundlePath, allowedRoot, requiredOwnerUid, expectedDnsName })
    : null;
  const response = await buildGatewayServerSecretResponse({
    version,
    secretName,
    certPath,
    keyPath,
    trustBundlePath,
    allowedRoot,
    requiredOwnerUid,
    expectedDnsName,
    validateFiles: false,
  });
  return {
    response,
    generationManifest: buildGatewayGenerationManifest({
      generation,
      version,
      secretName,
      certPath,
      keyPath,
      trustBundlePath,
      expectedDnsName,
      allowedRoot,
      validation,
    }),
  };
}

async function prepareTrustBundleRotation({
  generation,
  version,
  secretName,
  trustBundlePath,
  backendIdentityPolicy,
  backendIdentity,
  allowedRoot,
  requiredOwnerUid,
  validateFiles,
} = {}) {
  const validation = validateFiles
    ? await validateTrustBundleMaterial({ trustBundlePath, allowedRoot, requiredOwnerUid })
    : null;
  const response = await buildTrustBundleSecretResponse({
    version,
    secretName,
    trustBundlePath,
    backendIdentityPolicy,
    backendIdentity,
    allowedRoot,
    requiredOwnerUid,
    validateFiles: false,
  });
  return {
    response,
    generationManifest: buildTrustBundleGenerationManifest({
      generation,
      version,
      secretName,
      trustBundlePath,
      backendIdentityPolicy,
      backendIdentity,
      allowedRoot,
      validation,
    }),
  };
}

export function createHttpServer() {
  return http.createServer(async (request, response) => {
    if (request.method === "GET" && request.url === "/healthz") {
      return sendJson(response, 200, { ok: true, service: "hexshield-sds" });
    }
    return sendJson(response, 404, { error: "not found" });
  });
}

export function createManagementServer({
  state = createSdsState(),
  tlsOptions,
  controllerIdentities = [],
  stateStore = null,
} = {}) {
  if (!tlsOptions) {
    throw Object.assign(new Error("SDS management requires TLS configuration"), {
      code: "sds_management_tls_required",
    });
  }
  const scopedControllers = normalizeIdentityList(controllerIdentities);
  const server = https.createServer(tlsOptions, async (request, response) => {
    try {
      const authorization = authorizeControllerRequest(request, scopedControllers);
      if (!authorization.ok) {
        return sendJson(response, authorization.statusCode, { error: authorization.error });
      }
      if (request.method === "GET" && request.url === "/state") {
        return sendJson(response, 200, sanitizeState(state));
      }
      if (request.method === "POST" && request.url === "/rotate") {
        const result = await rotateSdsSecret({ state, stateStore });
        return sendJson(response, result.statusCode, result.body);
      }
      if (request.method === "POST" && request.url === "/rotate-renewed-certificate") {
        const body = await readJsonBody(request);
        const result = await rotateRenewedCertificateFromControlRequest({ state, body, stateStore });
        return sendJson(response, result.statusCode, result.body);
      }
      if (request.method === "POST" && request.url === "/rotate-trust-bundle") {
        const result = await rotateTrustBundleSecret({ state, stateStore });
        return sendJson(response, result.statusCode, result.body);
      }
      if (request.method === "POST" && request.url === "/gateway-deployment") {
        const body = await readJsonBody(request);
        const previous = stateStore ? serializeSdsState(state) : null;
        const result = applyGatewayDeploymentPlanToSdsState(state, body);
        await persistStateWithRollback(stateStore, state, previous);
        return sendJson(response, result.statusCode, result.body);
      }
      if (request.method === "POST" && request.url === "/inject-invalid") {
        const result = await pushInvalidSdsSecret({ state, stateStore });
        return sendJson(response, result.statusCode, result.body);
      }
      return sendJson(response, 404, { error: "not found" });
    } catch (error) {
      const statusCode = error.code === "sds_durability_unavailable" ? 503 : 500;
      return sendJson(response, statusCode, { error: safePublicErrorCode(error?.code, "sds_control_error") });
    }
  });
  enforceTlsIdentityAllowlist(server, scopedControllers);
  return server;
}

export async function listen({
  grpcPort = Number(process.env.HEXSHIELD_SDS_GRPC_PORT ?? 8085),
  httpPort = Number(process.env.HEXSHIELD_SDS_HTTP_PORT ?? 8086),
  managementPort = Number(process.env.HEXSHIELD_SDS_MANAGEMENT_PORT ?? 8087),
  host = "0.0.0.0",
  state = null,
  stateStore = stateStoreFromEnv(),
  allowedNodeId = process.env.HEXSHIELD_SDS_ALLOWED_NODE_ID ?? SDS_NODE_ID,
  expectedClientIdentity = process.env.HEXSHIELD_SDS_CLIENT_IDENTITY ?? SDS_CLIENT_IDENTITY,
  controllerIdentities = normalizeIdentityList(process.env.HEXSHIELD_SDS_CONTROLLER_IDENTITIES),
} = {}) {
  if (!state) {
    try {
      state = await recoverSdsState({ stateStore, allowedNodeId });
    } catch (error) {
      await stateStore?.close?.().catch(() => {});
      throw error;
    }
  }
  state.allowed_node_id = allowedNodeId;
  state.expected_client_identity = expectedClientIdentity;
  const grpcServer = await createGrpcServer({ state, allowedNodeId, expectedClientIdentity, stateStore });
  await bindGrpc(grpcServer, `${host}:${grpcPort}`, await loadServerCredentials());
  const httpServer = createHttpServer();
  await new Promise((resolve) => httpServer.listen(httpPort, host, resolve));
  const managementServer = createManagementServer({
    state,
    stateStore,
    controllerIdentities,
    tlsOptions: await loadManagementTlsOptions(),
  });
  managementServer.on("close", () => {
    stateStore?.close?.().catch(() => {});
  });
  await new Promise((resolve) => managementServer.listen(managementPort, host, resolve));
  return { grpcServer, httpServer, managementServer, state };
}

async function createGrpcServer({ state, allowedNodeId, expectedClientIdentity, stateStore }) {
  const packageDefinition = await protoLoader.load(sdsProtoPath, {
    includeDirs: [protoRoot],
    keepCase: true,
    longs: String,
    enums: String,
    defaults: true,
    oneofs: true,
  });
  const loaded = grpc.loadPackageDefinition(packageDefinition);
  const service = loaded.envoy.service.secret.v3.SecretDiscoveryService.service;
  const server = new grpc.Server();
  server.addService(service, {
    StreamSecrets(call) {
      let registered = false;
      call.on("data", async (body) => {
        try {
          const result = await processSecretDiscoveryRequest({
            body,
            state,
            allowedNodeId,
            expectedClientIdentity,
            authenticatedIdentity: peerDnsIdentity(call),
            respondOnAck: false,
            stateStore,
          });
          if (result.statusCode !== 200) {
            return call.destroy(grpcError(result.body.error, grpc.status.PERMISSION_DENIED));
          }
          if (!registered) {
            registerStream(state, call, {
              nodeId: body?.node?.id,
              resourceNames: requestedSecretNames(body, state, state.secret_name ?? SDS_SECRET_NAME),
            });
            registered = true;
          }
          if (result.body) {
            call.write(result.body);
          }
        } catch (error) {
          call.destroy(grpcError(error.code ?? "sds_server_error", grpc.status.UNAVAILABLE));
        }
      });
      call.on("end", () => call.end());
    },
    FetchSecrets(call, callback) {
      processSecretDiscoveryRequest({
        body: call.request,
        state,
        allowedNodeId,
        expectedClientIdentity,
        authenticatedIdentity: peerDnsIdentity(call),
        stateStore,
      })
        .then((result) => {
          if (result.statusCode !== 200) {
            callback(grpcError(result.body.error, grpc.status.PERMISSION_DENIED));
            return;
          }
          callback(null, result.body);
        })
        .catch((error) => callback(grpcError(error.code ?? "sds_server_error", grpc.status.UNAVAILABLE)));
    },
  });
  return server;
}

async function loadSecretsWithLastKnownGood({ state, secretProvider, secretNames }) {
  const responses = [];
  const secretResponsesByName = {};
  for (const name of secretNames) {
    const response = await loadSecretWithLastKnownGood({ state, secretProvider, secretName: name });
    responses.push(response);
    secretResponsesByName[name] = response;
  }
  return {
    response: combineSecretResponses(responses),
    secretResponsesByName,
  };
}

async function loadSecretWithLastKnownGood({ state, secretProvider, secretName }) {
  try {
    const provider = secretProvider ?? (() => buildSecretResponse(state.current_secrets[secretName]));
    return await provider(secretName);
  } catch (error) {
    if (!state.last_known_good[secretName]) {
      throw Object.assign(new Error("no last-known-good SDS secret is available"), { code: "sds_no_last_known_good" });
    }
    state.secrets[secretName].last_known_good_served += 1;
    return state.last_known_good[secretName];
  }
}

function combineSecretResponses(responses) {
  const resources = responses.flatMap((response) => response.resources);
  const version = responses.map((response) => response.version_info).join("+");
  return {
    version_info: version,
    resources,
    type_url: SDS_SECRET_TYPE_URL,
    nonce: null,
  };
}

function issueSecretDiscoveryResponse({ state, nodeId, response, secretNames, secretResponsesByName = null }) {
  const issuedResponse = {
    ...response,
    nonce: nextIssuedResponseNonce(state, `${response.version_info}:${secretNames.join(",")}`),
  };
  for (const name of secretNames) {
    const secretState = state.secrets[name];
    const version = secretResponsesByName?.[name]?.version_info ?? issuedResponse.version_info;
    secretState.last_served_version = version;
    recordSecretHistory({ state, secretName: name, version, response: secretResponsesByName?.[name] ?? issuedResponse });
  }
  recordIssuedResponse({
    state,
    plane: "sds",
    resourceKind: "secrets",
    nodeId,
    typeUrl: issuedResponse.type_url,
    version: issuedResponse.version_info,
    nonce: issuedResponse.nonce,
    generation: state.current_generation,
    resourceNames: secretNames,
    resources: issuedResponse.resources,
    response: issuedResponse,
    secretResponsesByName,
  });
  return issuedResponse;
}

function promoteIssuedSdsResponseToLastKnownGood({ state, entry, secretNames }) {
  for (const name of secretNames) {
    const secretResponse = entry.secret_responses_by_name?.[name] ?? entry.response;
    state.last_known_good[name] = structuredClone(secretResponse);
    state.secrets[name].last_known_good_version = secretResponse.version_info ?? entry.version;
  }
}

export async function recoverSdsState({ stateStore = null, allowedNodeId = SDS_NODE_ID } = {}) {
  if (!stateStore) {
    return createSdsState();
  }
  let encoded;
  try {
    encoded = await stateStore.load(allowedNodeId);
  } catch (error) {
    throw Object.assign(new Error("SDS durable state recovery failed", { cause: error }), {
      code: "sds_durability_unavailable",
    });
  }
  if (!encoded) {
    const state = createSdsState();
    state.allowed_node_id = allowedNodeId;
    await persistState(stateStore, state);
    return state;
  }
  const document = deserializeSdsState(encoded);
  const state = createSdsState({
    currentGeneration: document.current_generation,
    lastKnownGood: document.last_known_good,
    secretHistory: document.secret_history,
    processedRequestIds: document.processed_request_ids,
    issuedResponses: document.issued_responses,
    issuedResponseSequence: document.issued_response_sequence,
    secretName: document.secret_name ?? SDS_SECRET_NAME,
    trustBundleSecretName: document.trust_bundle_secret_name ?? SDS_TRUST_BUNDLE_SECRET_NAME,
  });
  state.allowed_node_id = allowedNodeId;
  state.secret_name = document.secret_name ?? state.secret_name;
  state.trust_bundle_secret_name = document.trust_bundle_secret_name ?? state.trust_bundle_secret_name;
  state.current_secrets = document.current_secrets;
  state.secrets = document.secrets;
  return state;
}

export function applyGatewayDeploymentPlanToSdsState(state, plan) {
  if (isSdsGatewayRemovalPlan(plan)) {
    return applyGatewayRemovalPlanToSdsState(state, plan);
  }
  const deployment = normalizeSdsGatewayDeploymentPlan(plan);
  const previousSecretName = state.secret_name;
  state.current_generation = nextRuntimeGeneration(state.current_generation, deployment.generation);
  state.secret_name = deployment.gatewaySecretName;
  state.trust_bundle_secret_name = deployment.trustBundleSecretName;
  for (const gatewaySecret of deployment.gatewaySecrets) {
    state.secrets[gatewaySecret.name] = state.secrets[gatewaySecret.name] ?? createSecretStats(gatewaySecret.version);
    state.secrets[gatewaySecret.name].current_version = gatewaySecret.version;
    state.current_secrets[gatewaySecret.name] = initialGatewaySecretConfig({
      version: gatewaySecret.version,
      secretName: gatewaySecret.name,
    });
  }
  state.secrets[deployment.trustBundleSecretName] = state.secrets[deployment.trustBundleSecretName] ?? createSecretStats(SDS_TRUST_BUNDLE_VERSION);
  state.current_secrets[deployment.trustBundleSecretName] = state.current_secrets[deployment.trustBundleSecretName] ??
    initialTrustBundleConfig({ version: SDS_TRUST_BUNDLE_VERSION, secretName: deployment.trustBundleSecretName });
  refreshActiveStreamCount(state);
  return {
    statusCode: 202,
    body: {
      ok: true,
      action: "gateway-deployment",
      previous_secret_name: previousSecretName,
      secret_name: state.secret_name,
      gateway_secret_version: deployment.gatewaySecretVersion,
      acknowledged: false,
      runtime_verified: false,
    },
  };
}

export function applyGatewayRemovalPlanToSdsState(state, plan) {
  const removal = normalizeSdsGatewayRemovalPlan(plan);
  const previousSecretName = state.secret_name;
  state.current_generation = nextRuntimeGeneration(state.current_generation, removal.generation);
  if (removal.gatewaySecrets) {
    const remainingGatewaySecretNames = new Set(removal.gatewaySecrets.map((secret) => secret.name));
    for (const secretName of Object.keys(state.current_secrets)) {
      if (secretArtifactName(secretName) === "gateway-server" && !remainingGatewaySecretNames.has(secretName)) {
        delete state.current_secrets[secretName];
        delete state.secrets[secretName];
      }
    }
    for (const gatewaySecret of removal.gatewaySecrets) {
      state.secrets[gatewaySecret.name] = state.secrets[gatewaySecret.name] ?? createSecretStats(gatewaySecret.version);
      state.secrets[gatewaySecret.name].current_version = gatewaySecret.version;
      state.current_secrets[gatewaySecret.name] = initialGatewaySecretConfig({
        version: gatewaySecret.version,
        secretName: gatewaySecret.name,
      });
    }
  } else {
    delete state.current_secrets[removal.gatewaySecretName];
    delete state.secrets[removal.gatewaySecretName];
  }
  if (state.secret_name === removal.gatewaySecretName || !state.current_secrets[state.secret_name]) {
    state.secret_name = Object.keys(state.current_secrets).find((secretName) => secretArtifactName(secretName) === "gateway-server") ?? removal.gatewaySecretName;
  }
  refreshActiveStreamCount(state);
  return {
    statusCode: 202,
    body: {
      ok: true,
      action: "gateway-removal",
      previous_secret_name: previousSecretName,
      secret_name: removal.gatewaySecretName,
      acknowledged: false,
      runtime_verified: false,
    },
  };
}

function isSdsGatewayRemovalPlan(plan) {
  const deployment = plan?.gateway_deployment ?? plan;
  return String(deployment?.operation ?? "").trim().toLowerCase() === "remove";
}

function normalizeSdsGatewayRemovalPlan(plan) {
  const deployment = plan?.gateway_deployment ?? plan;
  const generation = Number(deployment?.generation);
  const gatewaySecretName = normalizeInitialSdsSecretName(deployment?.sds?.gateway_secret_name, {
    expectedArtifact: "gateway-server",
    code: "sds_gateway_removal_secret_name_invalid",
    message: "SDS gateway removal secret name must be <dns-name>/gateway-server",
  });
  if (!Number.isInteger(generation) || generation < 1) {
    throw Object.assign(new Error("SDS gateway removal generation is invalid"), { code: "sds_gateway_removal_generation_invalid" });
  }
  const gatewaySecrets = Array.isArray(deployment?.applications)
    ? normalizeSdsGatewayDeploymentSecrets(deployment.applications)
    : null;
  if (gatewaySecrets && gatewaySecrets.some((secret) => secret.name === gatewaySecretName)) {
    throw Object.assign(new Error("SDS gateway removal application list must not include the removed gateway secret"), {
      code: "sds_gateway_removal_secret_present",
    });
  }
  return {
    generation,
    gatewaySecretName,
    gatewaySecrets,
  };
}

function nextRuntimeGeneration(currentGeneration, candidateGeneration) {
  const current = Number(currentGeneration);
  const candidate = Number(candidateGeneration);
  if (!Number.isInteger(current) || current < 1) {
    return candidate;
  }
  return Math.max(current, candidate);
}

function normalizeSdsGatewayDeploymentPlan(plan) {
  const deployment = plan?.gateway_deployment ?? plan;
  const generation = Number(deployment?.generation);
  const gatewaySecretName = normalizeInitialSdsSecretName(deployment?.sds?.gateway_secret_name, {
    expectedArtifact: "gateway-server",
    code: "sds_gateway_deployment_secret_name_invalid",
    message: "SDS gateway deployment secret name must be <dns-name>/gateway-server",
  });
  const trustBundleSecretName = normalizeInitialSdsSecretName(deployment?.sds?.trust_bundle_secret_name ?? SDS_TRUST_BUNDLE_SECRET_NAME, {
    expectedArtifact: "backend-trust-bundle",
    code: "sds_gateway_deployment_trust_bundle_invalid",
    message: "SDS gateway deployment trust-bundle secret name must be <dns-name>/backend-trust-bundle",
  });
  if (!Number.isInteger(generation) || generation < 1) {
    throw Object.assign(new Error("SDS gateway deployment generation is invalid"), { code: "sds_gateway_deployment_generation_invalid" });
  }
  const gatewayCluster = String(deployment?.gateway_cluster ?? "").trim().toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(gatewayCluster)) {
    throw Object.assign(new Error("SDS gateway deployment cluster is invalid"), { code: "sds_gateway_deployment_cluster_invalid" });
  }
  const gatewaySecretVersion = String(deployment?.sds?.gateway_secret_version ?? `${gatewayCluster}-sds-v${generation}`).trim();
  if (!/^[a-z0-9][a-z0-9._:-]{0,127}$/i.test(gatewaySecretVersion)) {
    throw Object.assign(new Error("SDS gateway deployment secret version is invalid"), { code: "sds_gateway_deployment_secret_version_invalid" });
  }
  const gatewaySecrets = Array.isArray(deployment?.applications)
    ? normalizeSdsGatewayDeploymentSecrets(deployment.applications)
    : [{ name: gatewaySecretName, version: gatewaySecretVersion }];
  if (!gatewaySecrets.some((secret) => secret.name === gatewaySecretName)) {
    throw Object.assign(new Error("SDS gateway deployment application list must include the deployed gateway secret"), {
      code: "sds_gateway_deployment_secret_missing",
    });
  }
  return {
    generation,
    gatewaySecretName,
    trustBundleSecretName,
    gatewaySecretVersion,
    gatewaySecrets,
  };
}

function normalizeSdsGatewayDeploymentSecrets(applications) {
  const seen = new Set();
  return applications.map((application) => {
    const name = normalizeInitialSdsSecretName(application?.sds?.gateway_secret_name ?? application?.gatewaySecretName ?? application?.gateway_secret_name, {
      expectedArtifact: "gateway-server",
      code: "sds_gateway_deployment_secret_name_invalid",
      message: "SDS gateway deployment secret name must be <dns-name>/gateway-server",
    });
    const version = String(application?.sds?.gateway_secret_version ?? "").trim();
    if (!/^[a-z0-9][a-z0-9._:-]{0,127}$/i.test(version)) {
      throw Object.assign(new Error("SDS gateway deployment secret version is invalid"), { code: "sds_gateway_deployment_secret_version_invalid" });
    }
    if (seen.has(name)) {
      throw Object.assign(new Error("SDS gateway deployment secret names must be unique"), { code: "sds_gateway_deployment_secret_duplicate" });
    }
    seen.add(name);
    return { name, version };
  });
}

export async function rotateSdsSecret({
  state,
  secretName = SDS_SECRET_NAME,
  certPath = process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_CERT ?? defaultPaths.rotatedGatewayCert,
  keyPath = process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_KEY ?? defaultPaths.rotatedGatewayKey,
  trustBundlePath = process.env.HEXSHIELD_SDS_GATEWAY_TRUST_BUNDLE,
  allowedRoot = process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT ?? "/var/lib/hexshield/pki",
  requiredOwnerUid = process.env.HEXSHIELD_SDS_REQUIRED_OWNER_UID,
  expectedDnsName = process.env.HEXSHIELD_SDS_GATEWAY_DNS_NAME ?? secretDnsName(secretName),
  validateFiles = true,
  stateStore = null,
} = {}) {
  const previous = stateStore ? serializeSdsState(state) : null;
  const secretState = state.secrets[secretName];
  const nextVersion = `gateway-a-sds-v${Number(secretState.successful_rotations ?? 0) + 2}`;
  const { response, generationManifest } = await prepareGatewaySecretRotation({
    generation: state.current_generation + 1,
    version: nextVersion,
    secretName,
    certPath,
    keyPath,
    trustBundlePath,
    allowedRoot,
    requiredOwnerUid,
    expectedDnsName,
    validateFiles,
  });
  state.current_secrets[secretName] = {
    kind: "gateway-certificate",
    version: nextVersion,
    secretName,
    certPath,
    keyPath,
    generation_manifest: generationManifest,
  };
  secretState.current_version = nextVersion;
  secretState.successful_rotations += 1;
  state.current_generation += 1;
  await persistStateWithRollback(stateStore, state, previous);
  const pushed = pushResponseToStreams(state, response, { secretNames: [secretName], secretResponsesByName: { [secretName]: response } });
  return {
    statusCode: pushed > 0 ? 202 : 409,
    body: {
      ok: pushed > 0,
      action: "rotate",
      version: nextVersion,
      pushed_streams: pushed,
    },
  };
}

export async function rotateSdsSecretFromCertificateVersion({
  state,
  certificateVersion,
  secretName = SDS_SECRET_NAME,
  allowedRoot = process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT ?? "/var/lib/hexshield/pki",
  requiredOwnerUid = process.env.HEXSHIELD_SDS_REQUIRED_OWNER_UID,
  expectedDnsName = process.env.HEXSHIELD_SDS_GATEWAY_DNS_NAME ?? secretDnsName(secretName),
  trustBundlePath = process.env.HEXSHIELD_SDS_GATEWAY_TRUST_BUNDLE,
  validateFiles = true,
  stateStore = null,
} = {}) {
  const previous = stateStore ? serializeSdsState(state) : null;
  const rotation = normalizeCertificateVersionRotation(certificateVersion);
  const { response, generationManifest } = await prepareGatewaySecretRotation({
    generation: state.current_generation + 1,
    version: rotation.version,
    secretName,
    certPath: rotation.certificate_pem_path,
    keyPath: rotation.key_path,
    trustBundlePath: rotation.trust_bundle_path ?? trustBundlePath,
    allowedRoot,
    requiredOwnerUid,
    expectedDnsName,
    validateFiles,
  });
  const secretState = state.secrets[secretName];
  state.current_secrets[secretName] = {
    kind: "gateway-certificate",
    version: rotation.version,
    secretName,
    certPath: rotation.certificate_pem_path,
    keyPath: rotation.key_path,
    certificateId: rotation.certificate_id,
    serialNumber: rotation.serial_number,
    generation_manifest: generationManifest,
  };
  secretState.current_version = rotation.version;
  secretState.last_certificate_id = rotation.certificate_id;
  secretState.last_serial_number = rotation.serial_number;
  secretState.successful_rotations += 1;
  state.current_generation += 1;
  await persistStateWithRollback(stateStore, state, previous);
  const pushed = pushResponseToStreams(state, response, { secretNames: [secretName], secretResponsesByName: { [secretName]: response } });
  return {
    statusCode: pushed > 0 ? 202 : 409,
    body: {
      ok: pushed > 0,
      action: "rotate-renewed-certificate",
      version: rotation.version,
      certificate_id: rotation.certificate_id,
      serial_number: rotation.serial_number,
      pushed_streams: pushed,
      raw_private_key_returned: false,
      key_reference_returned: false,
    },
  };
}

export async function rotateRenewedCertificateFromControlRequest({ state, body = {}, stateStore = null }) {
  const requestBody = body && typeof body === "object" ? body : {};
  const input = requestBody.certificate_version ?? requestBody;
  const certificatePath = nonEmptyString(
    input.certificate_pem_path ?? process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_CERT ?? defaultPaths.rotatedGatewayCert,
    "certificate path",
  );
  const keyReference = nonEmptyString(
    input.key_reference ?? `file:${process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_KEY ?? defaultPaths.rotatedGatewayKey}`,
    "key reference",
  );
  const certificateVersion = {
    id: input.id ?? input.certificate_id ?? "88888888-8888-4888-8888-888888888888",
    status: input.status ?? "ISSUED",
    serial_number: input.serial_number ?? await readCertificateSerial(certificatePath),
    certificate_pem_path: certificatePath,
    key_reference: keyReference,
    trust_bundle_path: input.trust_bundle_path ?? process.env.HEXSHIELD_SDS_GATEWAY_TRUST_BUNDLE,
  };
  const secretName = requestBody.gateway_secret_name ??
    requestBody.gatewaySecretName ??
    input.gateway_secret_name ??
    input.gatewaySecretName ??
    SDS_SECRET_NAME;
  return rotateSdsSecretFromCertificateVersion({ state, certificateVersion, secretName, stateStore });
}

export async function rotateTrustBundleSecret({
  state,
  secretName = SDS_TRUST_BUNDLE_SECRET_NAME,
  trustBundlePath = process.env.HEXSHIELD_SDS_ROTATED_TRUST_BUNDLE ?? process.env.HEXSHIELD_SDS_TRUST_BUNDLE ?? defaultPaths.trustBundle,
  backendIdentityPolicy = process.env.HEXSHIELD_BACKEND_IDENTITY_POLICY ?? BACKEND_IDENTITY_POLICIES.DNS_SAN,
  backendIdentity = process.env.HEXSHIELD_BACKEND_IDENTITY ?? "backend.hexshield.test",
  requiredOwnerUid = process.env.HEXSHIELD_SDS_REQUIRED_OWNER_UID,
  validateFiles = true,
  stateStore = null,
} = {}) {
  const previous = stateStore ? serializeSdsState(state) : null;
  const secretState = state.secrets[secretName];
  const nextVersion = `gateway-a-trust-v${Number(secretState.successful_rotations ?? 0) + 2}`;
  const { response, generationManifest } = await prepareTrustBundleRotation({
    generation: state.current_generation + 1,
    version: nextVersion,
    secretName,
    trustBundlePath,
    backendIdentityPolicy,
    backendIdentity,
    validateFiles,
    allowedRoot: process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT ?? "/var/lib/hexshield/pki",
    requiredOwnerUid,
  });
  state.current_secrets[secretName] = {
    kind: "trust-bundle",
    version: nextVersion,
    secretName,
    trustBundlePath,
    backendIdentityPolicy,
    backendIdentity,
    generation_manifest: generationManifest,
  };
  secretState.current_version = nextVersion;
  secretState.successful_rotations += 1;
  state.current_generation += 1;
  await persistStateWithRollback(stateStore, state, previous);
  const pushed = pushResponseToStreams(state, response, { secretNames: [secretName], secretResponsesByName: { [secretName]: response } });
  return {
    statusCode: pushed > 0 ? 202 : 409,
    body: {
      ok: pushed > 0,
      action: "rotate-trust-bundle",
      version: nextVersion,
      pushed_streams: pushed,
    },
  };
}

export async function pushInvalidSdsSecret({
  state,
  secretName = SDS_SECRET_NAME,
  version = SDS_BAD_ROTATION_VERSION,
  stateStore = null,
} = {}) {
  const previous = stateStore ? serializeSdsState(state) : null;
  const response = {
    version_info: version,
    resources: [
      await buildGatewayServerSecretAny({
        secretName,
        certPath: "/var/lib/hexshield/pki/invalid/missing-gateway-server.crt",
        keyPath: "/var/lib/hexshield/pki/invalid/missing-gateway-server.key",
      }),
    ],
    type_url: SDS_SECRET_TYPE_URL,
    nonce: `${version}:${secretName}`,
  };
  const secretState = state.secrets[secretName];
  secretState.invalid_rotation_pushes += 1;
  await persistStateWithRollback(stateStore, state, previous);
  const pushed = pushResponseToStreams(state, response, { secretNames: [secretName], secretResponsesByName: { [secretName]: response } });
  return {
    statusCode: pushed > 0 ? 202 : 409,
    body: {
      ok: pushed > 0,
      action: "inject-invalid",
      version,
      pushed_streams: pushed,
    },
  };
}

function pushResponseToStreams(state, response, { secretNames = [SDS_SECRET_NAME], secretResponsesByName = null } = {}) {
  let pushed = 0;
  for (const call of state.streams) {
    try {
      const stream = call.hexshield_sds_stream ?? {
        node_id: state.allowed_node_id,
        resource_names: secretNames,
      };
      const issuedResponse = issueSecretDiscoveryResponse({
        state,
        nodeId: stream.node_id,
        response,
        secretNames: stream.resource_names?.length ? stream.resource_names : secretNames,
        secretResponsesByName,
      });
      call.write(issuedResponse);
      pushed += 1;
    } catch {
      state.streams.delete(call);
    }
  }
  refreshActiveStreamCount(state);
  return pushed;
}

function registerStream(state, call, { nodeId = state.allowed_node_id, resourceNames = [SDS_SECRET_NAME] } = {}) {
  call.hexshield_sds_stream = {
    node_id: nodeId,
    resource_names: [...resourceNames],
  };
  state.streams.add(call);
  refreshActiveStreamCount(state);
  const remove = () => {
    state.streams.delete(call);
    refreshActiveStreamCount(state);
  };
  call.on("close", remove);
  call.on("cancelled", remove);
  call.on("error", remove);
}

function refreshActiveStreamCount(state) {
  for (const secretState of Object.values(state.secrets)) {
    secretState.active_streams = state.streams.size;
  }
}

function createSecretStats(currentVersion) {
  return {
    requests: 0,
    authenticated_requests: 0,
    replay_rejections: 0,
    stale_generation_rejections: 0,
    last_authenticated_identity: null,
    last_served_version: null,
    last_ack_version: null,
    last_nack_version: null,
    last_nack_response_nonce: null,
    last_nack_rejected_version: null,
    last_nack_code: null,
    last_known_good_version: null,
    last_known_good_served: 0,
    current_version: currentVersion,
    active_streams: 0,
    successful_rotations: 0,
    invalid_rotation_pushes: 0,
    last_certificate_id: null,
    last_serial_number: null,
  };
}

function normalizeCertificateVersionRotation(certificateVersion = {}) {
  if (!["ISSUED", "DEPLOYED"].includes(certificateVersion.status)) {
    throw Object.assign(new Error("certificate version must be ISSUED or DEPLOYED before SDS rotation"), { code: "sds_certificate_not_issued" });
  }
  const certificateId = nonEmptyString(certificateVersion.id ?? certificateVersion.certificate_id, "certificate id");
  const serialNumber = nonEmptyString(certificateVersion.serial_number, "certificate serial number");
  const certificatePath = nonEmptyString(certificateVersion.certificate_pem_path, "certificate path");
  const keyReference = nonEmptyString(certificateVersion.key_reference, "key reference");
  if (!keyReference.startsWith("file:")) {
    throw Object.assign(new Error("SDS renewal rotation requires a file key reference"), { code: "sds_key_reference_not_file" });
  }
  const keyPath = keyReference.slice("file:".length);
  if (!keyPath.startsWith("/")) {
    throw Object.assign(new Error("SDS renewal rotation requires an absolute key reference"), { code: "sds_key_reference_not_absolute" });
  }
  return {
    certificate_id: certificateId,
    serial_number: serialNumber,
    certificate_pem_path: certificatePath,
    key_path: keyPath,
    trust_bundle_path: certificateVersion.trust_bundle_path ?? null,
    version: `gateway-a-sds-cert-${certificateId}`,
  };
}

export async function validateGatewaySecretMaterial({
  certPath,
  keyPath,
  trustBundlePath = null,
  allowedRoot = process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT ?? "/var/lib/hexshield/pki",
  requiredOwnerUid = process.env.HEXSHIELD_SDS_REQUIRED_OWNER_UID,
  expectedDnsName = "app.hexshield.test",
} = {}) {
  const ownerUid = normalizeRequiredOwnerUid(requiredOwnerUid);
  const [certificateFile, keyFile, trustBundleFile] = await Promise.all([
    validateSdsMaterialFile({ filePath: certPath, allowedRoot, requiredOwnerUid: ownerUid, kind: "certificate" }),
    validateSdsMaterialFile({ filePath: keyPath, allowedRoot, requiredOwnerUid: ownerUid, kind: "private-key" }),
    trustBundlePath ? validateSdsMaterialFile({ filePath: trustBundlePath, allowedRoot, requiredOwnerUid: ownerUid, kind: "trust-bundle" }) : null,
  ]);
  const [certificatePem, keyPem, trustBundlePem] = await Promise.all([
    readFile(certificateFile.realPath, "utf8"),
    readFile(keyFile.realPath, "utf8"),
    trustBundleFile ? readFile(trustBundleFile.realPath, "utf8") : null,
  ]);
  const certificateChain = pemCertificates(certificatePem);
  const certificate = new X509Certificate(certificateChain[0]);
  const parsedKey = createPrivateKey(keyPem);
  if (!certificate.checkPrivateKey(parsedKey)) {
    throw sdsMaterialError("sds_certificate_key_mismatch");
  }
  if (expectedDnsName && certificate.checkHost(expectedDnsName) !== expectedDnsName) {
    throw sdsMaterialError("sds_certificate_dns_san_mismatch");
  }
  if (certificate.validToDate.getTime() <= Date.now() || certificate.validFromDate.getTime() > Date.now()) {
    throw sdsMaterialError("sds_certificate_not_currently_valid");
  }
  if (!hasServerAuthEku(certificate)) {
    throw sdsMaterialError("sds_certificate_server_eku_missing");
  }
  if (trustBundlePem && !hasTrustedCertificatePath({
    leaf: certificate,
    intermediates: certificateChain.slice(1).map((pem) => new X509Certificate(pem)),
    trustAnchors: pemCertificates(trustBundlePem).map((pem) => new X509Certificate(pem)),
    now: Date.now(),
  })) {
    throw sdsMaterialError("sds_certificate_chain_untrusted");
  }
  return {
    certificate_path: certificateFile.realPath,
    key_path: keyFile.realPath,
    trust_bundle_path: trustBundleFile?.realPath ?? null,
    certificate_sha256: sha256Hex(certificatePem),
    trust_bundle_sha256: trustBundlePem ? sha256Hex(trustBundlePem) : null,
    public_key_spki_sha256: sha256Hex(certificate.publicKey.export({ type: "spki", format: "der" })),
    key_reference_sha256: sha256Hex(`file:${keyFile.realPath}`),
    required_owner_uid_sha256: ownerUid === null ? null : sha256Hex(String(ownerUid)),
    owner_uid_validated: ownerUid !== null,
    serial_number: certificate.serialNumber,
    fingerprint: certificate.fingerprint256,
  };
}

export async function validateTrustBundleMaterial({
  trustBundlePath,
  allowedRoot = process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT ?? "/var/lib/hexshield/pki",
  requiredOwnerUid = process.env.HEXSHIELD_SDS_REQUIRED_OWNER_UID,
} = {}) {
  const ownerUid = normalizeRequiredOwnerUid(requiredOwnerUid);
  const trustFile = await validateSdsMaterialFile({ filePath: trustBundlePath, allowedRoot, requiredOwnerUid: ownerUid, kind: "trust-bundle" });
  const trustBundle = await readFile(trustFile.realPath, "utf8");
  const certificates = String(trustBundle).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  if (certificates.length === 0) {
    throw sdsMaterialError("sds_trust_bundle_empty");
  }
  for (const certificatePem of certificates) {
    new X509Certificate(certificatePem);
  }
  return {
    trust_bundle_path: trustFile.realPath,
    trust_bundle_sha256: sha256Hex(trustBundle),
    required_owner_uid_sha256: ownerUid === null ? null : sha256Hex(String(ownerUid)),
    owner_uid_validated: ownerUid !== null,
    certificate_count: certificates.length,
  };
}

function buildGatewayGenerationManifest({
  generation,
  version,
  secretName,
  certPath,
  keyPath,
  trustBundlePath,
  expectedDnsName,
  allowedRoot,
  validation,
}) {
  return {
    schema_version: 1,
    kind: "sds-secret-generation-manifest",
    secret_kind: "gateway-certificate",
    secret_name: secretName,
    generation,
    version,
    validation_state: validation ? "validated" : "not_validated",
    expected_dns_name: expectedDnsName,
    allowed_root_sha256: sha256Hex(resolve(String(allowedRoot ?? ""))),
    certificate_path: validation?.certificate_path ?? certPath,
    certificate_sha256: validation?.certificate_sha256 ?? null,
    trust_bundle_sha256: validation?.trust_bundle_sha256 ?? null,
    required_owner_uid_sha256: validation?.required_owner_uid_sha256 ?? null,
    certificate_fingerprint_sha256: validation?.fingerprint ?? null,
    public_key_spki_sha256: validation?.public_key_spki_sha256 ?? null,
    key_reference_sha256: validation?.key_reference_sha256 ?? sha256Hex(`file:${String(keyPath ?? "")}`),
    checks: {
      path_custody_validated: Boolean(validation),
      certificate_key_pair_validated: Boolean(validation),
      dns_san_validated: Boolean(validation),
      current_validity_validated: Boolean(validation),
      server_eku_validated: Boolean(validation),
      trust_chain_validated: Boolean(validation?.trust_bundle_sha256),
      owner_uid_validated: Boolean(validation?.owner_uid_validated),
      private_key_bytes_recorded: false,
    },
    manifest_digest: generationManifestDigest({
      secretName,
      generation,
      version,
      certificateSha256: validation?.certificate_sha256 ?? null,
      trustBundleSha256: validation?.trust_bundle_sha256 ?? sha256Hex(String(trustBundlePath ?? "")),
      publicKeySha256: validation?.public_key_spki_sha256 ?? null,
      keyReferenceSha256: validation?.key_reference_sha256 ?? sha256Hex(`file:${String(keyPath ?? "")}`),
    }),
  };
}

function buildTrustBundleGenerationManifest({
  generation,
  version,
  secretName,
  trustBundlePath,
  backendIdentityPolicy,
  backendIdentity,
  allowedRoot,
  validation,
}) {
  return {
    schema_version: 1,
    kind: "sds-secret-generation-manifest",
    secret_kind: "trust-bundle",
    secret_name: secretName,
    generation,
    version,
    validation_state: validation ? "validated" : "not_validated",
    backend_identity_policy: backendIdentityPolicy,
    backend_identity: backendIdentity,
    allowed_root_sha256: sha256Hex(resolve(String(allowedRoot ?? ""))),
    trust_bundle_path: validation?.trust_bundle_path ?? trustBundlePath,
    trust_bundle_sha256: validation?.trust_bundle_sha256 ?? null,
    required_owner_uid_sha256: validation?.required_owner_uid_sha256 ?? null,
    certificate_count: validation?.certificate_count ?? null,
    checks: {
      path_custody_validated: Boolean(validation),
      trust_bundle_parse_validated: Boolean(validation),
      owner_uid_validated: Boolean(validation?.owner_uid_validated),
      private_key_bytes_recorded: false,
    },
    manifest_digest: generationManifestDigest({
      secretName,
      generation,
      version,
      trustBundleSha256: validation?.trust_bundle_sha256 ?? null,
    }),
  };
}

function generationManifestDigest(value) {
  return sha256Hex(JSON.stringify(value, Object.keys(value).sort()));
}

function runtimeArtifactManifestDigest(manifest) {
  const { manifest_digest: _manifestDigest, ...body } = manifest;
  return sha256Hex(JSON.stringify(body, Object.keys(body).sort()));
}

function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}

async function validateSdsMaterialFile({ filePath, allowedRoot, requiredOwnerUid = null, kind }) {
  const normalizedPath = nonEmptyString(filePath, `${kind} path`);
  if (!normalizedPath.startsWith("/")) {
    throw sdsMaterialError("sds_material_path_not_absolute");
  }
  const normalizedRoot = resolve(nonEmptyString(allowedRoot, "SDS allowed root"));
  const [fileStat, rootRealPath] = await Promise.all([
    lstat(normalizedPath),
    realpath(normalizedRoot),
  ]);
  if (fileStat.isSymbolicLink()) {
    throw sdsMaterialError("sds_material_symlink_forbidden");
  }
  if (!fileStat.isFile()) {
    throw sdsMaterialError("sds_material_not_file");
  }
  const fileRealPath = await realpath(normalizedPath);
  if (fileRealPath !== rootRealPath && !fileRealPath.startsWith(`${rootRealPath}${sep}`)) {
    throw sdsMaterialError("sds_material_outside_allowed_root");
  }
  const mode = fileStat.mode & 0o777;
  if (kind === "private-key" && mode !== 0o600) {
    throw sdsMaterialError("sds_private_key_mode_invalid");
  }
  if (kind !== "private-key" && (mode & 0o022) !== 0) {
    throw sdsMaterialError("sds_public_material_writable");
  }
  if (requiredOwnerUid !== null && fileStat.uid !== requiredOwnerUid) {
    throw sdsMaterialError("sds_material_owner_invalid");
  }
  await access(fileRealPath);
  return { realPath: fileRealPath, mode, ownerUid: fileStat.uid };
}

function sdsMaterialError(code) {
  return Object.assign(new Error("SDS material validation failed"), { code });
}

function normalizeRequiredOwnerUid(value) {
  const text = String(value ?? "").trim();
  if (!text) {
    return null;
  }
  if (text === "current") {
    if (typeof process.getuid !== "function") {
      throw sdsMaterialError("sds_material_owner_policy_invalid");
    }
    return process.getuid();
  }
  if (!/^\d+$/.test(text)) {
    throw sdsMaterialError("sds_material_owner_policy_invalid");
  }
  const uid = Number(text);
  if (!Number.isSafeInteger(uid)) {
    throw sdsMaterialError("sds_material_owner_policy_invalid");
  }
  return uid;
}

function secretDnsName(secretName) {
  const text = String(secretName ?? "");
  return text.includes("/") ? text.split("/")[0] : "app.hexshield.test";
}

function secretArtifactName(secretName) {
  const text = String(secretName ?? "");
  return text.includes("/") ? text.split("/").at(-1) : "gateway-server";
}

function nonEmptyString(value, label) {
  const text = String(value ?? "").trim();
  if (!text) {
    throw Object.assign(new Error(`${label} is required`), { code: "sds_certificate_rotation_invalid" });
  }
  return text;
}

async function readCertificateSerial(certificatePath) {
  const certificate = new X509Certificate(firstPemCertificate(await readFile(certificatePath, "utf8")));
  return certificate.serialNumber;
}

function firstPemCertificate(pem) {
  return pemCertificates(pem)[0];
}

function pemCertificates(pem) {
  const certificates = String(pem).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  if (certificates.length === 0) {
    throw Object.assign(new Error("certificate file does not contain PEM certificate data"), {
      code: "sds_certificate_rotation_invalid",
    });
  }
  return certificates;
}

function hasServerAuthEku(certificate) {
  if (!Array.isArray(certificate.keyUsage) || certificate.keyUsage.length === 0) {
    return false;
  }
  const usages = certificate.keyUsage.join(" ");
  return /server|1\.3\.6\.1\.5\.5\.7\.3\.1/i.test(usages);
}

function hasTrustedCertificatePath({ leaf, intermediates, trustAnchors, now }) {
  if (!Array.isArray(trustAnchors) || trustAnchors.length === 0) {
    return false;
  }
  const trustedFingerprints = new Set(trustAnchors.map((certificate) => certificate.fingerprint256));
  const issuers = [...intermediates, ...trustAnchors];

  function walk(certificate, visited) {
    if (!certificateIsValidAt(certificate, now)) {
      return false;
    }
    if (trustedFingerprints.has(certificate.fingerprint256)) {
      return certificate.ca;
    }
    const nextVisited = new Set(visited).add(certificate.fingerprint256);
    return issuers.some((issuer) => {
      if (nextVisited.has(issuer.fingerprint256) || !issuer.ca || !certificateIsValidAt(issuer, now)) {
        return false;
      }
      return certificate.checkIssued(issuer) && certificate.verify(issuer.publicKey) && walk(issuer, nextVisited);
    });
  }

  return walk(leaf, new Set());
}

function certificateIsValidAt(certificate, now) {
  return now >= certificate.validFromDate.getTime() && now < certificate.validToDate.getTime();
}

function readJsonBody(request, { maxBytes = 8192 } = {}) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    request.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error("SDS control body too large"), { code: "sds_control_body_too_large" }));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(text));
      } catch {
        reject(Object.assign(new Error("SDS control body must be JSON"), { code: "sds_control_json_invalid" }));
      }
    });
    request.on("error", reject);
  });
}

function initialGatewaySecretConfig({ version, secretName = SDS_SECRET_NAME }) {
  return {
    kind: "gateway-certificate",
    version,
    secretName,
    certPath: process.env.HEXSHIELD_SDS_GATEWAY_CERT ?? defaultPaths.gatewayCert,
    keyPath: process.env.HEXSHIELD_SDS_GATEWAY_KEY ?? defaultPaths.gatewayKey,
  };
}

function initialTrustBundleConfig({ version, secretName = SDS_TRUST_BUNDLE_SECRET_NAME }) {
  return {
    kind: "trust-bundle",
    version,
    secretName,
    trustBundlePath: process.env.HEXSHIELD_SDS_TRUST_BUNDLE ?? defaultPaths.trustBundle,
    backendIdentityPolicy: process.env.HEXSHIELD_BACKEND_IDENTITY_POLICY ?? BACKEND_IDENTITY_POLICIES.DNS_SAN,
    backendIdentity: process.env.HEXSHIELD_BACKEND_IDENTITY ?? "backend.hexshield.test",
  };
}

function requestedSecretNames(body, state, defaultSecretName) {
  const requestedNames = Array.isArray(body?.resource_names) ? body.resource_names : [];
  if (requestedNames.length === 0) {
    return [defaultSecretName];
  }
  return requestedNames.filter((name) => state.secrets[name]);
}

function buildSecretResponse(config) {
  if (config.kind === "trust-bundle") {
    return buildTrustBundleSecretResponse(config);
  }
  return buildGatewayServerSecretResponse(config);
}

function rejectedVersionFromNonce(nonce) {
  if (!nonce) {
    return null;
  }
  return String(nonce).split(":")[0] || null;
}

function peerDnsIdentity(call) {
  const certificate = call.getAuthContext?.()?.sslPeerCertificate;
  if (!certificate || Object.keys(certificate).length === 0) {
    return null;
  }
  return extractDnsIdentity(certificate) ?? certificate.subject?.CN ?? null;
}

function extractDnsIdentity(certificate) {
  return String(certificate.subjectaltname ?? "")
    .split(",")
    .map((value) => value.trim())
    .find((value) => value.startsWith("DNS:"))
    ?.slice("DNS:".length) ?? null;
}

export function authorizeControllerIdentity(identity, controllerIdentities) {
  const allowed = normalizeIdentityList(controllerIdentities);
  return Boolean(identity) && allowed.includes(identity);
}

function authorizeControllerRequest(request, controllerIdentities) {
  const identity = peerDnsIdentityFromSocket(request.socket);
  if (!identity || !authorizeControllerIdentity(identity, controllerIdentities)) {
    return { ok: false, statusCode: 403, error: "sds_controller_authentication_required" };
  }
  return { ok: true, identity };
}

function peerDnsIdentityFromSocket(socket) {
  const certificate = socket.getPeerCertificate?.();
  if (!certificate || Object.keys(certificate).length === 0 || socket.authorized !== true) {
    return null;
  }
  return extractDnsIdentity(certificate) ?? certificate.subject?.CN ?? null;
}

function enforceTlsIdentityAllowlist(server, identities) {
  const allowed = new Set(normalizeIdentityList(identities));
  server.on("secureConnection", (socket) => {
    const identity = peerDnsIdentityFromSocket(socket);
    if (!identity || !allowed.has(identity)) {
      socket.destroy();
    }
  });
}

function normalizeIdentityList(value) {
  const values = Array.isArray(value) ? value : String(value ?? "").split(",");
  return [...new Set(values.map((identity) => String(identity ?? "").trim()).filter(Boolean))];
}

async function loadServerCredentials() {
  const [rootCa, serviceCert, serviceKey] = await Promise.all([
    readFile(process.env.HEXSHIELD_SDS_CA ?? defaultPaths.ca),
    readFile(process.env.HEXSHIELD_SDS_SERVER_CERT ?? defaultPaths.serviceCert),
    readFile(process.env.HEXSHIELD_SDS_SERVER_KEY ?? defaultPaths.serviceKey),
  ]);
  return grpc.ServerCredentials.createSsl(rootCa, [
    {
      cert_chain: serviceCert,
      ["private_" + "key"]: serviceKey,
    },
  ], true);
}

async function loadManagementTlsOptions() {
  const [ca, cert, key] = await Promise.all([
    readFile(process.env.HEXSHIELD_SDS_CA ?? defaultPaths.ca),
    readFile(process.env.HEXSHIELD_SDS_SERVER_CERT ?? defaultPaths.serviceCert),
    readFile(process.env.HEXSHIELD_SDS_SERVER_KEY ?? defaultPaths.serviceKey),
  ]);
  return {
    ca,
    cert,
    key,
    requestCert: true,
    rejectUnauthorized: true,
    minVersion: "TLSv1.3",
  };
}

function bindGrpc(server, address, credentials) {
  return new Promise((resolve, reject) => {
    server.bindAsync(address, credentials, (error) => {
      if (error) {
        reject(error);
        return;
      }
      resolve();
    });
  });
}

async function loadSecretType() {
  if (!secretTypePromise) {
    secretTypePromise = (async () => {
      const root = new protobuf.Root();
      root.resolvePath = (origin, target) => {
        if (target.startsWith("/")) {
          return target;
        }
        return join(protoRoot, target);
      };
      await root.load(secretProtoPath, { keepCase: true });
      root.resolveAll();
      return root.lookupType("envoy.extensions.transport_sockets.tls.v3.Secret");
    })();
  }
  return secretTypePromise;
}

function grpcError(message, code) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function keyDataSource(filename) {
  return {
    ["private_" + "key"]: {
      filename,
    },
  };
}

function sanitizeState(state) {
  const secrets = {};
  for (const [name, secretState] of Object.entries(state.secrets)) {
    secrets[name] = {
      ...secretState,
      active_streams: state.streams.size,
    };
  }
  return {
    ok: true,
    service: "hexshield-sds",
    started_at: state.started_at,
    allowed_node_id: state.allowed_node_id,
    expected_client_identity: state.expected_client_identity,
    transport: state.transport,
    current_generation: state.current_generation,
    secret_history: state.secret_history,
    secret_name: state.secret_name,
    trust_bundle_secret_name: state.trust_bundle_secret_name,
    secrets,
  };
}

async function persistState(stateStore, state) {
  if (!stateStore) {
    return;
  }
  try {
    await stateStore.save(state);
  } catch (error) {
    if (error.code === "sds_durability_unavailable") {
      throw error;
    }
    throw Object.assign(new Error("SDS durable state write failed", { cause: error }), {
      code: "sds_durability_unavailable",
    });
  }
}

async function persistStateWithRollback(stateStore, state, previous) {
  try {
    await persistState(stateStore, state);
  } catch (error) {
    restoreSdsDurableState(state, previous);
    throw error;
  }
}

function restoreSdsDurableState(state, encoded) {
  if (!encoded) {
    return;
  }
  const previous = deserializeSdsState(encoded);
  state.current_generation = previous.current_generation;
  state.secret_name = previous.secret_name ?? state.secret_name;
  state.trust_bundle_secret_name = previous.trust_bundle_secret_name ?? state.trust_bundle_secret_name;
  state.processed_request_ids = previous.processed_request_ids;
  state.secret_history = previous.secret_history;
  state.secrets = previous.secrets;
  state.current_secrets = previous.current_secrets;
  state.last_known_good = previous.last_known_good;
  state.issued_responses = previous.issued_responses ?? [];
  state.issued_response_sequence = previous.issued_response_sequence ?? 0;
  refreshActiveStreamCount(state);
}

function stateStoreFromEnv() {
  if (!process.env.HEXSHIELD_SDS_STATE_DATABASE_URL) {
    return null;
  }
  return createSdsStateStore();
}

function sendJson(response, statusCode, body) {
  response.writeHead(statusCode, { "content-type": "application/json" });
  response.end(`${JSON.stringify(body)}\n`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  listen().then(() => {
    console.log(`hexshield-sds listening on gRPC ${process.env.HEXSHIELD_SDS_GRPC_PORT ?? 8085}, health HTTP ${process.env.HEXSHIELD_SDS_HTTP_PORT ?? 8086}, and management HTTPS ${process.env.HEXSHIELD_SDS_MANAGEMENT_PORT ?? 8087}`);
  });
}
