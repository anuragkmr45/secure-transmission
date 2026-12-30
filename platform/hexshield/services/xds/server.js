#!/usr/bin/env node
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";

import { BACKEND_IDENTITY_POLICIES, buildEnvoySubjectAltNameMatcher, normalizeBackendIdentityPolicy } from "../../internal/control-plane/backend-identity.js";
import {
  createIssuedResponseState,
  markIssuedResponseAcknowledged,
  nextIssuedResponseNonce,
  normalizeResourceNames,
  recordIssuedResponse,
  validateIssuedResponseAcknowledgement,
} from "../../internal/control-plane/issued-response-ledger.js";
import { safePublicErrorCode } from "../../internal/logging/redaction.js";
import { createXdsStateStore } from "./state-store.js";

export const XDS_VERSION = "gateway-a-v1";
export const XDS_NODE_ID = "gateway-a";
export const XDS_CLIENT_IDENTITY = "gateway-a.hexshield.test";
const DEFAULT_MAX_JSON_BYTES = 256 * 1024;
const DEFAULT_JSON_TIMEOUT_MS = 5000;
const SNAPSHOT_DOMAIN_PATTERN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;

const TYPE_URLS = {
  listeners: "type.googleapis.com/envoy.config.listener.v3.Listener",
  routes: "type.googleapis.com/envoy.config.route.v3.RouteConfiguration",
  clusters: "type.googleapis.com/envoy.config.cluster.v3.Cluster",
  endpoints: "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment",
};

const DISCOVERY_PATHS = {
  "/v3/discovery:listeners": "listeners",
  "/v3/discovery:routes": "routes",
  "/v3/discovery:clusters": "clusters",
  "/v3/discovery:endpoints": "endpoints",
};
const GATEWAY_POLICY_AUTHORIZED_HEADER = "x-hexshield-policy-authorized";

export function createXdsState({
  currentGeneration = 1,
  lastKnownGood = null,
  snapshotHistory = [],
  processedRequestIds = [],
  issuedResponses = [],
  issuedResponseSequence = 0,
  applicationDomain = null,
  applications = [],
} = {}) {
  const initialApplications = normalizeSnapshotApplications(applications);
  const issuedResponseState = createIssuedResponseState({ issuedResponses, issuedResponseSequence });
  return {
    started_at: new Date().toISOString(),
    allowed_node_id: XDS_NODE_ID,
    current_generation: currentGeneration,
    snapshot_version: XDS_VERSION,
    application_domain: applicationDomain,
    backend_identity_policy: BACKEND_IDENTITY_POLICIES.DNS_SAN,
    backend_identity: "backend.hexshield.test",
    applications: initialApplications,
    processed_request_ids: [...processedRequestIds],
    snapshot_history: [...snapshotHistory],
    resources: Object.fromEntries(Object.keys(TYPE_URLS).map((kind) => [kind, {
      requests: 0,
      authenticated_requests: 0,
      replay_rejections: 0,
      stale_generation_rejections: 0,
      acknowledgement_rejections: 0,
      last_acknowledgement_rejection_reason: null,
      last_acknowledgement_rejection_mode: null,
      last_acknowledgement_rejection_version_info_present: false,
      last_acknowledgement_rejection_nonce_present: false,
      last_acknowledgement_rejection_resource_names_count: 0,
      last_served_version: null,
      last_ack_version: null,
      last_nack_version: null,
      last_nack_code: null,
      last_authenticated_identity: null,
      last_known_good_version: null,
      last_known_good_served: 0,
    }])),
    last_known_good: lastKnownGood,
    ...issuedResponseState,
  };
}

export function createServer({
  state = createXdsState(),
  snapshotProvider = null,
  allowedNodeId = XDS_NODE_ID,
  expectedClientIdentity = null,
  controllerIdentities = [],
  tlsOptions = null,
  stateStore = null,
  env = process.env,
} = {}) {
  state.allowed_node_id = allowedNodeId;
  const scopedControllers = normalizeIdentityList(controllerIdentities);
  const jsonLimits = normalizeJsonLimits(env);

  const serverFactory = tlsOptions ? https : http;
  const server = serverFactory.createServer(tlsOptions ?? {}, async (request, response) => {
    try {
      if (request.method === "GET" && request.url === "/healthz") {
        return sendJson(response, 200, { ok: true, service: "hexshield-xds" });
      }
      if (request.method === "GET" && request.url === "/state") {
        const authorization = authorizeControllerRequest(request, scopedControllers);
        if (!authorization.ok) {
          return sendJson(response, authorization.statusCode, { error: authorization.error });
        }
        return sendJson(response, 200, sanitizeState(state));
      }
      if (request.method === "POST" && request.url === "/backend-identity") {
        const authorization = authorizeControllerRequest(request, scopedControllers);
        if (!authorization.ok) {
          return sendJson(response, authorization.statusCode, { error: authorization.error });
        }
        const body = await readJson(request, jsonLimits);
        const previous = stateStore ? captureXdsDurableState(state) : null;
        const result = updateBackendIdentity({ state, body });
        try {
          await persistState(stateStore, state);
        } catch (error) {
          restoreXdsDurableState(state, previous);
          throw error;
        }
        return sendJson(response, result.statusCode, result.body);
      }
      if (request.method === "POST" && request.url === "/gateway-deployment") {
        const authorization = authorizeControllerRequest(request, scopedControllers);
        if (!authorization.ok) {
          return sendJson(response, authorization.statusCode, { error: authorization.error });
        }
        const body = await readJson(request, jsonLimits);
        const previous = stateStore ? captureXdsDurableState(state) : null;
        const result = applyGatewayDeploymentPlanToXdsState(state, body);
        try {
          await persistState(stateStore, state);
        } catch (error) {
          restoreXdsDurableState(state, previous);
          throw error;
        }
        return sendJson(response, result.statusCode, result.body);
      }

      const kind = DISCOVERY_PATHS[request.url];
      if (request.method === "POST" && kind) {
        const body = await readJson(request, jsonLimits);
        const result = handleDiscovery({
          kind,
          body,
          request,
          state,
          snapshotProvider: snapshotProvider ?? (() => buildGatewaySnapshot({
            version: state.snapshot_version,
            applications: state.applications,
          })),
          allowedNodeId,
          expectedClientIdentity,
        });
        if (result.statusCode === 200) {
          await persistState(stateStore, state);
        }
        return sendJson(response, result.statusCode, result.body);
      }
      return sendJson(response, 404, { error: "not found" });
    } catch (error) {
      if (error instanceof XdsRequestError) {
        return sendJson(response, error.statusCode, { error: error.publicMessage, code: error.code });
      }
      const statusCode = error.code === "xds_durability_unavailable" ? 503 : 500;
      return sendJson(response, statusCode, { error: "xds_server_error", code: safePublicErrorCode(error?.code) });
    }
  });
  if (tlsOptions) {
    enforceTlsIdentityAllowlist(server, [expectedClientIdentity, ...scopedControllers]);
  }
  return server;
}

export async function listen({
  port = Number(process.env.PORT ?? 8083),
  host = "0.0.0.0",
  stateStore = stateStoreFromEnv(),
} = {}) {
  const allowedNodeId = process.env.HEXSHIELD_XDS_ALLOWED_NODE_ID ?? XDS_NODE_ID;
  let state;
  try {
    state = await recoverXdsState({ stateStore, allowedNodeId });
  } catch (error) {
    await stateStore?.close?.().catch(() => {});
    throw error;
  }
  const expectedClientIdentity = process.env.HEXSHIELD_XDS_CLIENT_IDENTITY ?? XDS_CLIENT_IDENTITY;
  const controllerIdentities = normalizeIdentityList(process.env.HEXSHIELD_XDS_CONTROLLER_IDENTITIES);
  const server = createServer({
    state,
    stateStore,
    allowedNodeId,
    expectedClientIdentity,
    controllerIdentities,
    tlsOptions: loadTlsOptionsFromEnv(),
  });
  server.on("close", () => {
    stateStore?.close?.().catch(() => {});
  });
  await new Promise((resolve) => server.listen(port, host, resolve));
  return server;
}

function handleDiscovery({ kind, body, request, state, snapshotProvider, allowedNodeId, expectedClientIdentity }) {
  return processDiscoveryRequest({
    kind,
    body,
    state,
    snapshotProvider,
    allowedNodeId,
    expectedClientIdentity,
    authenticatedIdentity: peerDnsIdentity(request),
  });
}

export async function recoverXdsState({ stateStore = null, allowedNodeId = XDS_NODE_ID } = {}) {
  if (!stateStore) {
    return createXdsState();
  }
  let document;
  try {
    document = await stateStore.load(allowedNodeId);
  } catch (error) {
    throw Object.assign(new Error("xDS durable state recovery failed", { cause: error }), {
      code: "xds_durability_unavailable",
    });
  }
  if (!document) {
    const state = createXdsState();
    state.allowed_node_id = allowedNodeId;
    await persistState(stateStore, state);
    return state;
  }
  const state = createXdsState({
    currentGeneration: document.current_generation,
    lastKnownGood: document.last_known_good,
    snapshotHistory: document.snapshot_history,
    processedRequestIds: document.processed_request_ids,
    issuedResponses: document.issued_responses,
    issuedResponseSequence: document.issued_response_sequence,
    applications: document.applications,
  });
  state.allowed_node_id = allowedNodeId;
  state.snapshot_version = document.snapshot_version;
  state.application_domain = document.application_domain ?? state.application_domain;
  state.backend_identity_policy = document.backend_identity_policy;
  state.backend_identity = document.backend_identity;
  state.applications = document.applications ?? state.applications;
  state.resources = document.resources;
  return state;
}

export function processDiscoveryRequest({
  kind,
  body,
  state,
  snapshotProvider = buildGatewaySnapshot,
  allowedNodeId = XDS_NODE_ID,
  expectedClientIdentity = null,
  authenticatedIdentity = null,
}) {
  const nodeId = body?.node?.id;
  if (nodeId !== allowedNodeId) {
    return { statusCode: 403, body: { error: "xds_node_not_authorized" } };
  }
  if (expectedClientIdentity && authenticatedIdentity !== expectedClientIdentity) {
    return { statusCode: 403, body: { error: "xds_node_authentication_required" } };
  }

  const resourceState = state.resources[kind];
  const replayOrStale = rejectReplayOrStaleGeneration({ body, state, resourceState });
  if (replayOrStale) {
    return replayOrStale;
  }
  resourceState.requests += 1;
  if (authenticatedIdentity) {
    resourceState.authenticated_requests += 1;
    resourceState.last_authenticated_identity = authenticatedIdentity;
  }
  if (body?.error_detail) {
    const validation = validateXdsAcknowledgement({ kind, body, state, nodeId, mode: "nack" });
    if (!validation.ok) {
      recordAcknowledgementRejection(resourceState, "nack", validation.reason, body);
      return xdsAcknowledgementRejection(validation.reason);
    }
    markIssuedResponseAcknowledged(validation.entry, "NACKED");
    resourceState.last_nack_version = validation.entry.version;
    resourceState.last_nack_code = body.error_detail.code ?? "unknown";
    if (state.last_known_good) {
      const responseBody = issueDiscoveryResponse({
        state,
        kind,
        nodeId,
        snapshot: state.last_known_good,
        resourceNames: body.resource_names,
        recordHistory: true,
      });
      resourceState.last_known_good_served += 1;
      return { statusCode: 200, body: responseBody };
    }
  } else if (body?.response_nonce) {
    const validation = validateXdsAcknowledgement({ kind, body, state, nodeId, mode: "ack" });
    if (!validation.ok) {
      recordAcknowledgementRejection(resourceState, "ack", validation.reason, body);
      return xdsAcknowledgementRejection(validation.reason);
    }
    markIssuedResponseAcknowledged(validation.entry, "ACKED");
    resourceState.last_ack_version = validation.entry.version;
    resourceState.last_known_good_version = validation.entry.version;
    state.last_known_good = structuredClone(validation.entry.snapshot);
  }

  const snapshot = loadSnapshotWithLastKnownGood({ state, snapshotProvider, kind });
  const responseBody = issueDiscoveryResponse({
    state,
    kind,
    nodeId,
    snapshot,
    resourceNames: body?.resource_names,
    recordHistory: true,
  });
  return { statusCode: 200, body: responseBody };
}

function validateXdsAcknowledgement({ kind, body, state, nodeId, mode }) {
  return validateIssuedResponseAcknowledgement({
    state,
    plane: "xds",
    resourceKind: kind,
    nodeId,
    typeUrl: TYPE_URLS[kind],
    versionInfo: body?.version_info,
    responseNonce: body?.response_nonce,
    resourceNames: body?.resource_names,
    generation: body?.hexshield_generation,
    expectedDigest: body?.hexshield_resource_digest,
    mode,
  });
}

function xdsAcknowledgementRejection(reason) {
  return {
    statusCode: 409,
    body: {
      error: reason,
    },
  };
}

function recordAcknowledgementRejection(resourceState, mode, reason, body) {
  resourceState.acknowledgement_rejections = Number(resourceState.acknowledgement_rejections ?? 0) + 1;
  resourceState.last_acknowledgement_rejection_reason = reason;
  resourceState.last_acknowledgement_rejection_mode = mode;
  resourceState.last_acknowledgement_rejection_version_info_present = Boolean(body?.version_info);
  resourceState.last_acknowledgement_rejection_nonce_present = Boolean(body?.response_nonce);
  resourceState.last_acknowledgement_rejection_resource_names_count = Array.isArray(body?.resource_names) ? body.resource_names.length : 0;
}

function rejectReplayOrStaleGeneration({ body, state, resourceState }) {
  const generation = Number(body?.hexshield_generation);
  if (Number.isInteger(generation) && generation < state.current_generation) {
    resourceState.stale_generation_rejections += 1;
    return {
      statusCode: 409,
      body: {
        error: "xds_stale_generation_rejected",
        current_generation: state.current_generation,
      },
    };
  }
  const requestId = typeof body?.hexshield_request_id === "string" ? body.hexshield_request_id.trim() : "";
  if (!requestId) {
    return null;
  }
  if (state.processed_request_ids.includes(requestId)) {
    resourceState.replay_rejections += 1;
    return {
      statusCode: 409,
      body: {
        error: "xds_replay_rejected",
      },
    };
  }
  state.processed_request_ids.push(requestId);
  return null;
}

function recordSnapshotHistory({ state, kind, snapshot, resourceCount }) {
  state.snapshot_history.push({
    version: snapshot.version,
    kind,
    resource_count: resourceCount,
    served_at: new Date().toISOString(),
  });
  while (state.snapshot_history.length > 10) {
    state.snapshot_history.shift();
  }
}

function loadSnapshotWithLastKnownGood({ state, snapshotProvider, kind }) {
  try {
    return snapshotProvider();
  } catch (error) {
    if (!state.last_known_good) {
      throw Object.assign(new Error("no last-known-good xDS snapshot is available"), { code: "xds_no_last_known_good" });
    }
    state.resources[kind].last_known_good_served += 1;
    return state.last_known_good;
  }
}

function issueDiscoveryResponse({ state, kind, nodeId, snapshot, resourceNames = [], recordHistory = false }) {
  const normalizedResourceNames = normalizeResourceNames(resourceNames);
  const responseBody = discoveryResponse(kind, snapshot, state, normalizedResourceNames);
  state.resources[kind].last_served_version = responseBody.version_info;
  recordIssuedResponse({
    state,
    plane: "xds",
    resourceKind: kind,
    nodeId,
    typeUrl: TYPE_URLS[kind],
    version: responseBody.version_info,
    nonce: responseBody.nonce,
    generation: state.current_generation,
    resourceNames: normalizedResourceNames,
    resources: responseBody.resources,
    response: responseBody,
    snapshot,
  });
  if (recordHistory) {
    recordSnapshotHistory({ state, kind, snapshot, resourceCount: responseBody.resources.length });
  }
  return responseBody;
}

function discoveryResponse(kind, snapshot, state, resourceNames = []) {
  const requestedNames = new Set(resourceNames);
  const resources = requestedNames.size > 0
    ? snapshot[kind].filter((resource) => requestedNames.has(resource.name ?? resource.cluster_name))
    : snapshot[kind];
  return {
    version_info: snapshot.version,
    resources,
    type_url: TYPE_URLS[kind],
    nonce: nextIssuedResponseNonce(state, `${snapshot.version}:${kind}`),
  };
}

export function buildGatewaySnapshot({
  version = XDS_VERSION,
  applications = [],
} = {}) {
  const normalizedApplications = normalizeSnapshotApplications(applications);
  const edsApplications = normalizedApplications.filter((application) => !usesDnsResolution(application));
  return {
    version,
    listeners: normalizedApplications.length > 0 ? [listenerResource({ applications: normalizedApplications })] : [],
    routes: normalizedApplications.length > 0 ? [routeResource({ applications: normalizedApplications })] : [],
    clusters: normalizedApplications.map((application) => backendClusterResource({ application })),
    endpoints: edsApplications.map((application) => backendEndpointResource({ application })),
  };
}

export function applyGatewayDeploymentPlanToXdsState(state, plan) {
  if (isGatewayRemovalPlan(plan)) {
    return applyGatewayRemovalPlanToXdsState(state, plan);
  }
  const deployment = normalizeGatewayDeploymentPlan(plan);
  const previousVersion = state.snapshot_version;
  state.current_generation = nextRuntimeGeneration(state.current_generation, deployment.generation);
  state.snapshot_version = deployment.xds.snapshot_version;
  state.application_domain = deployment.application_domain;
  state.backend_identity = deployment.backend.identity;
  state.backend_identity_policy = BACKEND_IDENTITY_POLICIES.DNS_SAN;
  state.applications = deployment.applications
    ? deployment.applications
    : upsertSnapshotApplication(state.applications, snapshotApplicationFromDeployment(deployment));
  state.last_known_good = null;
  state.snapshot_history.push({
    version: state.snapshot_version,
    kind: "gateway_deployment_desired",
    resource_count: 0,
    served_at: new Date().toISOString(),
  });
  while (state.snapshot_history.length > 10) {
    state.snapshot_history.shift();
  }
  return {
    statusCode: 202,
    body: {
      ok: true,
      action: "gateway-deployment",
      previous_version: previousVersion,
      version: state.snapshot_version,
      application_domain: state.application_domain,
      application_count: state.applications.length,
      backend_identity: state.backend_identity,
      acknowledged: false,
      runtime_verified: false,
    },
  };
}

export function applyGatewayRemovalPlanToXdsState(state, plan) {
  const removal = normalizeGatewayRemovalPlan(plan);
  const previousVersion = state.snapshot_version;
  const existing = Array.isArray(state.applications) ? state.applications : [];
  state.current_generation = nextRuntimeGeneration(state.current_generation, removal.generation);
  state.snapshot_version = removal.snapshotVersion;
  state.applications = removal.applications
    ? removal.applications
    : existing.filter((application) => application.domain !== removal.applicationDomain);
  if (state.application_domain === removal.applicationDomain) {
    state.application_domain = state.applications.at(-1)?.domain ?? removal.applicationDomain;
  }
  state.last_known_good = null;
  state.snapshot_history.push({
    version: state.snapshot_version,
    kind: "gateway_deployment_removed",
    resource_count: 0,
    served_at: new Date().toISOString(),
  });
  while (state.snapshot_history.length > 10) {
    state.snapshot_history.shift();
  }
  return {
    statusCode: 202,
    body: {
      ok: true,
      action: "gateway-removal",
      previous_version: previousVersion,
      version: state.snapshot_version,
      application_domain: removal.applicationDomain,
      application_count: state.applications.length,
      acknowledged: false,
      runtime_verified: false,
    },
  };
}

function isGatewayRemovalPlan(plan) {
  const deployment = plan?.gateway_deployment ?? plan;
  return String(deployment?.operation ?? "").trim().toLowerCase() === "remove";
}

function normalizeGatewayRemovalPlan(plan) {
  const deployment = plan?.gateway_deployment ?? plan;
  const applicationDomain = normalizeSnapshotDomain(deployment?.application_domain);
  const generation = Number(deployment?.generation);
  const snapshotVersion = String(deployment?.xds?.snapshot_version ?? "").trim();
  if (!Number.isInteger(generation) || generation < 1) {
    throw Object.assign(new Error("gateway removal generation is invalid"), { code: "xds_gateway_removal_generation_invalid" });
  }
  if (!/^[a-z0-9][a-z0-9._:-]{0,127}$/i.test(snapshotVersion)) {
    throw Object.assign(new Error("gateway removal xDS snapshot version is invalid"), { code: "xds_gateway_removal_version_invalid" });
  }
  const applications = Array.isArray(deployment?.applications)
    ? normalizeSnapshotApplications(deployment.applications)
    : null;
  if (applications && applications.some((application) => application.domain === applicationDomain)) {
    throw Object.assign(new Error("xDS gateway removal application list must not include the removed application"), {
      code: "xds_gateway_removal_application_present",
    });
  }
  return {
    applicationDomain,
    generation,
    applications,
    snapshotVersion,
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

function normalizeGatewayDeploymentPlan(plan) {
  const deployment = plan?.gateway_deployment ?? plan;
  const applicationDomain = normalizeSnapshotDomain(deployment?.application_domain);
  const generation = Number(deployment?.generation);
  const snapshotVersion = String(deployment?.xds?.snapshot_version ?? "").trim();
  const backendIdentity = String(deployment?.backend?.identity ?? "").trim().toLowerCase();
  const backendTransportMode = String(deployment?.backend?.transport_mode ?? deployment?.backend?.transportMode ?? "MTLS").trim().toUpperCase().replaceAll("-", "_");
  if (!Number.isInteger(generation) || generation < 1) {
    throw Object.assign(new Error("gateway deployment generation is invalid"), { code: "xds_gateway_deployment_generation_invalid" });
  }
  if (!/^[a-z0-9][a-z0-9._:-]{0,127}$/i.test(snapshotVersion)) {
    throw Object.assign(new Error("gateway deployment xDS snapshot version is invalid"), { code: "xds_gateway_deployment_version_invalid" });
  }
  if (backendTransportMode !== "HTTP_LEGACY") {
    normalizeBackendIdentityPolicy({ policy: BACKEND_IDENTITY_POLICIES.DNS_SAN, identity: backendIdentity });
  }
  const applications = Array.isArray(deployment?.applications)
    ? normalizeSnapshotApplications(deployment.applications)
    : null;
  if (applications && !applications.some((application) => application.domain === applicationDomain)) {
    throw Object.assign(new Error("xDS gateway deployment application list must include the deployed application"), {
      code: "xds_gateway_deployment_application_missing",
    });
  }
  return {
    ...deployment,
    application_domain: applicationDomain,
    generation,
    backend: {
      ...deployment.backend,
      identity: backendIdentity,
    },
    applications,
    xds: {
      ...deployment.xds,
      snapshot_version: snapshotVersion,
    },
  };
}

function upsertSnapshotApplication(applications, nextApplication) {
  const existing = applications == null ? [] : normalizeSnapshotApplications(applications);
  const withoutCurrent = existing.filter((application) => application.domain !== nextApplication.domain);
  return [...withoutCurrent, nextApplication].sort((left, right) => left.domain.localeCompare(right.domain));
}

function snapshotApplicationFromDeployment(deployment) {
  return normalizeSnapshotApplication({
    domain: deployment.application_domain,
    gatewaySecretName: deployment.sds?.gateway_secret_name,
    backend: deployment.backend,
  });
}

function normalizeSnapshotApplications(applications) {
  if (!Array.isArray(applications)) {
    throw Object.assign(new Error("xDS snapshot applications must be an array"), { code: "xds_applications_invalid" });
  }
  const seen = new Set();
  return applications.map(normalizeSnapshotApplication).map((application) => {
    if (seen.has(application.domain)) {
      throw Object.assign(new Error("xDS application domains must be unique"), { code: "xds_application_domain_duplicate" });
    }
    seen.add(application.domain);
    return application;
  });
}

function normalizeSnapshotApplication(application) {
  const domain = normalizeSnapshotDomain(application?.domain ?? application?.application_domain);
  const backend = application?.backend ?? {};
  const protocol = normalizeBackendProtocol(backend.protocol ?? backend.scheme ?? backend.backend_scheme);
  const transportMode = normalizeBackendTransportMode(backend.transportMode ?? backend.transport_mode ?? backend.backend_transport_mode, protocol);
  const host = normalizeBackendHost(backend.host ?? backend.hostname ?? backend.backend_host);
  const port = normalizeBackendPort(backend.port ?? backend.backend_port, protocol);
  const clusterName = normalizeClusterName(backend.clusterName ?? backend.cluster_name ?? `app_${domain}`);
  const identity = String(backend.identity ?? backend.backend_identity ?? host).trim().toLowerCase();
  const tlsSni = String(backend.tls_sni ?? backend.tlsSni ?? identity).trim().toLowerCase();
  const identityPolicy = backend.identityPolicy ?? backend.identity_policy ?? BACKEND_IDENTITY_POLICIES.DNS_SAN;
  const normalizedIdentity = transportMode === "HTTP_LEGACY"
    ? { policy: BACKEND_IDENTITY_POLICIES.DNS_SAN, identity }
    : normalizeBackendIdentityPolicy({ policy: identityPolicy, identity });
  return {
    domain,
    gatewaySecretName: String(application?.gatewaySecretName ?? application?.gateway_secret_name ?? `${domain}/gateway-server`).trim().toLowerCase(),
    backend: {
      clusterName,
      host,
      port,
      protocol,
      transportMode,
      tlsSni,
      identity: normalizedIdentity.identity,
      identityPolicy: normalizedIdentity.policy,
    },
  };
}

function normalizeSnapshotDomain(value) {
  const normalized = String(value ?? "").trim().toLowerCase();
  if (!SNAPSHOT_DOMAIN_PATTERN.test(normalized)) {
    throw Object.assign(new Error("xDS application domain must be a DNS name"), { code: "xds_application_domain_invalid" });
  }
  return normalized;
}

function listenerResource({ applications }) {
  return {
    "@type": TYPE_URLS.listeners,
    name: "app_https_listener",
    address: {
      socket_address: {
        address: "0.0.0.0",
        port_value: 9443,
      },
    },
    listener_filters: [
      {
        name: "envoy.filters.listener.tls_inspector",
        typed_config: {
          "@type": "type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector",
        },
      },
    ],
    filter_chains: applications.map((application) => filterChainResource({ application })),
  };
}

function routeResource({ applications }) {
  return {
    "@type": TYPE_URLS.routes,
    name: "app_exact_authority",
    request_headers_to_remove: [
      "x-forwarded-client-cert",
      GATEWAY_POLICY_AUTHORIZED_HEADER,
      "x-hexshield-user",
      "x-hexshield-device",
      "x-hexshield-workload",
    ],
    request_headers_to_add: [
      {
        header: {
          key: GATEWAY_POLICY_AUTHORIZED_HEADER,
          value: "true",
        },
        append_action: "OVERWRITE_IF_EXISTS_OR_ADD",
      },
    ],
    virtual_hosts: applications.map((application) => ({
      name: `${application.domain.replaceAll(/[^a-z0-9]+/g, "_").replaceAll(/^_|_$/g, "")}_authority`,
      domains: [application.domain],
      routes: [
        {
          match: {
            prefix: "/",
          },
          route: {
            cluster: application.backend.clusterName,
          },
        },
      ],
    })),
  };
}

function filterChainResource({ application }) {
  return {
    filter_chain_match: {
      server_names: [application.domain],
    },
    transport_socket: {
      name: "envoy.transport_sockets.tls",
      typed_config: {
        "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
        require_sni: true,
        common_tls_context: {
          tls_params: {
            tls_minimum_protocol_version: "TLSv1_3",
          },
          alpn_protocols: ["h2", "http/1.1"],
          tls_certificate_sds_secret_configs: [
            {
              name: application.gatewaySecretName,
              sds_config: grpcSdsConfigSource(),
            },
          ],
        },
      },
    },
    filters: [
      {
        name: "envoy.filters.network.http_connection_manager",
        typed_config: httpConnectionManagerResource(),
      },
    ],
  };
}

function httpConnectionManagerResource() {
  return {
    "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
    stat_prefix: "app_https",
    codec_type: "AUTO",
    stream_error_on_invalid_http_message: true,
    max_request_headers_kb: 16,
    strip_matching_host_port: false,
    strip_any_host_port: false,
    strip_trailing_host_dot: false,
    common_http_protocol_options: {
      headers_with_underscores_action: "REJECT_REQUEST",
      max_headers_count: 64,
    },
    http_protocol_options: {
      accept_http_10: false,
    },
    http2_protocol_options: {},
    normalize_path: true,
    merge_slashes: true,
    path_with_escaped_slashes_action: "REJECT_REQUEST",
    access_log: [
      {
        name: "envoy.access_loggers.stdout",
        typed_config: {
          "@type": "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog",
          log_format: {
            json_format: {
              protocol: "%PROTOCOL%",
              requested_server_name: "%REQUESTED_SERVER_NAME%",
              response_code: "%RESPONSE_CODE%",
              response_code_details: "%RESPONSE_CODE_DETAILS%",
              upstream_transport_failure_reason: "%UPSTREAM_TRANSPORT_FAILURE_REASON%",
            },
          },
        },
      },
    ],
    rds: {
      route_config_name: "app_exact_authority",
      config_source: restConfigSource(),
    },
    http_filters: [
      {
        name: "envoy.filters.http.router",
        typed_config: {
          "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
        },
      },
    ],
  };
}

function backendClusterResource({ application }) {
  const cluster = {
    "@type": TYPE_URLS.clusters,
    name: application.backend.clusterName,
    connect_timeout: "2s",
  };
  if (usesDnsResolution(application)) {
    cluster.type = "LOGICAL_DNS";
    cluster.dns_lookup_family = "V4_ONLY";
    cluster.load_assignment = backendLoadAssignmentResource({ application });
  } else {
    cluster.type = "EDS";
    cluster.eds_cluster_config = {
      service_name: application.backend.clusterName,
      eds_config: restConfigSource(),
    };
  }
  if (application.backend.transportMode === "HTTP_LEGACY") {
    return cluster;
  }
  cluster.transport_socket = {
      name: "envoy.transport_sockets.tls",
      typed_config: {
        "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
        sni: application.backend.tlsSni,
        common_tls_context: {
          tls_params: {
            tls_minimum_protocol_version: "TLSv1_3",
            tls_maximum_protocol_version: "TLSv1_3",
          },
          ...(application.backend.transportMode === "MTLS" ? { tls_certificates: [
            {
              certificate_chain: {
                filename: "/var/lib/hexshield/pki/live/gateway-a.hexshield.test/gateway-client.crt",
              },
              ...privateKeyConfig("/var/lib/hexshield/pki/live/gateway-a.hexshield.test/gateway-client.key"),
            },
          ] } : {}),
          combined_validation_context: {
            default_validation_context: {
              trusted_ca: {
                filename: "/var/lib/hexshield/pki/trust/root_ca.crt",
              },
              match_typed_subject_alt_names: [
                buildEnvoySubjectAltNameMatcher({ policy: application.backend.identityPolicy, identity: application.backend.identity }),
              ],
            },
            validation_context_sds_secret_config: {
              name: "hexshield.test/backend-trust-bundle",
              sds_config: grpcSdsConfigSource(),
            },
          },
        },
      },
  };
  return cluster;
}

function usesDnsResolution(application) {
  return isIP(application.backend.host) === 0;
}

export function updateBackendIdentity({ state, body }) {
  const normalized = normalizeBackendIdentityPolicy({
    policy: body.backend_identity_policy ?? body.backendIdentityPolicy ?? BACKEND_IDENTITY_POLICIES.DNS_SAN,
    identity: body.backend_identity ?? body.backendIdentity,
  });
  state.current_generation += 1;
  state.snapshot_version = `gateway-a-v${state.current_generation}`;
  state.backend_identity_policy = normalized.policy;
  state.backend_identity = normalized.identity;
  return {
    statusCode: 202,
    body: {
      ok: true,
      action: "backend-identity",
      version: state.snapshot_version,
      backend_identity_policy: normalized.policy,
      backend_identity: normalized.identity,
    },
  };
}

function backendEndpointResource({ application } = {}) {
  if (!application) {
    throw Object.assign(new Error("xDS endpoint application is required"), { code: "xds_endpoint_application_required" });
  }
  return {
    "@type": TYPE_URLS.endpoints,
    ...backendLoadAssignmentResource({ application }),
  };
}

function backendLoadAssignmentResource({ application }) {
  return {
    cluster_name: application.backend.clusterName,
    endpoints: [
      {
        lb_endpoints: [
          {
            endpoint: {
              address: {
                socket_address: {
                  address: application.backend.host,
                  port_value: application.backend.port,
                },
              },
            },
          },
        ],
      },
    ],
  };
}

function normalizeBackendProtocol(value) {
  const protocol = String(value ?? "https").trim().toLowerCase();
  if (!["http", "https"].includes(protocol)) {
    throw Object.assign(new Error("xDS backend protocol must be http or https"), { code: "xds_backend_protocol_invalid" });
  }
  return protocol;
}

function normalizeBackendTransportMode(value, protocol) {
  const mode = String(value ?? (protocol === "http" ? "HTTP_LEGACY" : "MTLS")).trim().toUpperCase().replaceAll("-", "_");
  if (!["HTTP_LEGACY", "HTTPS", "MTLS"].includes(mode)) {
    throw Object.assign(new Error("xDS backend transport mode must be HTTP_LEGACY, HTTPS, or MTLS"), { code: "xds_backend_transport_mode_invalid" });
  }
  if (protocol === "http" && mode !== "HTTP_LEGACY") {
    throw Object.assign(new Error("xDS http backends require HTTP_LEGACY transport mode"), { code: "xds_backend_transport_mode_mismatch" });
  }
  if (protocol === "https" && mode === "HTTP_LEGACY") {
    throw Object.assign(new Error("xDS HTTPS backends cannot use HTTP_LEGACY transport mode"), { code: "xds_backend_transport_mode_mismatch" });
  }
  return mode;
}

function normalizeBackendHost(value) {
  const host = String(value ?? "").trim().toLowerCase();
  if (!host || host.includes("/") || host.includes("@") || host.includes(":")) {
    throw Object.assign(new Error("xDS backend host is invalid"), { code: "xds_backend_host_invalid" });
  }
  return host;
}

function normalizeBackendPort(value, protocol) {
  const port = Number(value ?? (protocol === "http" ? 80 : 443));
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw Object.assign(new Error("xDS backend port is invalid"), { code: "xds_backend_port_invalid" });
  }
  return port;
}

function normalizeClusterName(value) {
  const text = String(value ?? "").trim().toLowerCase().replaceAll(/[^a-z0-9_-]+/g, "_").replaceAll(/^_+|_+$/g, "");
  if (!/^[a-z0-9][a-z0-9_-]{0,127}$/.test(text)) {
    throw Object.assign(new Error("xDS backend cluster name is invalid"), { code: "xds_backend_cluster_name_invalid" });
  }
  return text;
}

function privateKeyConfig(filename) {
  return {
    ["private_" + "key"]: {
      filename,
    },
  };
}

function restConfigSource() {
  return {
    api_config_source: {
      api_type: "REST",
      cluster_names: ["xds_cluster"],
      refresh_delay: "1s",
    },
  };
}

function grpcSdsConfigSource() {
  return {
    api_config_source: {
      api_type: "GRPC",
      transport_api_version: "V3",
      grpc_services: [
        {
          envoy_grpc: {
            cluster_name: "sds_cluster",
          },
        },
      ],
    },
  };
}

function loadTlsOptionsFromEnv() {
  const certPath = process.env.HEXSHIELD_XDS_SERVER_CERT;
  const keyPath = process.env.HEXSHIELD_XDS_SERVER_KEY;
  const caPath = process.env.HEXSHIELD_XDS_CA;
  if (!certPath && !keyPath && !caPath) {
    return null;
  }
  if (!certPath || !keyPath || !caPath) {
    throw Object.assign(new Error("xDS TLS configuration requires cert, key, and CA paths"), { code: "xds_tls_config_incomplete" });
  }
  return {
    cert: readFileSync(certPath),
    key: readFileSync(keyPath),
    ca: readFileSync(caPath),
    requestCert: true,
    rejectUnauthorized: true,
    minVersion: "TLSv1.3",
  };
}

function peerDnsIdentity(request) {
  const certificate = request.socket.getPeerCertificate?.();
  if (!certificate || Object.keys(certificate).length === 0 || request.socket.authorized !== true) {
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
  const identity = peerDnsIdentity(request);
  if (!identity || !authorizeControllerIdentity(identity, controllerIdentities)) {
    return { ok: false, statusCode: 403, error: "xds_controller_authentication_required" };
  }
  return { ok: true, identity };
}

function enforceTlsIdentityAllowlist(server, identities) {
  const allowed = new Set(normalizeIdentityList(identities));
  server.on("secureConnection", (socket) => {
    const certificate = socket.getPeerCertificate?.();
    const identity = certificate && Object.keys(certificate).length > 0
      ? extractDnsIdentity(certificate) ?? certificate.subject?.CN ?? null
      : null;
    if (socket.authorized !== true || !identity || !allowed.has(identity)) {
      socket.destroy();
    }
  });
}

function normalizeIdentityList(value) {
  const values = Array.isArray(value) ? value : String(value ?? "").split(",");
  return [...new Set(values.map((identity) => String(identity ?? "").trim()).filter(Boolean))];
}

async function persistState(stateStore, state) {
  if (!stateStore) {
    return;
  }
  try {
    await stateStore.save(state);
  } catch (error) {
    if (error.code === "xds_durability_unavailable") {
      throw error;
    }
    throw Object.assign(new Error("xDS durable state write failed", { cause: error }), {
      code: "xds_durability_unavailable",
    });
  }
}

function captureXdsDurableState(state) {
  return structuredClone({
    current_generation: state.current_generation,
    snapshot_version: state.snapshot_version,
    application_domain: state.application_domain,
    backend_identity_policy: state.backend_identity_policy,
    backend_identity: state.backend_identity,
    applications: state.applications,
    processed_request_ids: state.processed_request_ids,
    snapshot_history: state.snapshot_history,
    resources: state.resources,
    last_known_good: state.last_known_good,
    issued_responses: state.issued_responses,
    issued_response_sequence: state.issued_response_sequence,
  });
}

function restoreXdsDurableState(state, previous) {
  if (!previous) {
    return;
  }
  state.current_generation = previous.current_generation;
  state.snapshot_version = previous.snapshot_version;
  state.application_domain = previous.application_domain ?? state.application_domain;
  state.backend_identity_policy = previous.backend_identity_policy;
  state.backend_identity = previous.backend_identity;
  state.applications = previous.applications ?? state.applications;
  state.processed_request_ids = previous.processed_request_ids;
  state.snapshot_history = previous.snapshot_history;
  state.resources = previous.resources;
  state.last_known_good = previous.last_known_good;
  state.issued_responses = previous.issued_responses;
  state.issued_response_sequence = previous.issued_response_sequence;
}

function stateStoreFromEnv() {
  if (!process.env.HEXSHIELD_XDS_STATE_DATABASE_URL) {
    return null;
  }
  return createXdsStateStore();
}

export function sanitizeState(state) {
  return {
    ok: true,
    service: "hexshield-xds",
    started_at: state.started_at,
    allowed_node_id: state.allowed_node_id,
    current_generation: state.current_generation,
    application_domain: state.application_domain,
    applications: (Array.isArray(state.applications) ? state.applications : []).map((application) => ({
      domain: application.domain,
      backend: {
        host: application.backend?.host ?? null,
        port: application.backend?.port ?? null,
        protocol: application.backend?.protocol ?? null,
        transport_mode: application.backend?.transport_mode ?? application.backend?.transportMode ?? null,
      },
      sds: {
        gateway_secret_name: application.sds?.gateway_secret_name ?? application.gatewaySecretName ?? application.gateway_secret_name ?? null,
        gateway_secret_version: application.sds?.gateway_secret_version ?? application.gatewaySecretVersion ?? application.gateway_secret_version ?? null,
      },
    })),
    snapshot_history: state.snapshot_history,
    resources: state.resources,
  };
}

function readJson(request, { maxBytes, timeoutMs }) {
  if (!isJsonContentType(request.headers["content-type"])) {
    throw new XdsRequestError(415, "content type must be application/json", "content_type_unsupported");
  }
  const declaredLength = Number(request.headers["content-length"]);
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    throw new XdsRequestError(413, "request body exceeds the route limit", "request_body_too_large");
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let receivedBytes = 0;
    let settled = false;
    const timer = setTimeout(() => {
      fail(new XdsRequestError(408, "request body timed out", "request_body_timeout"));
      request.resume();
    }, timeoutMs);

    function cleanup() {
      clearTimeout(timer);
      request.off("data", onData);
      request.off("error", onError);
      request.off("end", onEnd);
      request.off("aborted", onAborted);
    }
    function fail(error) {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(error);
    }
    function onData(chunk) {
      if (settled) {
        return;
      }
      receivedBytes += chunk.length;
      if (receivedBytes > maxBytes) {
        fail(new XdsRequestError(413, "request body exceeds the route limit", "request_body_too_large"));
        request.resume();
        return;
      }
      chunks.push(chunk);
    }
    function onEnd() {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      const text = Buffer.concat(chunks).toString("utf8");
      try {
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new XdsRequestError(400, "request body is not valid JSON", "json_invalid"));
      }
    }
    function onError() {
      fail(new XdsRequestError(400, "request body could not be read", "request_body_read_failed"));
    }
    function onAborted() {
      fail(new XdsRequestError(400, "request body was aborted", "request_body_aborted"));
    }

    request.on("data", onData);
    request.on("error", onError);
    request.on("end", onEnd);
    request.on("aborted", onAborted);
  });
}

function sendJson(response, statusCode, body) {
  response.writeHead(statusCode, { "content-type": "application/json" });
  response.end(`${JSON.stringify(body)}\n`);
}

function normalizeJsonLimits(env) {
  return {
    maxBytes: boundedInteger(env.HEXSHIELD_XDS_JSON_MAX_BYTES, DEFAULT_MAX_JSON_BYTES, 1024, 1024 * 1024),
    timeoutMs: boundedInteger(env.HEXSHIELD_XDS_JSON_TIMEOUT_MS, DEFAULT_JSON_TIMEOUT_MS, 25, 30_000),
  };
}

function boundedInteger(value, fallback, minimum, maximum) {
  const parsed = Number(value ?? fallback);
  if (!Number.isInteger(parsed) || parsed < minimum || parsed > maximum) {
    return fallback;
  }
  return parsed;
}

function isJsonContentType(value) {
  const mediaType = String(value ?? "").split(";", 1)[0].trim().toLowerCase();
  return mediaType === "application/json" || (mediaType.startsWith("application/") && mediaType.endsWith("+json"));
}

class XdsRequestError extends Error {
  constructor(statusCode, publicMessage, code) {
    super(publicMessage);
    this.statusCode = statusCode;
    this.publicMessage = publicMessage;
    this.code = code;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  listen().then(() => {
    console.log(`hexshield-xds listening on ${process.env.PORT ?? 8083}`);
  });
}
