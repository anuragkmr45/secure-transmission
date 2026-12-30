#!/usr/bin/env node
import { controlJson, loadControlTls } from "./control-client.mjs";

const xdsPort = Number(process.env.HEXSHIELD_XDS_PORT ?? 18083);
const tls = await loadControlTls();

function requestJson({ method = "GET", path, body, includeClientCertificate = true }) {
  return controlJson({
    method,
    path,
    body,
    port: xdsPort,
    servername: "xds.hexshield.test",
    tls,
    includeClientCertificate,
    timeout: 1500,
  });
}

const node = { id: "gateway-a", cluster: "hexshield-gateway" };
const state = await requestJson({ path: "/state" });
let unauthenticated;
try {
  unauthenticated = await requestJson({
    method: "POST",
    path: "/v3/discovery:listeners",
    body: { node },
    includeClientCertificate: false,
  });
} catch {
  unauthenticated = { statusCode: 0, body: { error: "tls_client_authentication_required" } };
}
const resources = state.body.resources ?? {};
const served = ["listeners", "routes", "clusters", "endpoints"].every((kind) => resources[kind]?.last_served_version === "gateway-a-v1" && resources[kind]?.requests > 0);
const authenticated = ["listeners", "routes", "clusters", "endpoints"].every((kind) => resources[kind]?.authenticated_requests > 0 && resources[kind]?.last_authenticated_identity === "gateway-a.hexshield.test");

const ok = state.statusCode === 200 &&
  served &&
  authenticated &&
  unauthenticated.statusCode === 0 &&
  unauthenticated.body.error === "tls_client_authentication_required";

console.log(JSON.stringify({
  ok,
  transport: "https-mtls",
  unauthenticated_discovery_status: unauthenticated.statusCode,
  unauthenticated_discovery_error: unauthenticated.body.error ?? null,
  authenticated_xds_served: served,
  authenticated_identity: resources.listeners?.last_authenticated_identity ?? null,
  listener_requests: resources.listeners?.requests ?? 0,
  route_requests: resources.routes?.requests ?? 0,
  cluster_requests: resources.clusters?.requests ?? 0,
  endpoint_requests: resources.endpoints?.requests ?? 0,
  listener_authenticated_requests: resources.listeners?.authenticated_requests ?? 0,
  route_authenticated_requests: resources.routes?.authenticated_requests ?? 0,
  cluster_authenticated_requests: resources.clusters?.authenticated_requests ?? 0,
  endpoint_authenticated_requests: resources.endpoints?.authenticated_requests ?? 0,
  listener_version: resources.listeners?.last_served_version ?? null,
  route_version: resources.routes?.last_served_version ?? null,
  cluster_version: resources.clusters?.last_served_version ?? null,
  endpoint_version: resources.endpoints?.last_served_version ?? null,
  state_status: state.statusCode,
}, null, 2));

process.exitCode = ok ? 0 : 1;
