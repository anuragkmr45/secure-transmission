import test from "node:test";
import assert from "node:assert/strict";

import {
  applyGatewayRemovalPlanToXdsState,
  applyGatewayDeploymentPlanToXdsState,
  buildGatewaySnapshot,
  createXdsState,
  processDiscoveryRequest,
} from "../services/xds/server.js";
import {
  applyGatewayRemovalPlanToSdsState,
  applyGatewayDeploymentPlanToSdsState,
  createSdsState,
  processSecretDiscoveryRequest,
} from "../services/sds/server.js";
import {
  GATEWAY_DEPLOYMENT_STATUS,
  buildGatewayRuntimeAck,
  buildGatewayRemovalRuntimeAck,
  buildGatewayDeploymentPlan,
  buildGatewayRemovalPlan,
  createGatewayRuntimeClientFromEnv,
  deliverApplicationGatewayDeployment,
  deliverApplicationGatewayRemoval,
  planApplicationGatewayDeployment,
  planApplicationGatewayRemoval,
  recordCertificateSdsAckForApplicationGateway,
  reconcileApplicationGatewayRuntimeAck,
  reconcileApplicationGatewayRemovalAck,
} from "../internal/control-plane/gateway-deployment.js";
import { recordApplicationProbeResult } from "../internal/control-plane/activation.js";
import { createApplicationRegisteredHandler, createApplicationRemovedHandler, createWorkerHandlers } from "../services/worker/worker.js";

const app = Object.freeze({
  id: "11111111-1111-4111-8111-111111111111",
  domain: "tenant.hexshield.test",
  environment: "lab",
  site: "worker-test",
  gateway_cluster: "gateway-a",
  backend_identity: "backend.hexshield.test",
  backend_url: "https://backend.hexshield.test:9443/",
  current_generation: 3,
  desired_state: {},
});

test("gateway deployment plan binds tenant domain to xDS and SDS desired state without runtime proof", () => {
  const plan = buildGatewayDeploymentPlan(app);

  assert.equal(plan.status, GATEWAY_DEPLOYMENT_STATUS.PLANNED);
  assert.equal(plan.application_domain, "tenant.hexshield.test");
  assert.equal(plan.generation, 3);
  assert.match(plan.xds.snapshot_version, /^gateway-a-app-tenant-hexshield-test-[a-f0-9]{12}-v3$/);
  assert.equal(plan.xds.listener_sni, "tenant.hexshield.test");
  assert.equal(plan.xds.route_authority, "tenant.hexshield.test");
  assert.equal(plan.sds.gateway_secret_name, "tenant.hexshield.test/gateway-server");
  assert.match(plan.sds.gateway_secret_version, /^gateway-a-sds-tenant-hexshield-test-[a-f0-9]{12}-v3$/);
  assert.equal(plan.xds.acknowledged, false);
  assert.equal(plan.sds.acknowledged, false);
  assert.equal(plan.runtime_verified, false);
  assert.doesNotMatch(JSON.stringify(plan), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("gateway deployment plan configures xDS desired state before ACK", () => {
  const state = createXdsState();
  const plan = buildGatewayDeploymentPlan(app);
  const applied = applyGatewayDeploymentPlanToXdsState(state, plan);
  const node = { id: "gateway-a" };
  const snapshotProvider = () => buildGatewaySnapshot({
    version: state.snapshot_version,
    applications: state.applications,
  });
  const served = processDiscoveryRequest({
    kind: "routes",
    body: { node, resource_names: ["app_exact_authority"] },
    state,
    snapshotProvider,
  });

  assert.equal(applied.statusCode, 202);
  assert.equal(applied.body.acknowledged, false);
  assert.equal(state.application_domain, app.domain);
  assert.equal(served.statusCode, 200);
  assert.equal(served.body.version_info, plan.xds.snapshot_version);
  assert.equal(served.body.resources[0].virtual_hosts[0].domains[0], app.domain);
  assert.equal(state.resources.routes.last_served_version, plan.xds.snapshot_version);
  assert.equal(state.resources.routes.last_ack_version, null);

  const ack = processDiscoveryRequest({
    kind: "routes",
    body: {
      node,
      version_info: served.body.version_info,
      response_nonce: served.body.nonce,
    },
    state,
    snapshotProvider,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.resources.routes.last_ack_version, plan.xds.snapshot_version);
});

test("gateway deployment keeps existing applications when another app is added", () => {
  const state = createXdsState({ applications: [] });
  const dnsPlan = buildGatewayDeploymentPlan({
    ...app,
    id: "22222222-2222-4222-8222-222222222222",
    domain: "dns.hexmon.internal",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 4,
  });
  const grafanaPlan = buildGatewayDeploymentPlan({
    ...app,
    id: "33333333-3333-4333-8333-333333333333",
    domain: "grafana.hexmon.internal",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 5,
  });

  applyGatewayDeploymentPlanToXdsState(state, dnsPlan);
  applyGatewayDeploymentPlanToXdsState(state, grafanaPlan);

  const snapshot = buildGatewaySnapshot({
    version: state.snapshot_version,
    applications: state.applications,
  });
  assert.deepEqual(snapshot.routes[0].virtual_hosts.map((host) => host.domains[0]), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.deepEqual(snapshot.endpoints.map((endpoint) => endpoint.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value), [
    5173,
    3000,
  ]);
  assert.equal(state.application_domain, "grafana.hexmon.internal");
  assert.equal(state.applications.length, 2);
  assert.notEqual(dnsPlan.xds.snapshot_version, grafanaPlan.xds.snapshot_version);
  assert.equal(state.snapshot_version, grafanaPlan.xds.snapshot_version);
});

test("gateway deployment planning builds a database-derived multi-application snapshot", async () => {
  const dnsApp = {
    ...app,
    id: "22222222-2222-4222-8222-222222222222",
    domain: "dns.hexmon.internal",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 4,
  };
  const grafanaApp = {
    ...app,
    id: "33333333-3333-4333-8333-333333333333",
    domain: "grafana.hexmon.internal",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 5,
  };
  const pool = createGatewayPlanPool({
    app: grafanaApp,
    applications: [grafanaApp, dnsApp, { ...app, domain: "disabled.hexmon.internal", status: "DISABLED" }],
  });

  await planApplicationGatewayDeployment(pool, grafanaApp.id, { correlationId: "gateway-plan-multi-app-001" });

  const plan = pool.generation.desired_state.gateway_deployment;
  assert.equal(plan.application_domain, "grafana.hexmon.internal");
  assert.deepEqual(plan.applications.map((application) => application.domain), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.equal(plan.xds.application_count, 2);
  assert.equal(plan.xds.resource_counts.clusters, 2);
  assert.equal(plan.xds.resource_counts.endpoints, 2);

  const xds = createXdsState({ applications: [] });
  applyGatewayDeploymentPlanToXdsState(xds, plan);
  const snapshot = buildGatewaySnapshot({
    version: xds.snapshot_version,
    applications: xds.applications,
  });
  assert.deepEqual(snapshot.routes[0].virtual_hosts.map((host) => host.domains[0]), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.deepEqual(snapshot.endpoints.map((endpoint) => endpoint.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value), [
    5173,
    3000,
  ]);

  const sds = createSdsState();
  applyGatewayDeploymentPlanToSdsState(sds, plan);
  assert.ok(sds.current_secrets["dns.hexmon.internal/gateway-server"]);
  assert.ok(sds.current_secrets["grafana.hexmon.internal/gateway-server"]);
  assert.equal(sds.current_secrets["disabled.hexmon.internal/gateway-server"], undefined);
  assert.doesNotMatch(JSON.stringify([plan, xds, sds]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("gateway deployment starts from empty application state without reference backend fallback", () => {
  const state = createXdsState();
  delete state.applications;
  const dnsPlan = buildGatewayDeploymentPlan({
    ...app,
    id: "22222222-2222-4222-8222-222222222222",
    domain: "dns.hexmon.internal",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 4,
  });

  const result = applyGatewayDeploymentPlanToXdsState(state, dnsPlan);

  assert.equal(result.statusCode, 202);
  assert.equal(state.applications.length, 1);
  assert.equal(state.applications[0].domain, "dns.hexmon.internal");
  assert.equal(state.applications[0].backend.host, "192.168.1.101");
});

test("gateway deployment xDS versions are unique for different apps with the same application generation", () => {
  const dnsPlan = buildGatewayDeploymentPlan({
    ...app,
    id: "22222222-2222-4222-8222-222222222222",
    domain: "dns.hexmon.internal",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 1,
  });
  const grafanaPlan = buildGatewayDeploymentPlan({
    ...app,
    id: "33333333-3333-4333-8333-333333333333",
    domain: "grafana.hexmon.internal",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 1,
  });

  assert.match(dnsPlan.xds.snapshot_version, /^gateway-a-app-dns-hexmon-internal-[a-f0-9]{12}-v1$/);
  assert.match(grafanaPlan.xds.snapshot_version, /^gateway-a-app-grafana-hexmon-internal-[a-f0-9]{12}-v1$/);
  assert.notEqual(dnsPlan.xds.snapshot_version, grafanaPlan.xds.snapshot_version);
});

test("gateway deployment SDS versions are unique for different apps with the same application generation", () => {
  const dnsPlan = buildGatewayDeploymentPlan({
    ...app,
    id: "22222222-2222-4222-8222-222222222222",
    domain: "dns.hexmon.internal",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 1,
  });
  const grafanaPlan = buildGatewayDeploymentPlan({
    ...app,
    id: "33333333-3333-4333-8333-333333333333",
    domain: "grafana.hexmon.internal",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 1,
  });

  assert.match(dnsPlan.sds.gateway_secret_version, /^gateway-a-sds-dns-hexmon-internal-[a-f0-9]{12}-v1$/);
  assert.match(grafanaPlan.sds.gateway_secret_version, /^gateway-a-sds-grafana-hexmon-internal-[a-f0-9]{12}-v1$/);
  assert.notEqual(dnsPlan.sds.gateway_secret_version, grafanaPlan.sds.gateway_secret_version);
});

test("gateway deployment keeps xDS runtime generation monotonic across applications", () => {
  const state = createXdsState({ currentGeneration: 7, applications: [] });
  const laterGenerationPlan = buildGatewayDeploymentPlan({
    ...app,
    id: "22222222-2222-4222-8222-222222222222",
    domain: "dns.hexmon.internal",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 7,
  });
  const firstGenerationPlan = buildGatewayDeploymentPlan({
    ...app,
    id: "33333333-3333-4333-8333-333333333333",
    domain: "grafana.hexmon.internal",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 1,
  });

  applyGatewayDeploymentPlanToXdsState(state, laterGenerationPlan);
  applyGatewayDeploymentPlanToXdsState(state, firstGenerationPlan);

  assert.equal(state.current_generation, 7);
  assert.deepEqual(state.applications.map((application) => application.domain), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.equal(state.snapshot_version, firstGenerationPlan.xds.snapshot_version);
});

test("gateway removal deletes only the selected xDS application", () => {
  const state = createXdsState({ applications: [] });
  const dnsApp = {
    ...app,
    id: "22222222-2222-4222-8222-222222222222",
    domain: "dns.hexmon.internal",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 4,
  };
  const grafanaApp = {
    ...app,
    id: "33333333-3333-4333-8333-333333333333",
    domain: "grafana.hexmon.internal",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 5,
  };
  applyGatewayDeploymentPlanToXdsState(state, buildGatewayDeploymentPlan(dnsApp));
  applyGatewayDeploymentPlanToXdsState(state, buildGatewayDeploymentPlan(grafanaApp));

  const removal = applyGatewayRemovalPlanToXdsState(state, buildGatewayRemovalPlan(dnsApp));

  assert.equal(removal.statusCode, 202);
  assert.equal(removal.body.action, "gateway-removal");
  assert.deepEqual(state.applications.map((application) => application.domain), ["grafana.hexmon.internal"]);
  assert.equal(state.applications[0].backend.port, 3000);
  assert.match(state.snapshot_version, /^gateway-a-remove-dns-hexmon-internal-[a-f0-9]{12}-v4$/);
});

test("gateway removal can reconcile remaining xDS apps from an authoritative database snapshot", () => {
  const state = createXdsState({ applications: [] });
  const dnsApp = {
    ...app,
    id: "22222222-2222-4222-8222-222222222222",
    domain: "dns.hexmon.internal",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 4,
  };
  const grafanaApp = {
    ...app,
    id: "33333333-3333-4333-8333-333333333333",
    domain: "grafana.hexmon.internal",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 5,
  };
  const removalPlan = buildGatewayRemovalPlan(dnsApp, { gatewayApplications: [grafanaApp] });
  const removal = applyGatewayRemovalPlanToXdsState(state, removalPlan);

  assert.equal(removal.statusCode, 202);
  assert.equal(removal.body.action, "gateway-removal");
  assert.equal(removal.body.application_count, 1);
  assert.deepEqual(removalPlan.applications.map((application) => application.domain), ["grafana.hexmon.internal"]);
  assert.deepEqual(state.applications.map((application) => application.domain), ["grafana.hexmon.internal"]);
  assert.equal(state.applications[0].backend.host, "192.168.1.102");
  assert.equal(state.applications[0].backend.port, 3000);
});

test("gateway removal deletes only the selected SDS gateway secret", () => {
  const state = createSdsState();
  const dnsApp = { ...app, domain: "dns.hexmon.internal", current_generation: 4 };
  const grafanaApp = { ...app, domain: "grafana.hexmon.internal", current_generation: 5 };
  applyGatewayDeploymentPlanToSdsState(state, buildGatewayDeploymentPlan(dnsApp));
  applyGatewayDeploymentPlanToSdsState(state, buildGatewayDeploymentPlan(grafanaApp));

  const removal = applyGatewayRemovalPlanToSdsState(state, buildGatewayRemovalPlan(dnsApp));

  assert.equal(removal.statusCode, 202);
  assert.equal(removal.body.action, "gateway-removal");
  assert.equal(state.current_secrets["dns.hexmon.internal/gateway-server"], undefined);
  assert.ok(state.current_secrets["grafana.hexmon.internal/gateway-server"]);
  assert.equal(state.secret_name, "grafana.hexmon.internal/gateway-server");
});

test("gateway removal can reconcile remaining SDS secrets from an authoritative database snapshot", () => {
  const state = createSdsState();
  const dnsApp = { ...app, domain: "dns.hexmon.internal", current_generation: 4 };
  const grafanaApp = { ...app, domain: "grafana.hexmon.internal", current_generation: 5 };
  const removalPlan = buildGatewayRemovalPlan(dnsApp, { gatewayApplications: [grafanaApp] });
  const removal = applyGatewayRemovalPlanToSdsState(state, removalPlan);

  assert.equal(removal.statusCode, 202);
  assert.equal(removal.body.action, "gateway-removal");
  assert.equal(state.current_secrets["dns.hexmon.internal/gateway-server"], undefined);
  assert.ok(state.current_secrets["grafana.hexmon.internal/gateway-server"]);
  assert.equal(
    state.current_secrets["grafana.hexmon.internal/gateway-server"].version,
    removalPlan.applications[0].sds.gateway_secret_version,
  );
  assert.equal(state.secret_name, "grafana.hexmon.internal/gateway-server");
});

test("gateway removal ACK requires removed xDS application and SDS secret to be absent", async () => {
  const dnsApp = { ...app, domain: "dns.hexmon.internal", current_generation: 4 };
  const grafanaApp = { ...app, domain: "grafana.hexmon.internal", current_generation: 5 };
  const removalPlan = buildGatewayRemovalPlan(dnsApp, { gatewayApplications: [grafanaApp] });
  const acknowledgedState = await createFullyAcknowledgedRemovalRuntimeState(removalPlan);
  const acknowledged = buildGatewayRemovalRuntimeAck(removalPlan, {
    xdsState: acknowledgedState.xds,
    sdsState: acknowledgedState.sds,
  });

  assert.equal(acknowledged.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(acknowledged.xds.acknowledged, true);
  assert.equal(acknowledged.sds.acknowledged, true);
  assert.equal(acknowledged.xds.removed_application_present, false);
  assert.equal(acknowledged.sds.removed_secret_present, false);
  assert.deepEqual(acknowledged.xds.observed_applications, ["grafana.hexmon.internal"]);
  assert.deepEqual(acknowledged.sds.observed_gateway_secrets, ["grafana.hexmon.internal/gateway-server"]);

  const staleState = await createFullyAcknowledgedRemovalRuntimeState(removalPlan);
  staleState.xds.applications.push({
    domain: "dns.hexmon.internal",
    backend: {
      host: "192.168.1.101",
      port: 5173,
      protocol: "http",
      transport_mode: "HTTP_LEGACY",
    },
    sds: {
      gateway_secret_name: "dns.hexmon.internal/gateway-server",
      gateway_secret_version: "gateway-a-sds-v4",
    },
  });
  staleState.sds.secrets["dns.hexmon.internal/gateway-server"] = { current_version: "gateway-a-sds-v4" };
  const pending = buildGatewayRemovalRuntimeAck(removalPlan, {
    xdsState: staleState.xds,
    sdsState: staleState.sds,
  });

  assert.equal(pending.status, GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING);
  assert.equal(pending.xds.acknowledged, false);
  assert.equal(pending.sds.acknowledged, false);
  assert.equal(pending.xds.removed_application_present, true);
  assert.equal(pending.sds.removed_secret_present, true);
});

test("gateway deployment keeps SDS runtime generation monotonic across applications", () => {
  const state = createSdsState({ currentGeneration: 7 });
  const laterGenerationPlan = buildGatewayDeploymentPlan({ ...app, domain: "dns.hexmon.internal", current_generation: 7 });
  const firstGenerationApp = { ...app, domain: "grafana.hexmon.internal", current_generation: 1 };
  const firstGenerationPlan = buildGatewayDeploymentPlan(firstGenerationApp);

  applyGatewayDeploymentPlanToSdsState(state, laterGenerationPlan);
  applyGatewayDeploymentPlanToSdsState(state, firstGenerationPlan);
  applyGatewayRemovalPlanToSdsState(state, buildGatewayRemovalPlan(firstGenerationApp));

  assert.equal(state.current_generation, 7);
  assert.ok(state.current_secrets["dns.hexmon.internal/gateway-server"]);
  assert.equal(state.current_secrets["grafana.hexmon.internal/gateway-server"], undefined);
});

test("gateway deployment plan configures SDS desired state before ACK", async () => {
  const state = createSdsState();
  const plan = buildGatewayDeploymentPlan(app);
  const applied = applyGatewayDeploymentPlanToSdsState(state, plan);
  const served = await processSecretDiscoveryRequest({
    body: { node: { id: "gateway-a" } },
    state,
    secretProvider: async (secretName) => ({
      version_info: state.current_secrets[secretName].version,
      resources: [{ type_url: "synthetic", value: Buffer.from("tenant-filename-reference-only") }],
      type_url: "synthetic",
      nonce: `${state.current_secrets[secretName].version}:${secretName}`,
    }),
  });

  assert.equal(applied.statusCode, 202);
  assert.equal(applied.body.acknowledged, false);
  assert.equal(state.secret_name, "tenant.hexshield.test/gateway-server");
  assert.equal(served.statusCode, 200);
  assert.equal(served.body.version_info, plan.sds.gateway_secret_version);
  assert.equal(state.secrets[state.secret_name].last_served_version, plan.sds.gateway_secret_version);
  assert.equal(state.secrets[state.secret_name].last_ack_version, null);

  const ack = await processSecretDiscoveryRequest({
    body: {
      node: { id: "gateway-a" },
      version_info: served.body.version_info,
      response_nonce: served.body.nonce,
    },
    state,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.secrets[state.secret_name].last_ack_version, plan.sds.gateway_secret_version);
});

test("gateway deployment planning rejects unsupported gateway targets", () => {
  assert.throws(
    () => buildGatewayDeploymentPlan({ ...app, gateway_cluster: "unknown-gateway" }),
    /no approved gateway DNS target/,
  );
});

test("gateway runtime delivery client fails closed without safe mTLS endpoints", () => {
  assert.equal(createGatewayRuntimeClientFromEnv({}).enabled, false);
  assert.throws(
    () => createGatewayRuntimeClientFromEnv({
      HEXSHIELD_GATEWAY_RUNTIME_DELIVERY_ENABLED: "true",
      HEXSHIELD_XDS_GATEWAY_DEPLOYMENT_URL: "http://hexshield-xds:8083/gateway-deployment",
      HEXSHIELD_SDS_GATEWAY_DEPLOYMENT_URL: "https://hexshield-sds:8087/gateway-deployment",
      HEXSHIELD_GATEWAY_RUNTIME_CLIENT_CERT: "/missing/client.crt",
      HEXSHIELD_GATEWAY_RUNTIME_CLIENT_KEY: "/missing/client.key",
      HEXSHIELD_GATEWAY_RUNTIME_CA: "/missing/ca.crt",
    }),
    /xds gateway deployment URL must be https/,
  );
  assert.throws(
    () => createGatewayRuntimeClientFromEnv({
      HEXSHIELD_GATEWAY_RUNTIME_DELIVERY_ENABLED: "true",
      HEXSHIELD_XDS_GATEWAY_DEPLOYMENT_URL: "https://hexshield-xds:8083/gateway-deployment",
      HEXSHIELD_SDS_GATEWAY_DEPLOYMENT_URL: "https://hexshield-sds:8087/gateway-deployment",
      HEXSHIELD_XDS_GATEWAY_SERVERNAME: "127.0.0.1",
      HEXSHIELD_SDS_GATEWAY_SERVERNAME: "sds.hexshield.test",
      HEXSHIELD_GATEWAY_RUNTIME_CLIENT_CERT: "/missing/client.crt",
      HEXSHIELD_GATEWAY_RUNTIME_CLIENT_KEY: "/missing/client.key",
      HEXSHIELD_GATEWAY_RUNTIME_CA: "/missing/ca.crt",
    }),
    /xds gateway deployment server name must be a DNS name/,
  );
  assert.throws(
    () => createGatewayRuntimeClientFromEnv({
      HEXSHIELD_GATEWAY_RUNTIME_DELIVERY_ENABLED: "true",
      HEXSHIELD_XDS_GATEWAY_DEPLOYMENT_URL: "https://hexshield-xds:8083/gateway-deployment",
      HEXSHIELD_SDS_GATEWAY_DEPLOYMENT_URL: "https://hexshield-sds:8087/gateway-deployment",
    }),
    /requires client cert, key, and CA paths/,
  );
});

test("application.registered worker handler persists gateway deployment desired state once", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const handler = createApplicationRegisteredHandler(pool, { backendHealthClient: disabledBackendHealthClient() });
  const event = {
    id: "event-1",
    aggregate_id: app.id,
    payload: {
      application_id: app.id,
      generation: 3,
      correlation_id: "registration-correlation-001",
    },
  };

  await handler(event, context);
  await handler(event, context);

  assert.deepEqual(context.effects, [
    "manual_dns.request:11111111-1111-4111-8111-111111111111:3",
    "gateway.deployment.plan:11111111-1111-4111-8111-111111111111:3",
  ]);
  assert.equal(pool.app.status, "DNS_MANUAL_ACTION_REQUIRED");
  assert.equal(pool.generation.status, "DNS_MANUAL_ACTION_REQUIRED");
  assert.equal(pool.generation.desired_state.gateway_deployment.application_domain, app.domain);
  assert.equal(pool.generation.desired_state.xds.route_authority, app.domain);
  assert.equal(pool.generation.desired_state.sds.gateway_secret_name, `${app.domain}/gateway-server`);
  assert.equal(pool.events.length, 2);
  assert.equal(pool.events[0].event_type, "manual_dns_request");
  assert.equal(pool.events[0].status, "DNS_MANUAL_ACTION_REQUIRED");
  assert.equal(pool.events[1].event_type, "gateway_deployment_plan");
  assert.equal(pool.events[1].correlation_id, "registration-correlation-001");
  assert.equal(pool.audits.length, 2);
  assert.equal(pool.audits[0].action, "application.manual_dns_requested");
  assert.equal(pool.audits[1].action, "application.gateway_deployment_planned");
  assert.equal(pool.audits[1].details.runtime_verified, false);
  assert.doesNotMatch(JSON.stringify([pool.generation, pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.registered worker handler preserves DNS-observed lifecycle state on replay", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const handler = createApplicationRegisteredHandler(pool, { backendHealthClient: disabledBackendHealthClient() });
  pool.app.status = "DNS_OBSERVED";
  pool.generation.status = "DNS_OBSERVED";

  await handler(registrationEvent(), context);

  assert.equal(pool.app.status, "DNS_OBSERVED");
  assert.equal(pool.generation.status, "DNS_OBSERVED");
  assert.equal(pool.events[0].event_type, "manual_dns_request");
  assert.equal(pool.generation.desired_state.gateway_deployment.status, GATEWAY_DEPLOYMENT_STATUS.PLANNED);
});

test("application.registered worker handler observes manual DNS when trusted lab observer is configured", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const handler = createApplicationRegisteredHandler(pool, {
    backendHealthClient: disabledBackendHealthClient(),
    manualDnsObserver: trustedManualDnsObserver(),
  });

  await handler(registrationEvent(), context);

  assert.deepEqual(context.effects, [
    "manual_dns.request:11111111-1111-4111-8111-111111111111:3",
    "manual_dns.observe:11111111-1111-4111-8111-111111111111:3",
    "gateway.deployment.plan:11111111-1111-4111-8111-111111111111:3",
  ]);
  assert.equal(pool.app.status, "DNS_OBSERVED");
  assert.equal(pool.generation.status, "DNS_OBSERVED");
  assert.deepEqual(pool.events.map((event) => event.event_type), [
    "manual_dns_request",
    "manual_dns_observation",
    "gateway_deployment_plan",
  ]);
  assert.equal(pool.events[1].status, "DNS_OBSERVED");
  assert.equal(pool.events[1].evidence.trusted_observer.source, "fixture_authoritative_resolver");
  assert.equal(pool.audits[1].action, "application.manual_dns_observed");
  assert.doesNotMatch(JSON.stringify([pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.registered worker handler delivers planned gateway runtime state when configured", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const runtimeClient = createRuntimeClient();
  const handler = createApplicationRegisteredHandler(pool, { backendHealthClient: disabledBackendHealthClient(), gatewayRuntimeClient: runtimeClient });
  const event = registrationEvent();

  await handler(event, context);

  assert.deepEqual(context.effects, [
    "manual_dns.request:11111111-1111-4111-8111-111111111111:3",
    "gateway.deployment.plan:11111111-1111-4111-8111-111111111111:3",
    "gateway.deployment.deliver:11111111-1111-4111-8111-111111111111:3",
    "gateway.deployment.ack:11111111-1111-4111-8111-111111111111:3",
  ]);
  assert.equal(runtimeClient.calls.length, 1);
  assert.equal(runtimeClient.calls[0].application_domain, app.domain);
  assert.equal(pool.generation.desired_state.gateway_runtime_delivery.status, GATEWAY_DEPLOYMENT_STATUS.DELIVERED);
  assert.equal(pool.generation.desired_state.gateway_runtime_delivery.xds.acknowledged, true);
  assert.equal(pool.generation.desired_state.gateway_runtime_delivery.sds.acknowledged, true);
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.runtime_verified, false);
  assert.equal(pool.events.some((entry) => entry.event_type === "gateway_deployment_delivery"), true);
  assert.equal(pool.events.at(-1).event_type, "gateway_runtime_ack");
  assert.equal(pool.audits.at(-1).action, "application.gateway_runtime_ack_reconciled");
  assert.doesNotMatch(JSON.stringify([pool.generation, pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("certificate SDS ACK updates application gateway ACK to the served certificate version", async () => {
  const pool = createGatewayPlanPool();
  await planApplicationGatewayDeployment(pool, app.id, { correlationId: "gateway-plan-correlation-001" });
  const plan = pool.generation.desired_state.gateway_deployment;
  pool.generation.desired_state.gateway_runtime_ack = {
    status: GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING,
    application_id: app.id,
    application_domain: app.domain,
    generation: app.current_generation,
    gateway_cluster: app.gateway_cluster,
    xds: {
      expected_snapshot_version: plan.xds.snapshot_version,
      listener_ack_version: plan.xds.snapshot_version,
      route_ack_version: plan.xds.snapshot_version,
      cluster_ack_version: plan.xds.snapshot_version,
      endpoint_ack_version: plan.xds.snapshot_version,
      acknowledged: true,
      missing_ack_resources: [],
    },
    sds: {
      gateway_secret_name: plan.sds.gateway_secret_name,
      expected_gateway_secret_version: plan.sds.gateway_secret_version,
      gateway_ack_version: null,
      acknowledged: false,
      missing_ack_secrets: [plan.sds.gateway_secret_name],
    },
    runtime_verified: false,
  };

  const result = await recordCertificateSdsAckForApplicationGateway(pool, {
    applicationId: app.id,
    generation: app.current_generation,
    gatewaySecretName: plan.sds.gateway_secret_name,
    expectedSdsVersion: "gateway-a-sds-cert-issued-001",
    certificateId: "cert-issued-001",
    serialNumber: "serial-issued-001",
    correlationId: "certificate-sds-ack-001",
  });

  assert.equal(result.updated, true);
  assert.equal(result.gateway_runtime_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.sds.expected_gateway_secret_version, "gateway-a-sds-cert-issued-001");
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.sds.gateway_ack_version, "gateway-a-sds-cert-issued-001");
  assert.equal(pool.generation.desired_state.sds.gateway_secret_version, "gateway-a-sds-cert-issued-001");
  assert.equal(pool.events.at(-1).event_type, "gateway_certificate_sds_ack");
  assert.equal(pool.events.at(-1).status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(pool.audits.at(-1).action, "application.gateway_certificate_sds_ack_recorded");
  assert.equal(pool.audits.at(-1).details.deployed_certificate_is_active_proof, false);
  assert.doesNotMatch(JSON.stringify([result, pool.generation, pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("certificate SDS ACK rejects mismatched application gateway secret binding", async () => {
  const pool = createGatewayPlanPool();
  await planApplicationGatewayDeployment(pool, app.id, { correlationId: "gateway-plan-correlation-002" });
  const plan = pool.generation.desired_state.gateway_deployment;
  pool.generation.desired_state.gateway_runtime_ack = {
    status: GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING,
    application_id: app.id,
    application_domain: app.domain,
    generation: app.current_generation,
    gateway_cluster: app.gateway_cluster,
    xds: { expected_snapshot_version: plan.xds.snapshot_version, acknowledged: true },
    sds: { gateway_secret_name: plan.sds.gateway_secret_name, acknowledged: false },
    runtime_verified: false,
  };

  await assert.rejects(
    () => recordCertificateSdsAckForApplicationGateway(pool, {
      applicationId: app.id,
      generation: app.current_generation,
      gatewaySecretName: "other.hexshield.test/gateway-server",
      expectedSdsVersion: "gateway-a-sds-cert-wrong",
      certificateId: "cert-wrong-001",
      serialNumber: "serial-wrong-001",
    }),
    (error) => {
      assert.equal(error.code, "application_certificate_sds_secret_mismatch");
      assert.equal(error.retryable, false);
      return true;
    },
  );
});

test("application.registered worker handler checks backend health before gateway planning", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const backendHealthClient = passingBackendHealthClient();
  const handler = createApplicationRegisteredHandler(pool, { backendHealthClient });

  await handler(registrationEvent(), context);

  assert.deepEqual(context.effects, [
    "manual_dns.request:11111111-1111-4111-8111-111111111111:3",
    "backend.health.check:11111111-1111-4111-8111-111111111111:3",
    "gateway.deployment.plan:11111111-1111-4111-8111-111111111111:3",
  ]);
  assert.equal(backendHealthClient.calls.length, 1);
  assert.equal(pool.app.last_backend_health_status, "PASS");
  assert.equal(pool.events[0].event_type, "manual_dns_request");
  assert.equal(pool.events[1].event_type, "backend_health_check");
  assert.equal(pool.events[1].status, "BACKEND_HEALTHY");
  assert.equal(pool.events[2].event_type, "gateway_deployment_plan");
});

test("application.registered worker handler keeps backend health failures retryable without planning gateway", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const backendHealthClient = failingBackendHealthClient();
  const handler = createApplicationRegisteredHandler(pool, { backendHealthClient });

  await assert.rejects(
    () => handler(registrationEvent(), context),
    (error) => {
      assert.equal(error.code, "backend_health_timeout");
      assert.equal(error.retryable, true);
      assert.equal(error.retryDelayMs, 15_000);
      assert.equal(error.maxAttempts, 120);
      return true;
    },
  );

  assert.deepEqual(context.effects, [
    "manual_dns.request:11111111-1111-4111-8111-111111111111:3",
    "backend.health.check:11111111-1111-4111-8111-111111111111:3",
  ]);
  assert.equal(backendHealthClient.calls.length, 1);
  assert.equal(pool.app.last_backend_health_status, "FAIL");
  assert.equal(pool.events[0].event_type, "manual_dns_request");
  assert.equal(pool.events[1].event_type, "backend_health_check");
  assert.equal(pool.events[1].status, "BACKEND_UNREACHABLE");
  assert.equal(pool.generation.desired_state.gateway_deployment, undefined);
  assert.doesNotMatch(JSON.stringify([pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.deleted worker handler removes gateway runtime state", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const runtimeClient = createRuntimeClient();
  const handler = createApplicationRemovedHandler(pool, { gatewayRuntimeClient: runtimeClient });
  pool.app.status = "DELETED";
  pool.app.current_generation = 4;

  await handler({
    aggregate_id: app.id,
    payload: {
      application_id: app.id,
      generation: 4,
      correlation_id: "gateway-removal-001",
    },
  }, context);

  assert.deepEqual(context.effects, [
    "gateway.deployment.remove.plan:11111111-1111-4111-8111-111111111111:4",
    "gateway.deployment.remove.deliver:11111111-1111-4111-8111-111111111111:4",
    "gateway.deployment.remove.ack:11111111-1111-4111-8111-111111111111:4",
  ]);
  assert.equal(pool.generation.desired_state.gateway_deployment_removal.operation, "remove");
  assert.equal(pool.generation.desired_state.gateway_deployment_removal.application_domain, app.domain);
  assert.equal(pool.generation.desired_state.gateway_removal_delivery.status, GATEWAY_DEPLOYMENT_STATUS.REMOVAL_DELIVERED);
  assert.equal(pool.generation.desired_state.gateway_removal_delivery.xds.acknowledged, true);
  assert.equal(pool.generation.desired_state.gateway_removal_delivery.sds.acknowledged, true);
  assert.equal(pool.generation.desired_state.gateway_removal_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(runtimeClient.calls[0].operation, "remove");
  assert.equal(pool.events[0].event_type, "gateway_deployment_removal");
  assert.equal(pool.events[1].event_type, "gateway_deployment_removal_delivery");
  assert.equal(pool.events[2].event_type, "gateway_removal_ack");
  assert.equal(pool.audits[0].action, "application.gateway_deployment_removal_planned");
  assert.equal(pool.audits[1].action, "application.gateway_deployment_removal_delivered");
  assert.equal(pool.audits[2].action, "application.gateway_removal_ack_reconciled");
  assert.doesNotMatch(JSON.stringify([pool.generation, pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.deleted worker handler records HexDNS app-record cleanup blocker without broad DNS fallback", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const applicationRecordsClient = createApplicationRecordsClient();
  const handler = createApplicationRemovedHandler(pool, {
    applicationRecordsClient,
    gatewayRuntimeClient: { enabled: false },
  });
  pool.app.status = "DELETED";
  pool.app.current_generation = 4;
  pool.events.push({
    application_id: app.id,
    generation: 3,
    event_type: "hexdns_application_record_request",
    status: "DNS_OBSERVED",
    evidence: {
      request: {
        fqdn: app.domain,
        record_type: "CNAME",
        values: ["gateway-a.hexshield.test"],
        zone: "hexshield.test",
        gateway_cluster_id: "gateway-a",
        application_generation: 3,
      },
      result: {
        change_id: "hexdns-change-001",
      },
    },
    correlation_id: "hexdns-request-001",
    created_at: "2026-08-06T00:00:00.000Z",
  });

  await handler({
    topic: "application.deleted",
    aggregate_id: app.id,
    payload: {
      application_id: app.id,
      generation: 4,
      previous_generation: 3,
      correlation_id: "gateway-removal-001",
    },
  }, context);

  assert.deepEqual(context.effects, [
    "gateway.deployment.remove.plan:11111111-1111-4111-8111-111111111111:4",
    "certificate.application_removed.cleanup:11111111-1111-4111-8111-111111111111:4",
    "hexdns.application_record.cleanup:11111111-1111-4111-8111-111111111111:3",
  ]);
  const cleanupEvent = pool.events.at(-1);
  assert.equal(cleanupEvent.event_type, "hexdns_application_record_cleanup");
  assert.equal(cleanupEvent.status, "BLOCKED_EXTERNAL");
  assert.equal(cleanupEvent.evidence.cleanup.required_operation, "RequestApplicationRecordRemoval/GetApplicationRecordTombstone");
  assert.equal(cleanupEvent.evidence.cleanup.no_broad_dns_admin_fallback, true);
  assert.equal(cleanupEvent.evidence.cleanup.generic_record_crud_substitute_allowed, false);
  assert.equal(pool.audits.at(-1).action, "application.hexdns_application_record_cleanup_blocked");
  assert.doesNotMatch(JSON.stringify([pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.deleted worker handler retires certificate material before external cleanup", async () => {
  const pool = createGatewayPlanPool({
    certificateRequests: [{
      id: "cert-request-delete-001",
      application_id: app.id,
      application_generation: 4,
      profile_id: "gateway-server",
      identity_id: app.domain,
      status: "REQUESTED",
      failure_code: "previous_failure",
      failure_reason: "previous failure",
    }],
    certificates: [{
      id: "cert-delete-001",
      application_id: app.id,
      application_generation: 4,
      profile_id: "gateway-server",
      identity_id: app.domain,
      subject: app.domain,
      serial_number: "serial-delete-001",
      status: "DEPLOYED",
      not_after: "2999-01-01T00:00:00.000Z",
    }],
    renewalJobs: [{
      id: "renew-delete-001",
      application_id: app.id,
      certificate_id: "cert-delete-001",
      status: "SCHEDULED",
    }],
  });
  const context = createOnceContext();
  const handler = createApplicationRemovedHandler(pool, {
    applicationRecordsClient: { enabled: false },
    gatewayRuntimeClient: { enabled: false },
  });
  pool.app.status = "DELETED";
  pool.app.current_generation = 4;

  await handler({
    topic: "application.deleted",
    aggregate_id: app.id,
    payload: {
      application_id: app.id,
      generation: 4,
      correlation_id: "gateway-removal-001",
    },
  }, context);

  assert.deepEqual(context.effects, [
    "gateway.deployment.remove.plan:11111111-1111-4111-8111-111111111111:4",
    "certificate.application_removed.cleanup:11111111-1111-4111-8111-111111111111:4",
  ]);
  assert.equal(pool.certificateRequests[0].status, "CANCELLED_APPLICATION_REMOVED");
  assert.equal(pool.certificateRequests[0].failure_code, null);
  assert.equal(pool.certificateRequests[0].failure_reason, null);
  assert.equal(pool.certificates.get("cert-delete-001").status, "RETIRED_AFTER_APPLICATION_REMOVAL");
  assert.equal(pool.renewalJobs[0].status, "CANCELLED_APPLICATION_REMOVED");
  const audit = pool.audits.at(-1);
  assert.equal(audit.action, "certificate.application_removed_cleanup");
  assert.equal(audit.correlation_id, "gateway-removal-001");
  assert.equal(audit.application_id, app.id);
  assert.deepEqual(audit.details, {
    cancelled_request_count: 1,
    retired_certificate_count: 1,
    cancelled_renewal_count: 1,
    cancelled_request_ids: ["cert-request-delete-001"],
    retired_certificate_ids: ["cert-delete-001"],
    cancelled_renewal_job_ids: ["renew-delete-001"],
  });
  assert.doesNotMatch(JSON.stringify([pool.certificateRequests, pool.certificates, pool.renewalJobs, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.deleted worker handler retires only after the scoped HexDNS removal tombstone", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const applicationRecordsClient = createApplicationRecordsClient({ release: true });
  const handler = createApplicationRemovedHandler(pool, {
    applicationRecordsClient,
    gatewayRuntimeClient: { enabled: false },
  });
  pool.app.status = "DELETED";
  pool.app.current_generation = 4;
  pool.events.push({
    application_id: app.id,
    generation: 3,
    event_type: "hexdns_application_record_request",
    status: "DNS_OBSERVED",
    evidence: {
      request: {
        fqdn: app.domain,
        record_type: "CNAME",
        values: ["gateway-a.hexshield.test"],
        ttl: 60,
        zone: "hexshield.test",
        gateway_cluster_id: "gateway-a",
        application_generation: 3,
      },
      result: {
        change_id: "hexdns-change-001",
      },
    },
    correlation_id: "hexdns-request-001",
    created_at: "2026-08-06T00:00:00.000Z",
  });

  await handler({
    topic: "application.deleted",
    aggregate_id: app.id,
    payload: {
      application_id: app.id,
      generation: 4,
      previous_generation: 3,
      correlation_id: "gateway-removal-001",
    },
  }, context);

  assert.deepEqual(context.effects, [
    "gateway.deployment.remove.plan:11111111-1111-4111-8111-111111111111:4",
    "certificate.application_removed.cleanup:11111111-1111-4111-8111-111111111111:4",
    "hexdns.application_record.cleanup:11111111-1111-4111-8111-111111111111:3",
  ]);
  assert.equal(applicationRecordsClient.releases.length, 1);
  assert.equal(applicationRecordsClient.releases[0].applicationId, app.id);
  assert.equal(applicationRecordsClient.releases[0].fqdn, app.domain);
  assert.deepEqual(applicationRecordsClient.releases[0].expectedValues, ["gateway-a.hexshield.test"]);
  const cleanupEvent = pool.events.at(-1);
  assert.equal(cleanupEvent.event_type, "hexdns_application_record_cleanup");
  assert.equal(cleanupEvent.status, "HEXDNS_APPLICATION_RECORD_TOMBSTONE_OBSERVED");
  assert.equal(cleanupEvent.evidence.cleanup.removal_request_id, "hexdns-app-record-removal-001");
  assert.equal(cleanupEvent.evidence.cleanup.no_broad_dns_admin_fallback, true);
  assert.equal(pool.audits.at(-1).action, "application.hexdns_application_record_retired");
  assert.equal(pool.app.status, "RETIRED");
  assert.doesNotMatch(JSON.stringify([pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.registered worker handler requests HexDNS application record when automation is enabled", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const applicationRecordsClient = createApplicationRecordsClient();
  const handler = createApplicationRegisteredHandler(pool, { applicationRecordsClient, backendHealthClient: disabledBackendHealthClient() });

  await handler(registrationEvent(), context);

  assert.deepEqual(context.effects, [
    "hexdns.application_record.request:11111111-1111-4111-8111-111111111111:3",
    "gateway.deployment.plan:11111111-1111-4111-8111-111111111111:3",
  ]);
  assert.equal(applicationRecordsClient.requests.length, 1);
  assert.equal(applicationRecordsClient.requests[0].fqdn, app.domain);
  assert.equal(applicationRecordsClient.requests[0].recordType, "CNAME");
  assert.deepEqual(applicationRecordsClient.requests[0].values, ["gateway-a.hexshield.test"]);
  assert.equal(pool.outbox.at(-1).topic, "hexdns.application_record.reconcile");
  assert.equal(pool.events[0].event_type, "hexdns_application_record_request");
  assert.equal(pool.events[0].status, "WAITING_HEXDNS_AGENT");
  assert.equal(pool.app.status, "WAITING_HEXDNS_AGENT");
  assert.equal(pool.generation.status, "WAITING_HEXDNS_AGENT");
  assert.equal(pool.generation.desired_state.gateway_deployment.application_domain, app.domain);
  assert.doesNotMatch(JSON.stringify([pool.events, pool.audits, pool.outbox]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.registered worker handler stops cleanly after persisted non-retryable HexDNS application-record gate", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const applicationRecordsClient = createApplicationRecordsClient({
    requestError: Object.assign(new Error("requested object was not found"), {
      code: "hexdns_application_record_zone_not_found",
      status: 404,
      retryable: false,
      classification: "BLOCKED_EXTERNAL",
    }),
  });
  const handler = createApplicationRegisteredHandler(pool, { applicationRecordsClient, backendHealthClient: disabledBackendHealthClient() });

  await handler(registrationEvent(), context);

  assert.deepEqual(context.effects, [
    "hexdns.application_record.request:11111111-1111-4111-8111-111111111111:3",
  ]);
  assert.equal(applicationRecordsClient.requests.length, 1);
  assert.equal(pool.events[0].event_type, "hexdns_application_record_request");
  assert.equal(pool.events[0].status, "FAILED");
  assert.equal(pool.events[0].evidence.failure.code, "hexdns_application_record_zone_not_found");
  assert.equal(pool.events[0].evidence.failure.external_gate, "hexdns_zone_required");
  assert.equal(pool.app.status, "FAILED");
  assert.equal(pool.generation.status, "FAILED");
  assert.equal(pool.generation.desired_state.gateway_deployment, undefined);
  assert.equal(pool.outbox.length, 0);
  assert.doesNotMatch(JSON.stringify([pool.events, pool.audits, pool.outbox]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.registered worker handler records backend health during HexDNS external gate", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const applicationRecordsClient = createApplicationRecordsClient({
    requestError: Object.assign(new Error("requested object was not found"), {
      code: "hexdns_application_record_zone_not_found",
      status: 404,
      retryable: false,
      classification: "BLOCKED_EXTERNAL",
    }),
  });
  const backendHealthClient = passingBackendHealthClient();
  const handler = createApplicationRegisteredHandler(pool, { applicationRecordsClient, backendHealthClient });

  await handler(registrationEvent(), context);

  assert.deepEqual(context.effects, [
    "hexdns.application_record.request:11111111-1111-4111-8111-111111111111:3",
    "backend.health.check:11111111-1111-4111-8111-111111111111:3",
  ]);
  assert.deepEqual(backendHealthClient.calls, [app.id]);
  assert.equal(pool.events[0].event_type, "hexdns_application_record_request");
  assert.equal(pool.events[0].status, "FAILED");
  assert.equal(pool.events[1].event_type, "backend_health_check");
  assert.equal(pool.events[1].status, "BACKEND_HEALTHY");
  assert.equal(pool.app.last_backend_health_status, "PASS");
  assert.equal(pool.generation.desired_state.gateway_deployment, undefined);
  assert.doesNotMatch(JSON.stringify([pool.events, pool.audits, pool.outbox]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application.registered worker handler onboards HexDNS frontend through app DNS, health, and gateway runtime", async () => {
  const hexDnsFrontendApp = {
    ...app,
    id: "44444444-4444-4444-8444-444444444444",
    domain: "dns.hexmon.internal",
    environment: "lab",
    site: "mac-lab",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    health_check_path: "/",
    current_generation: 7,
  };
  const restoreGatewayTargetEnv = setGatewayTargetEnv({
    recordType: "A",
    target: "192.168.1.124",
    ttl: "60",
  });
  const pool = createGatewayPlanPool({ app: hexDnsFrontendApp });
  const context = createOnceContext();
  const applicationRecordsClient = createApplicationRecordsClient();
  const backendHealthCalls = [];
  const backendHealthClient = {
    enabled: true,
    async check(application) {
      backendHealthCalls.push({ ...application });
      return {
        ok: true,
        status_code: 200,
        duration_ms: 5,
        endpoint: application.backend_url,
        response_bytes: 64,
        retryable: false,
        error_code: null,
      };
    },
  };
  const runtimeClient = createRuntimeClient();
  const handler = createApplicationRegisteredHandler(pool, {
    applicationRecordsClient,
    backendHealthClient,
    gatewayRuntimeClient: runtimeClient,
  });

  try {
    await handler({
      id: "event-hexdns-frontend-1",
      aggregate_id: hexDnsFrontendApp.id,
      payload: {
        application_id: hexDnsFrontendApp.id,
        generation: hexDnsFrontendApp.current_generation,
        correlation_id: "registration-hexdns-frontend-001",
      },
    }, context);
  } finally {
    restoreGatewayTargetEnv();
  }

  assert.deepEqual(context.effects, [
    "hexdns.application_record.request:44444444-4444-4444-8444-444444444444:7",
    "backend.health.check:44444444-4444-4444-8444-444444444444:7",
    "gateway.deployment.plan:44444444-4444-4444-8444-444444444444:7",
    "gateway.deployment.deliver:44444444-4444-4444-8444-444444444444:7",
    "gateway.deployment.ack:44444444-4444-4444-8444-444444444444:7",
  ]);
  assert.equal(applicationRecordsClient.requests.length, 1);
  assert.equal(applicationRecordsClient.requests[0].fqdn, "dns.hexmon.internal");
  assert.equal(applicationRecordsClient.requests[0].recordType, "A");
  assert.deepEqual(applicationRecordsClient.requests[0].values, ["192.168.1.124"]);
  assert.equal(applicationRecordsClient.requests[0].gatewayClusterId, "gateway-a");

  assert.equal(backendHealthCalls.length, 1);
  assert.equal(backendHealthCalls[0].backend_url, "http://192.168.1.101:5173/");
  assert.equal(backendHealthCalls[0].backend_host, "192.168.1.101");
  assert.equal(backendHealthCalls[0].backend_port, 5173);
  assert.equal(backendHealthCalls[0].backend_transport_mode, "HTTP_LEGACY");
  assert.equal(pool.app.last_backend_health_status, "PASS");

  const plan = pool.generation.desired_state.gateway_deployment;
  assert.equal(plan.application_domain, "dns.hexmon.internal");
  assert.equal(plan.backend.host, "192.168.1.101");
  assert.equal(plan.backend.port, 5173);
  assert.equal(plan.backend.protocol, "http");
  assert.equal(plan.backend.transport_mode, "HTTP_LEGACY");
  assert.equal(plan.dns.record_type, "A");
  assert.equal(plan.dns.target, "192.168.1.124");
  assert.equal(plan.xds.listener_sni, "dns.hexmon.internal");
  assert.equal(plan.xds.route_authority, "dns.hexmon.internal");
  assert.equal(runtimeClient.calls.length, 1);
  assert.equal(runtimeClient.calls[0].backend.port, 5173);
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.deepEqual(pool.events.map((event) => event.event_type), [
    "hexdns_application_record_request",
    "backend_health_check",
    "gateway_deployment_plan",
    "gateway_deployment_delivery",
    "gateway_runtime_ack",
  ]);
  assert.doesNotMatch(JSON.stringify([
    applicationRecordsClient.requests,
    backendHealthCalls,
    runtimeClient.calls,
    pool.generation,
    pool.events,
    pool.audits,
  ]), /:18080|PRIVATE KEY|Authorization|Bearer|token|client_secret|password/i);
});

test("application.registered worker handler adds Grafana without replacing the HexDNS gateway route", async () => {
  const hexDnsFrontendApp = {
    ...app,
    id: "44444444-4444-4444-8444-444444444444",
    domain: "dns.hexmon.internal",
    environment: "lab",
    site: "mac-lab",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    health_check_path: "/",
    current_generation: 7,
  };
  const grafanaApp = {
    ...app,
    id: "55555555-5555-4555-8555-555555555555",
    domain: "grafana.hexmon.internal",
    environment: "lab",
    site: "mac-lab",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    health_check_path: "/login",
    current_generation: 2,
  };
  const restoreGatewayTargetEnv = setGatewayTargetEnv({
    recordType: "A",
    target: "192.168.1.124",
    ttl: "60",
  });
  const pool = createGatewayPlanPool({
    app: grafanaApp,
    applications: [hexDnsFrontendApp, grafanaApp],
  });
  const context = createOnceContext();
  const applicationRecordsClient = createApplicationRecordsClient();
  const backendHealthClient = passingBackendHealthClient();
  const runtimeClient = createRuntimeClient();
  const handler = createApplicationRegisteredHandler(pool, {
    applicationRecordsClient,
    backendHealthClient,
    gatewayRuntimeClient: runtimeClient,
  });

  try {
    await handler({
      id: "event-grafana-frontend-1",
      aggregate_id: grafanaApp.id,
      payload: {
        application_id: grafanaApp.id,
        generation: grafanaApp.current_generation,
        correlation_id: "registration-grafana-frontend-001",
      },
    }, context);
  } finally {
    restoreGatewayTargetEnv();
  }

  assert.deepEqual(context.effects, [
    "hexdns.application_record.request:55555555-5555-4555-8555-555555555555:2",
    "backend.health.check:55555555-5555-4555-8555-555555555555:2",
    "gateway.deployment.plan:55555555-5555-4555-8555-555555555555:2",
    "gateway.deployment.deliver:55555555-5555-4555-8555-555555555555:2",
    "gateway.deployment.ack:55555555-5555-4555-8555-555555555555:2",
  ]);
  assert.deepEqual(backendHealthClient.calls, [grafanaApp.id]);
  assert.equal(applicationRecordsClient.requests.length, 1);
  assert.equal(applicationRecordsClient.requests[0].fqdn, "grafana.hexmon.internal");
  assert.equal(applicationRecordsClient.requests[0].recordType, "A");
  assert.deepEqual(applicationRecordsClient.requests[0].values, ["192.168.1.124"]);

  const delivered = runtimeClient.calls[0];
  assert.equal(delivered.xds.application_count, 2);
  assert.deepEqual(delivered.applications.map((application) => application.domain), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.deepEqual(delivered.applications.map((application) => application.backend.port), [
    5173,
    3000,
  ]);
  assert.deepEqual(delivered.applications.map((application) => application.sds.gateway_secret_name), [
    "dns.hexmon.internal/gateway-server",
    "grafana.hexmon.internal/gateway-server",
  ]);
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.xds.acknowledged, true);
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.sds.acknowledged, true);
  assert.equal(runtimeClient.stateCalls.length, 1);
  assert.doesNotMatch(JSON.stringify([
    applicationRecordsClient.requests,
    runtimeClient.calls,
    runtimeClient.stateCalls,
    pool.generation,
    pool.events,
    pool.audits,
  ]), /:18080|PRIVATE KEY|Authorization|Bearer|token|client_secret|password/i);
});

test("application.registered worker handler removes old gateway route when app moves clusters", async () => {
  const legacyGrafanaApp = {
    ...app,
    id: "55555555-5555-4555-8555-555555555555",
    domain: "grafana.hexmon.internal",
    environment: "lab",
    site: "mac-lab",
    gateway_cluster: "gateway-a",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 2,
  };
  const movedHexDnsApp = {
    ...app,
    id: "44444444-4444-4444-8444-444444444444",
    domain: "dns.hexmon.internal",
    environment: "lab",
    site: "mac-lab",
    gateway_cluster: "gateway-b",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 8,
  };
  const crmApp = {
    ...app,
    id: "66666666-6666-4666-8666-666666666666",
    domain: "crm.hexmon.internal",
    environment: "lab",
    site: "mac-lab",
    gateway_cluster: "gateway-b",
    backend_identity: "192.168.1.103",
    backend_url: "http://192.168.1.103:8080/",
    backend_scheme: "http",
    backend_host: "192.168.1.103",
    backend_port: 8080,
    backend_transport_mode: "HTTP_LEGACY",
    current_generation: 3,
  };
  const restoreGatewayATargetEnv = setGatewayTargetEnv({
    recordType: "A",
    target: "192.168.1.124",
    ttl: "60",
  });
  const restoreGatewayBTargetEnv = setGatewayTargetEnv({
    cluster: "gateway-b",
    recordType: "A",
    target: "192.168.1.124",
    ttl: "60",
  });
  const pool = createGatewayPlanPool({
    app: movedHexDnsApp,
    applications: [legacyGrafanaApp, movedHexDnsApp, crmApp],
  });
  const context = createOnceContext();
  const runtimeClient = createRuntimeClient();
  const handler = createApplicationRegisteredHandler(pool, {
    applicationRecordsClient: createApplicationRecordsClient(),
    backendHealthClient: passingBackendHealthClient(),
    gatewayRuntimeClient: runtimeClient,
  });

  try {
    await handler({
      id: "event-hexdns-gateway-move-1",
      aggregate_id: movedHexDnsApp.id,
      payload: {
        application_id: movedHexDnsApp.id,
        generation: movedHexDnsApp.current_generation,
        previous_gateway_cluster: "gateway-a",
        correlation_id: "registration-hexdns-gateway-move-001",
      },
    }, context);
  } finally {
    restoreGatewayBTargetEnv();
    restoreGatewayATargetEnv();
  }

  assert.deepEqual(context.effects, [
    "gateway.deployment.relocate.remove.plan:44444444-4444-4444-8444-444444444444:8:gateway-a",
    "gateway.deployment.relocate.remove.deliver:44444444-4444-4444-8444-444444444444:8:gateway-a",
    "gateway.deployment.relocate.remove.ack:44444444-4444-4444-8444-444444444444:8:gateway-a",
    "hexdns.application_record.request:44444444-4444-4444-8444-444444444444:8",
    "backend.health.check:44444444-4444-4444-8444-444444444444:8",
    "gateway.deployment.plan:44444444-4444-4444-8444-444444444444:8",
    "gateway.deployment.deliver:44444444-4444-4444-8444-444444444444:8",
    "gateway.deployment.ack:44444444-4444-4444-8444-444444444444:8",
  ]);
  assert.equal(runtimeClient.calls.length, 2);
  const [oldGatewayRemoval, newGatewayDeployment] = runtimeClient.calls;
  assert.equal(oldGatewayRemoval.operation, "remove");
  assert.equal(oldGatewayRemoval.gateway_cluster, "gateway-a");
  assert.equal(oldGatewayRemoval.application_domain, "dns.hexmon.internal");
  assert.deepEqual(oldGatewayRemoval.applications.map((application) => application.domain), ["grafana.hexmon.internal"]);
  assert.equal(newGatewayDeployment.gateway_cluster, "gateway-b");
  assert.deepEqual(newGatewayDeployment.applications.map((application) => application.domain), [
    "crm.hexmon.internal",
    "dns.hexmon.internal",
  ]);
  assert.equal(pool.generation.desired_state.gateway_removal_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.deepEqual(pool.events.map((event) => event.event_type), [
    "gateway_deployment_removal",
    "gateway_deployment_removal_delivery",
    "gateway_removal_ack",
    "hexdns_application_record_request",
    "backend_health_check",
    "gateway_deployment_plan",
    "gateway_deployment_delivery",
    "gateway_runtime_ack",
  ]);
  assert.equal(pool.audits.find((event) => event.action === "application.gateway_deployment_removal_planned").details.gateway_cluster, "gateway-a");
  assert.equal(pool.audits.find((event) => event.action === "application.gateway_deployment_removal_planned").details.current_gateway_cluster, "gateway-b");
  assert.doesNotMatch(JSON.stringify([
    runtimeClient.calls,
    runtimeClient.stateCalls,
    pool.generation,
    pool.events,
    pool.audits,
  ]), /:18080|PRIVATE KEY|Authorization|Bearer|token|client_secret|password/i);
});

test("application.registered worker handler fails closed on invalid previous gateway cluster", async () => {
  const pool = createGatewayPlanPool({ app });
  const context = createOnceContext();
  const runtimeClient = createRuntimeClient();
  const handler = createApplicationRegisteredHandler(pool, {
    applicationRecordsClient: { enabled: false },
    backendHealthClient: disabledBackendHealthClient(),
    gatewayRuntimeClient: runtimeClient,
  });

  await assert.rejects(
    () => handler({
      id: "event-invalid-previous-gateway",
      aggregate_id: app.id,
      payload: {
        application_id: app.id,
        generation: app.current_generation,
        previous_gateway_cluster: "gateway_a",
        correlation_id: "invalid-previous-gateway-001",
      },
    }, context),
    { code: "previous_gateway_cluster_invalid" },
  );

  assert.deepEqual(context.effects, []);
  assert.deepEqual(runtimeClient.calls, []);
  assert.deepEqual(pool.events, []);
});

test("worker onboarding activates HexDNS and Grafana through one shared gateway after certificate ACK and probe", async () => {
  const hexDnsFrontendApp = {
    ...app,
    id: "44444444-4444-4444-8444-444444444444",
    name: "HexDNS",
    domain: "dns.hexmon.internal",
    environment: "lab",
    site: "mac-lab",
    gateway_cluster: "gateway-a",
    backend_identity: "192.168.1.101",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    health_check_path: "/",
    current_generation: 7,
  };
  const grafanaApp = {
    ...app,
    id: "55555555-5555-4555-8555-555555555555",
    name: "Grafana",
    domain: "grafana.hexmon.internal",
    environment: "lab",
    site: "mac-lab",
    gateway_cluster: "gateway-a",
    backend_identity: "192.168.1.102",
    backend_url: "http://192.168.1.102:3000/",
    backend_scheme: "http",
    backend_host: "192.168.1.102",
    backend_port: 3000,
    backend_transport_mode: "HTTP_LEGACY",
    health_check_path: "/login",
    current_generation: 2,
  };
  const restoreGatewayTargetEnv = setGatewayTargetEnv({
    recordType: "A",
    target: "192.168.1.124",
    ttl: "60",
  });
  const pool = createGatewayPlanPool({ app: hexDnsFrontendApp });
  const applicationRecordsClient = createApplicationRecordsClient();
  const backendHealthClient = passingBackendHealthClient();
  const runtimeClient = createRuntimeClient();
  const sdsClient = createCertificateSdsClient();
  const issuer = createPersistingIssuer(pool);
  const probeRunClient = createActivatingProbeClient(pool);
  const handlers = createWorkerHandlers(pool, {
    applicationRecordsClient,
    backendHealthClient,
    gatewayRuntimeClient: runtimeClient,
    certificateHandlersEnabled: true,
    issuer,
    sdsRenewalClient: sdsClient,
    probeRunClient,
  });
  const context = createOnceContext();

  try {
    await runApplicationOnboarding(handlers, context, pool, hexDnsFrontendApp, {
      eventId: "event-hexdns-e2e-1",
      requestId: "cert-request-hexdns-e2e",
      correlationId: "registration-hexdns-e2e-001",
    });
    pool.addApplication(grafanaApp);
    await runApplicationOnboarding(handlers, context, pool, grafanaApp, {
      eventId: "event-grafana-e2e-1",
      requestId: "cert-request-grafana-e2e",
      correlationId: "registration-grafana-e2e-001",
    });
  } finally {
    restoreGatewayTargetEnv();
  }

  assert.equal(pool.applications.find((application) => application.id === hexDnsFrontendApp.id).status, "ACTIVE");
  assert.equal(pool.applications.find((application) => application.id === grafanaApp.id).status, "ACTIVE");
  assert.deepEqual(applicationRecordsClient.requests.map((request) => request.fqdn), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.deepEqual(backendHealthClient.calls, [
    hexDnsFrontendApp.id,
    grafanaApp.id,
  ]);
  assert.equal(runtimeClient.calls.length, 2);
  assert.deepEqual(runtimeClient.calls.at(-1).applications.map((application) => application.domain), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.deepEqual(runtimeClient.calls.at(-1).applications.map((application) => application.backend.port), [
    5173,
    3000,
  ]);
  assert.deepEqual(probeRunClient.calls.map((target) => target.domain), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.equal(pool.probeEvidence.length, 2);
  assert.deepEqual(pool.probeEvidence.map((entry) => entry.decision), ["ACCEPTED", "ACCEPTED"]);
  assert.deepEqual([...pool.certificates.values()].map((certificate) => certificate.status), ["DEPLOYED", "DEPLOYED"]);
  assert.equal(runtimeClient.calls.at(-1).xds.application_count, 2);
  assert.deepEqual(runtimeClient.calls.at(-1).applications.map((application) => application.sds.gateway_secret_name), [
    "dns.hexmon.internal/gateway-server",
    "grafana.hexmon.internal/gateway-server",
  ]);
  assert.doesNotMatch(JSON.stringify({
    applicationRecords: applicationRecordsClient.requests,
    backendHealth: backendHealthClient.calls,
    gatewayRuntime: runtimeClient.calls,
    probes: probeRunClient.calls,
    events: pool.events,
    audits: pool.audits,
  }), /:18080|PRIVATE KEY|Authorization|Bearer|hexdns_tok|client_secret|password|raw_dns01/i);
});

test("application.registered worker retries runtime delivery without duplicating the plan", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const runtimeClient = createRuntimeClient({ failFirst: true });
  const handler = createApplicationRegisteredHandler(pool, { backendHealthClient: disabledBackendHealthClient(), gatewayRuntimeClient: runtimeClient });
  const event = registrationEvent();

  await assert.rejects(
    () => handler(event, context),
    /gateway runtime delivery was not accepted/,
  );
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_deployment_plan").length, 1);
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_deployment_delivery").length, 0);

  await handler(event, context);

  assert.equal(runtimeClient.calls.length, 2);
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_deployment_plan").length, 1);
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_deployment_delivery").length, 1);
  assert.equal(pool.generation.desired_state.gateway_runtime_delivery.status, GATEWAY_DEPLOYMENT_STATUS.DELIVERED);
});

test("application.registered worker retries gateway ACK without duplicating runtime delivery", async () => {
  const pool = createGatewayPlanPool();
  const context = createOnceContext();
  const runtimeClient = createRuntimeClient({ ackPendingFirst: true });
  const handler = createApplicationRegisteredHandler(pool, { backendHealthClient: disabledBackendHealthClient(), gatewayRuntimeClient: runtimeClient });
  const event = registrationEvent();

  await assert.rejects(
    () => handler(event, context),
    (error) => {
      assert.equal(error.code, "gateway_runtime_ack_pending");
      assert.equal(error.retryable, true);
      assert.equal(error.retryDelayMs, 300_000);
      assert.equal(error.maxAttempts, 10_000);
      return true;
    },
  );

  assert.equal(runtimeClient.calls.length, 1);
  assert.equal(runtimeClient.stateCalls.length, 1);
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_deployment_plan").length, 1);
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_deployment_delivery").length, 1);
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_runtime_ack").length, 1);
  assert.equal(pool.events.at(-1).status, GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING);

  await handler(event, context);

  assert.equal(runtimeClient.calls.length, 1);
  assert.equal(runtimeClient.stateCalls.length, 2);
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_deployment_plan").length, 1);
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_deployment_delivery").length, 1);
  assert.equal(pool.events.filter((entry) => entry.event_type === "gateway_runtime_ack").length, 2);
  assert.equal(pool.events.at(-1).status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(pool.generation.desired_state.gateway_runtime_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
});

test("gateway runtime ACK summary requires every xDS resource and SDS gateway secret ACK", async () => {
  const plan = buildGatewayDeploymentPlan(app);
  const pending = buildGatewayRuntimeAck(plan, {
    xdsState: { resources: { routes: { last_ack_version: plan.xds.snapshot_version } } },
    sdsState: { secrets: {} },
  });

  assert.equal(pending.status, GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING);
  assert.equal(pending.xds.acknowledged, false);
  assert.deepEqual(pending.xds.missing_ack_resources, ["listeners", "clusters", "endpoints"]);
  assert.equal(pending.sds.acknowledged, false);
  assert.deepEqual(pending.sds.missing_ack_secrets, ["tenant.hexshield.test/gateway-server"]);
  assert.equal(pending.runtime_verified, false);
});

test("gateway runtime ACK summary accepts authenticated REST xDS served evidence without NACK", () => {
  const plan = buildGatewayDeploymentPlan(app);
  const servedResource = {
    last_served_version: plan.xds.snapshot_version,
    authenticated_requests: 1,
    last_authenticated_identity: "gateway-a.hexshield.test",
  };
  const ack = buildGatewayRuntimeAck(plan, {
    xdsState: {
      resources: {
        listeners: servedResource,
        routes: servedResource,
        clusters: servedResource,
        endpoints: servedResource,
      },
    },
    sdsState: {
      secrets: {
        [plan.sds.gateway_secret_name]: { last_ack_version: plan.sds.gateway_secret_version },
      },
    },
  });

  assert.equal(ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(ack.xds.acknowledged, true);
  assert.equal(ack.xds.listener_ack_version, plan.xds.snapshot_version);
  assert.deepEqual(ack.xds.missing_ack_resources, []);
});

test("gateway runtime ACK reconciliation persists Envoy ACK evidence without activating the app", async () => {
  const pool = createGatewayPlanPool();
  await planApplicationGatewayDeployment(pool, app.id, { correlationId: "registration-correlation-001" });
  await deliverApplicationGatewayDeployment(pool, app.id, {
    correlationId: "gateway-delivery-001",
    runtimeClient: createRuntimeClient(),
  });
  const plan = pool.generation.desired_state.gateway_deployment;
  const xdsState = createFullyAcknowledgedXdsState(plan);
  const sdsState = await createFullyAcknowledgedSdsState(plan);

  const result = await reconcileApplicationGatewayRuntimeAck(pool, app.id, {
    xdsState,
    sdsState,
    correlationId: "gateway-ack-001",
  });

  assert.equal(result.statusCode, 202);
  assert.equal(result.body.gateway_runtime_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(result.body.gateway_runtime_ack.xds.acknowledged, true);
  assert.equal(result.body.gateway_runtime_ack.sds.acknowledged, true);
  assert.equal(result.body.gateway_runtime_ack.runtime_verified, false);
  assert.equal(pool.app.status, GATEWAY_DEPLOYMENT_STATUS.PLANNED);
  assert.notEqual(pool.app.status, "ACTIVE");
  assert.equal(pool.generation.status, GATEWAY_DEPLOYMENT_STATUS.PLANNED);
  assert.equal(pool.generation.desired_state.xds.acknowledged, true);
  assert.equal(pool.generation.desired_state.sds.acknowledged, true);
  assert.equal(pool.generation.desired_state.gateway_runtime_delivery.xds.acknowledged, true);
  assert.equal(pool.generation.desired_state.gateway_runtime_delivery.sds.acknowledged, true);
  assert.equal(pool.events.at(-1).event_type, "gateway_runtime_ack");
  assert.equal(pool.events.at(-1).status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(pool.audits.at(-1).action, "application.gateway_runtime_ack_reconciled");
  assert.doesNotMatch(JSON.stringify([pool.generation, pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("gateway removal ACK reconciliation persists removal evidence without activating the app", async () => {
  const pool = createGatewayPlanPool({
    applications: [
      { ...app, domain: "dns.hexmon.internal", current_generation: 4, status: "DELETED" },
      {
        ...app,
        id: "33333333-3333-4333-8333-333333333333",
        domain: "grafana.hexmon.internal",
        backend_identity: "192.168.1.102",
        backend_url: "http://192.168.1.102:3000/",
        backend_scheme: "http",
        backend_host: "192.168.1.102",
        backend_port: 3000,
        backend_transport_mode: "HTTP_LEGACY",
        current_generation: 5,
        status: "ACTIVE",
      },
    ],
    app: { ...app, domain: "dns.hexmon.internal", current_generation: 4, status: "DELETED" },
  });
  await planApplicationGatewayRemoval(pool, pool.app.id, { correlationId: "gateway-removal-plan-ack-001" });
  await deliverApplicationGatewayRemoval(pool, pool.app.id, {
    correlationId: "gateway-removal-delivery-ack-001",
    runtimeClient: createRuntimeClient(),
  });
  const runtimeState = await createFullyAcknowledgedRemovalRuntimeState(pool.generation.desired_state.gateway_deployment_removal);

  const result = await reconcileApplicationGatewayRemovalAck(pool, pool.app.id, {
    xdsState: runtimeState.xds,
    sdsState: runtimeState.sds,
    correlationId: "gateway-removal-ack-001",
  });

  assert.equal(result.statusCode, 202);
  assert.equal(result.body.gateway_removal_ack.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(result.body.gateway_removal_ack.xds.removed_application_present, false);
  assert.equal(result.body.gateway_removal_ack.sds.removed_secret_present, false);
  assert.equal(pool.app.status, "DELETED");
  assert.notEqual(pool.app.status, "ACTIVE");
  assert.equal(pool.generation.status, GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED);
  assert.equal(pool.generation.desired_state.gateway_removal_delivery.xds.acknowledged, true);
  assert.equal(pool.generation.desired_state.gateway_removal_delivery.sds.acknowledged, true);
  assert.equal(pool.events.at(-1).event_type, "gateway_removal_ack");
  assert.equal(pool.audits.at(-1).action, "application.gateway_removal_ack_reconciled");
  assert.doesNotMatch(JSON.stringify([result, pool.generation, pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

function createGatewayPlanPool({
  app: appOverride = app,
  applications = null,
  certificateRequests = [],
  certificates = [],
  renewalJobs = [],
} = {}) {
  const state = {
    app: { ...appOverride, status: appOverride.status ?? "VALIDATED", updated_at: "2026-08-06T00:00:00.000Z" },
    generation: null,
    generations: new Map(),
    certificateRequests: certificateRequests.map((request) => ({ ...request })),
    certificates: new Map(certificates.map((certificate) => [certificate.id, { ...certificate }])),
    renewalJobs: renewalJobs.map((job) => ({ ...job })),
    idempotency: new Map(),
    outbox: [],
    events: [],
    audits: [],
    probeEvidence: [],
  };
  state.applications = (applications ?? [state.app]).map((application) => ({
    ...application,
    status: application.status ?? "VALIDATED",
    updated_at: application.updated_at ?? "2026-08-06T00:00:00.000Z",
  }));
  if (!state.applications.some((application) => application.id === state.app.id)) {
    state.applications.push(state.app);
  }
  state.app = state.applications.find((application) => application.id === state.app.id);
  for (const application of state.applications) {
    state.generations.set(application.id, {
      desired_state: { registered: true },
      status: application.generation_status ?? application.status ?? "VALIDATED",
    });
  }
  state.generation = state.generations.get(state.app.id);
  const findApplication = (applicationId) => state.applications.find((application) => application.id === applicationId);
  const findCertificateApplication = (requestId) => {
    const request = state.certificateRequests.find((candidate) => candidate.id === requestId);
    if (request?.application_id) {
      return findApplication(request.application_id);
    }
    return state.applications.find((application) => (
      String(requestId).includes("grafana") ? application.domain === "grafana.hexmon.internal" : application.domain === "dns.hexmon.internal"
    )) ?? state.app;
  };
  const generationFor = (applicationId) => {
    if (!state.generations.has(applicationId)) {
      state.generations.set(applicationId, { desired_state: { registered: true }, status: "VALIDATED" });
    }
    return state.generations.get(applicationId);
  };
  return {
    get app() {
      return state.app;
    },
    get generation() {
      return state.generation;
    },
    get events() {
      return state.events;
    },
    get audits() {
      return state.audits;
    },
    get outbox() {
      return state.outbox;
    },
    get applications() {
      return state.applications;
    },
    get certificateRequests() {
      return state.certificateRequests;
    },
    get certificates() {
      return state.certificates;
    },
    get renewalJobs() {
      return state.renewalJobs;
    },
    get generations() {
      return state.generations;
    },
    get probeEvidence() {
      return state.probeEvidence;
    },
    addApplication(application) {
      const row = {
        ...application,
        status: application.status ?? "VALIDATED",
        updated_at: application.updated_at ?? "2026-08-06T00:00:00.000Z",
      };
      state.applications.push(row);
      state.generations.set(row.id, {
        desired_state: { registered: true },
        status: row.generation_status ?? row.status ?? "VALIDATED",
      });
      return row;
    },
    markDnsObserved(applicationId) {
      const application = findApplication(applicationId);
      const generation = generationFor(applicationId);
      application.status = "DNS_OBSERVED";
      generation.status = "DNS_OBSERVED";
      state.events.push({
        application_id: application.id,
        generation: application.current_generation,
        event_type: "hexdns_application_record_observation",
        status: "DNS_OBSERVED",
        evidence: {
          request: {
            fqdn: application.domain,
            record_type: "A",
            values: ["192.168.1.124"],
          },
          result: {
            authoritative: true,
            contains_live_hexdns_evidence: false,
          },
        },
        correlation_id: `dns-observed-${application.id}`,
      });
    },
    async query(sql, params = []) {
      if (sql.startsWith("SELECT * FROM applications WHERE id = $1")) {
        const application = findApplication(params[0]);
        return application ? { rowCount: 1, rows: [application] } : { rowCount: 0, rows: [] };
      }
      if (sql === "SELECT current_generation FROM applications WHERE id = $1") {
        const application = findApplication(params[0]);
        return application
          ? { rowCount: 1, rows: [{ current_generation: application.current_generation }] }
          : { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM certificate_requests cr") && sql.includes("LEFT JOIN applications")) {
        const application = findCertificateApplication(params[0]);
        const generation = generationFor(application.id);
        return {
          rowCount: 1,
          rows: [{
            id: params[0],
            request_status: "REQUESTED",
            application_id: application.id,
            application_generation: application.current_generation,
            application_status: application.status,
            generation_status: generation.status,
          }],
        };
      }
      if (sql.includes("FROM certificate_versions")) {
        const certificate = state.certificates.get(params[0]);
        return certificate ? { rowCount: 1, rows: [certificate] } : { rowCount: 0, rows: [] };
      }
      if (sql.includes("INSERT INTO audit_events")) {
        const match = sql.match(/VALUES \('([^']+)'/);
        state.audits.push({
          action: match?.[1],
          correlation_id: params[0],
          application_id: params[1],
          details: params[2],
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("INSERT INTO outbox_events")) {
        state.outbox.push({ topic: params[0], aggregate_id: params[1], payload: params[2] });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("FROM application_activation_events")) {
        const generation = params[1] === undefined ? null : Number(params[1]);
        const eventType = sql.includes("event_type = 'manual_dns_request'")
          ? "manual_dns_request"
          : "hexdns_application_record_request";
        const rows = state.events
          .filter((event) => event.application_id === params[0])
          .filter((event) => event.event_type === eventType)
          .filter((event) => generation === null || Number(event.generation) === generation)
          .sort((left, right) => Number(right.generation) - Number(left.generation));
        return rows.length > 0 ? { rowCount: 1, rows: [rows[0]] } : { rowCount: 0, rows: [] };
      }
      if (sql.includes("details->'approval_context' AS approval_context")) {
        return { rowCount: 1, rows: [{ approval_context: {
          approved_by: "test-approval-principal",
          approved_at: "2026-08-06T00:00:00.000Z",
          approval_reference: "test-retirement-approval",
        } }] };
      }
      throw new Error(`unexpected gateway plan pool query: ${sql}`);
    },
    async connect() {
      return {
        query: async (sql, params = []) => {
          if (["BEGIN", "COMMIT", "ROLLBACK"].includes(sql)) {
            return { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("SELECT a.*\n     FROM applications a")) {
            const rows = state.applications
              .filter((application) => application.gateway_cluster === params[0])
              .filter((application) => params[1] === undefined || application.id !== params[1])
              .filter((application) => !["DELETED", "DISABLED"].includes(application.status))
              .sort((left, right) => left.domain.localeCompare(right.domain));
            return { rowCount: rows.length, rows };
          }
          if (sql.includes("FROM applications a")) {
            const application = findApplication(params[0]) ?? state.app;
            const generation = generationFor(application.id);
            return { rowCount: 1, rows: [{ ...application, generation: application.current_generation, desired_state: generation.desired_state }] };
          }
          if (sql.startsWith("SELECT * FROM applications WHERE id = $1")) {
            const application = findApplication(params[0]);
            return application ? { rowCount: 1, rows: [application] } : { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("SELECT status, desired_state")) {
            const generation = generationFor(params[0]);
            return { rowCount: 1, rows: [{ status: generation.status, desired_state: generation.desired_state }] };
          }
          if (sql.includes("FROM certificate_versions")) {
            if (sql.includes("WHERE application_id = $1")) {
              const rows = [...state.certificates.values()]
                .filter((certificate) => certificate.application_id === params[0])
                .filter((certificate) => Number(certificate.application_generation) === Number(params[1]))
                .filter((certificate) => ["ISSUED", "DEPLOYED"].includes(certificate.status))
                .filter((certificate) => new Date(certificate.not_after ?? "2999-01-01T00:00:00.000Z") > new Date());
              return { rowCount: rows.length, rows };
            }
            const certificate = state.certificates.get(params[0]);
            return certificate ? { rowCount: 1, rows: [certificate] } : { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("UPDATE certificate_requests") && sql.includes("CANCELLED_APPLICATION_REMOVED")) {
            const rows = state.certificateRequests
              .filter((request) => request.application_id === params[0])
              .filter((request) => ["REQUESTED", "ISSUING", "FAILED"].includes(request.status));
            for (const request of rows) {
              request.status = "CANCELLED_APPLICATION_REMOVED";
              request.failure_code = null;
              request.failure_reason = null;
              request.updated_at = "2026-08-08T00:00:00.000Z";
            }
            return {
              rowCount: rows.length,
              rows: rows.map((request) => ({
                id: request.id,
                application_generation: request.application_generation,
                profile_id: request.profile_id,
                identity_id: request.identity_id,
              })),
            };
          }
          if (sql.startsWith("UPDATE certificate_versions") && sql.includes("RETIRED_AFTER_APPLICATION_REMOVAL")) {
            const rows = [...state.certificates.values()]
              .filter((certificate) => certificate.application_id === params[0])
              .filter((certificate) => ["ISSUED", "DEPLOYED"].includes(certificate.status));
            for (const certificate of rows) {
              certificate.status = "RETIRED_AFTER_APPLICATION_REMOVAL";
            }
            return {
              rowCount: rows.length,
              rows: rows.map((certificate) => ({
                id: certificate.id,
                application_generation: certificate.application_generation,
                profile_id: certificate.profile_id,
                identity_id: certificate.identity_id,
                serial_number: certificate.serial_number,
              })),
            };
          }
          if (sql.startsWith("UPDATE certificate_renewal_jobs") && sql.includes("CANCELLED_APPLICATION_REMOVED")) {
            const rows = state.renewalJobs
              .filter((job) => job.application_id === params[0])
              .filter((job) => ["SCHEDULED", "FAILED_RETRYABLE", "ISSUING"].includes(job.status));
            for (const job of rows) {
              job.status = "CANCELLED_APPLICATION_REMOVED";
            }
            return {
              rowCount: rows.length,
              rows: rows.map((job) => ({ id: job.id, certificate_id: job.certificate_id })),
            };
          }
          if (sql.startsWith("SELECT request_hash, response_body, status_code FROM idempotency_keys")) {
            const row = state.idempotency.get(params[0]);
            return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("UPDATE application_generations")) {
            const generation = generationFor(params[0]);
            if (sql.includes("desired_state =")) {
              generation.desired_state = { ...generation.desired_state, ...params[2] };
              generation.status = preservesCurrentStatus(sql, params, generation.status)
                ? generation.status
                : params[3] ?? generation.status;
            } else if (sql.includes("SET status = 'ACTIVE'")) {
              generation.status = "ACTIVE";
            } else {
              generation.status = preservesCurrentStatus(sql, params, generation.status)
                ? generation.status
                : params[2] ?? generation.status;
            }
            return { rowCount: 1, rows: [] };
          }
          if (sql.includes("UPDATE certificate_versions") && sql.includes("SET status = 'DEPLOYED'")) {
            const certificate = state.certificates.get(params[0]);
            if (!certificate || !["ISSUED", "DEPLOYED"].includes(certificate.status)) {
              return { rowCount: 0, rows: [] };
            }
            certificate.status = "DEPLOYED";
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("UPDATE applications")) {
            const application = findApplication(params[0]) ?? state.app;
            if (sql.includes("secure_transmission_retirement_requested_at") && !sql.includes("status = 'RETIRED'")) {
              application.secure_transmission_retirement_requested_at = "2026-08-06T00:05:00.000Z";
              return { rowCount: 1, rows: [] };
            }
            if (sql.includes("status = 'RETIRED'")) {
              application.status = "RETIRED";
              application.secure_transmission_retired_at = "2026-08-06T00:05:00.000Z";
              return { rowCount: 1, rows: [] };
            }
            if (sql.includes("last_backend_health_status")) {
              application.last_backend_health_at = "2026-08-08T00:00:00.000Z";
              application.last_backend_health_status = params[1];
              application.last_backend_health_summary = params[2];
              return { rowCount: 1, rows: [] };
            }
            if (sql.includes("status = 'ACTIVE'")) {
              application.status = "ACTIVE";
              application.last_probe_at = "2026-08-08T00:00:00.000Z";
              application.last_probe_status = "PASS";
              application.last_probe_summary = params[1];
              return { rowCount: 1, rows: [] };
            }
            if (sql.includes("last_probe_status = 'FAIL'")) {
              application.last_probe_at = "2026-08-08T00:00:00.000Z";
              application.last_probe_status = "FAIL";
              application.last_probe_summary = params[1];
              return { rowCount: 1, rows: [] };
            }
            application.status = preservesCurrentStatus(sql, params, application.status)
              ? application.status
              : params[1];
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO probe_evidence")) {
            state.probeEvidence.push({
              application_id: params[0],
              generation: params[1],
              probe_id: params[2],
              correlation_id: params[3],
              request_digest: params[4],
              observed_at: params[5],
              decision: params[6],
              evidence: params[7],
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO application_activation_events")) {
            const [, eventType = "unknown"] = sql.match(/'([^']+)'/) ?? [];
            state.events.push({
              application_id: params[0],
              generation: params[1],
              status: params[2],
              evidence: params[3],
              correlation_id: params[4],
              event_type: eventType,
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("SELECT 1 FROM application_activation_events") && sql.includes("removal_change_id")) {
            return { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("INSERT INTO secure_transmission_application_tombstones")) {
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO audit_events")) {
            const [, action = "unknown"] = sql.match(/VALUES \('([^']+)'/) ?? [];
            if (sql.includes("VALUES ($1, $2, $3, $4, $5)")) {
              state.audits.push({
                action: params[0], actor: params[1], correlation_id: params[2], application_id: params[3], details: params[4],
              });
              return { rowCount: 1, rows: [] };
            }
            state.audits.push({
              action,
              actor: params[0],
              correlation_id: params[1],
              application_id: params[2],
              details: params[3],
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO outbox_events")) {
            state.outbox.push({
              topic: sql.match(/VALUES \('([^']+)'/)?.[1] ?? params[0],
              aggregate_id: params[0],
              payload: params[1],
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.includes("FROM certificate_requests cr")) {
            return { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("INSERT INTO idempotency_keys")) {
            state.idempotency.set(params[0], {
              request_hash: params[1],
              response_body: params[2],
              status_code: Number(sql.match(/,\s*(\d+)\)/)?.[1] ?? 200),
            });
            return { rowCount: 1, rows: [] };
          }
          throw new Error(`unexpected gateway plan query: ${sql}`);
        },
        release: () => {},
      };
    },
  };
}

function preservesCurrentStatus(sql, params, status) {
  if (!String(sql).includes("status = CASE") || !String(sql).includes("ANY")) {
    return false;
  }
  return params.some((param) => Array.isArray(param) && param.includes(status));
}

function trustedManualDnsObserver(observation = {}) {
  return async (context) => ({
    ok: true,
    observation: {
      fqdn: context.fqdn,
      record_type: context.record_type,
      values: context.expected_values,
      authoritative: true,
      source: "fixture_authoritative_resolver",
      resolver_id: "gateway-plan-fixture",
      observed_at: "2026-08-08T00:00:00.000Z",
      evidence_digest: "b".repeat(64),
      ...observation,
    },
  });
}

function createApplicationRecordsClient({ release = false, requestError = null } = {}) {
  const requests = [];
  const client = {
    enabled: true,
    requests,
    releases: [],
    async GetCapabilities() {
      return {
        product: "HexDNS",
        contractVersion: "v1",
        operations: [
          "GetCapabilities",
          "RequestApplicationRecord",
          ...(release ? ["ReleaseApplicationRecord"] : []),
          "GetApplicationRecordChange",
          "GetApplicationRecordDesiredState",
          "GetApplicationRecordObservedState",
          "GetAuthoritativeVerification",
        ],
        applicationRecord: {
          completeRRSetRequired: true,
          approvedGatewayVIPRequired: true,
          broadZoneAdministration: false,
        },
      };
    },
    async RequestApplicationRecord(request) {
      requests.push(request);
      if (requestError) {
        throw requestError;
      }
      return {
        requestId: "hexdns-app-record-request-001",
        changeId: "hexdns-change-001",
        deliveryStatus: "accepted",
        agentStatus: "pending",
        appliedStatus: "pending",
        authoritativeVerification: "pending",
        convergenceState: "pending",
        containsLiveHexDnsEvidence: false,
      };
    },
  };
  if (release) {
    client.RequestApplicationRecordRemoval = async (request) => {
      client.releases.push(request);
      return {
        requestId: "hexdns-app-record-removal-001",
        changeId: "hexdns-removal-change-001",
        raw: { sourceGeneration: 9 },
      };
    };
    client.GetApplicationRecordTombstone = async (changeId) => ({
      ...client.releases.at(-1),
      changeId,
      status: "authoritatively_removed",
      removed: true,
      sourceGeneration: 10,
      observedAt: "2026-08-06T00:05:00.000Z",
      evidenceReference: "zone_observed_state:test",
    });
  }
  return client;
}

function disabledBackendHealthClient() {
  return {
    enabled: false,
  };
}

function passingBackendHealthClient() {
  const calls = [];
  return {
    enabled: true,
    calls,
    async check(application) {
      calls.push(application.id);
      return {
        ok: true,
        status_code: 200,
        duration_ms: 5,
        endpoint: application.backend_url,
        response_bytes: 64,
        retryable: false,
        error_code: null,
      };
    },
  };
}

function failingBackendHealthClient() {
  const calls = [];
  return {
    enabled: true,
    calls,
    async check(application) {
      calls.push(application.id);
      return {
        ok: false,
        status_code: null,
        duration_ms: 3000,
        endpoint: application.backend_url,
        response_bytes: 0,
        retryable: true,
        error_code: "backend_health_timeout",
      };
    },
  };
}

function createFullyAcknowledgedXdsState(plan) {
  const state = createXdsState();
  applyGatewayDeploymentPlanToXdsState(state, plan);
  const node = { id: "gateway-a" };
  const snapshotProvider = () => buildGatewaySnapshot({
    version: state.snapshot_version,
    applications: state.applications,
  });
  for (const kind of ["listeners", "routes", "clusters", "endpoints"]) {
    const served = processDiscoveryRequest({ kind, body: { node }, state, snapshotProvider });
    assert.equal(served.statusCode, 200);
    const ack = processDiscoveryRequest({
      kind,
      body: {
        node,
        version_info: served.body.version_info,
        response_nonce: served.body.nonce,
      },
      state,
      snapshotProvider,
    });
    assert.equal(ack.statusCode, 200);
  }
  return state;
}

async function createFullyAcknowledgedSdsState(plan) {
  const state = createSdsState();
  applyGatewayDeploymentPlanToSdsState(state, plan);
  const served = await processSecretDiscoveryRequest({
    body: { node: { id: "gateway-a" } },
    state,
    secretProvider: async (secretName) => ({
      version_info: state.current_secrets[secretName].version,
      resources: [{ type_url: "synthetic", value: Buffer.from("tenant-filename-reference-only") }],
      type_url: "synthetic",
      nonce: `${state.current_secrets[secretName].version}:${secretName}`,
    }),
  });
  assert.equal(served.statusCode, 200);
  const ack = await processSecretDiscoveryRequest({
    body: {
      node: { id: "gateway-a" },
      version_info: served.body.version_info,
      response_nonce: served.body.nonce,
    },
    state,
  });
  assert.equal(ack.statusCode, 200);
  return state;
}

async function createFullyAcknowledgedRemovalRuntimeState(plan) {
  const xds = createXdsState();
  applyGatewayRemovalPlanToXdsState(xds, plan);
  const node = { id: "gateway-a" };
  const snapshotProvider = () => buildGatewaySnapshot({
    version: xds.snapshot_version,
    applications: xds.applications,
  });
  for (const kind of ["listeners", "routes", "clusters", "endpoints"]) {
    const served = processDiscoveryRequest({ kind, body: { node }, state: xds, snapshotProvider });
    assert.equal(served.statusCode, 200);
    const ack = processDiscoveryRequest({
      kind,
      body: {
        node,
        version_info: served.body.version_info,
        response_nonce: served.body.nonce,
      },
      state: xds,
      snapshotProvider,
    });
    assert.equal(ack.statusCode, 200);
  }
  const sds = createSdsState();
  applyGatewayRemovalPlanToSdsState(sds, plan);
  return { xds, sds };
}

function createPendingRuntimeState(plan) {
  const xds = createXdsState();
  const sds = createSdsState();
  if (plan.operation === "remove") {
    applyGatewayRemovalPlanToXdsState(xds, plan);
    applyGatewayRemovalPlanToSdsState(sds, plan);
    return { xds, sds };
  }
  applyGatewayDeploymentPlanToXdsState(xds, plan);
  applyGatewayDeploymentPlanToSdsState(sds, plan);
  return { xds, sds };
}

function createOnceContext() {
  const seen = new Set();
  const effects = [];
  return {
    effects,
    async runSideEffectOnce(effectKey, callback) {
      if (seen.has(effectKey)) {
        return { ok: true, skipped: true, effectKey };
      }
      effects.push(effectKey);
      const value = await callback({ idempotencyKey: effectKey });
      seen.add(effectKey);
      return { ok: true, skipped: false, effectKey, value };
    },
  };
}

async function runApplicationOnboarding(handlers, context, pool, application, { eventId, requestId, correlationId }) {
  await handlers["application.registered"]({
    id: eventId,
    aggregate_id: application.id,
    payload: {
      application_id: application.id,
      generation: application.current_generation,
      correlation_id: correlationId,
    },
  }, context);
  pool.markDnsObserved(application.id);
  await handlers["certificate.requested"]({
    id: `${eventId}-certificate`,
    aggregate_id: requestId,
    payload: {
      certificate_request_id: requestId,
      application_id: application.id,
      generation: application.current_generation,
      correlation_id: correlationId,
    },
  }, context);
  const ackEvent = pool.outbox.find((event) => (
    event.topic === "certificate.renewal.gateway_ack_reconcile_requested" &&
    event.payload?.application_id === application.id
  ));
  assert.ok(ackEvent);
  await handlers["certificate.renewal.gateway_ack_reconcile_requested"](ackEvent, context);
}

function createPersistingIssuer(pool) {
  return {
    calls: [],
    async issueRequest(_pool, requestId) {
      this.calls.push(requestId);
      const applicationId = requestId.includes("grafana")
        ? "55555555-5555-4555-8555-555555555555"
        : "44444444-4444-4444-8444-444444444444";
      const application = pool.applications.find((candidate) => candidate.id === applicationId);
      const certificate = {
        id: `certificate-${application.domain.replaceAll(".", "-")}`,
        request_id: requestId,
        status: "ISSUED",
        application_id: application.id,
        application_generation: application.current_generation,
        profile_id: "gateway-server",
        identity_type: "dns",
        identity_id: application.domain,
        subject: application.domain,
        sans: [application.domain],
        serial_number: application.domain === "dns.hexmon.internal" ? "hex-dns-serial-001" : "grafana-serial-001",
        fingerprint: `${application.domain.replaceAll(".", "-")}-fingerprint`,
        not_after: "2027-08-08T00:00:00.000Z",
        issued_at: "2026-08-08T00:00:00.000Z",
        correlation_id: `cert-initial:${application.id}`,
        certificate_pem_path: `/var/lib/hexshield/pki/${application.domain}/gateway-server.crt`,
        key_reference: `file:/var/lib/hexshield/pki/${application.domain}/gateway-server.key`,
        trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
      };
      pool.certificates.set(certificate.id, certificate);
      return { ok: true, certificate };
    },
  };
}

function createCertificateSdsClient() {
  const secrets = {};
  return {
    enabled: true,
    calls: [],
    async rotateRenewedCertificate(certificate, options = {}) {
      const version = `gateway-a-sds-cert-${certificate.id}`;
      this.calls.push({ certificate_id: certificate.id, gateway_secret_name: options.gatewaySecretName, version });
      secrets[options.gatewaySecretName] = { last_ack_version: version };
      return { statusCode: 202, body: { version } };
    },
    async getSdsState() {
      return { statusCode: 200, body: { secrets } };
    },
  };
}

function createActivatingProbeClient(pool) {
  return {
    enabled: true,
    calls: [],
    async runApplicationProbe(target) {
      this.calls.push(target);
      const application = pool.applications.find((candidate) => candidate.id === target.applicationId);
      const generation = pool.generations.get(application.id);
      const ack = generation.desired_state.gateway_runtime_ack;
      const response = await recordApplicationProbeResult(pool, application.id, {
        result: "PASS",
        application_domain: application.domain,
        generation: application.current_generation,
        status_code: 200,
        correlation_id: target.correlationId,
        backend_service: application.backend_url,
        gateway_certificate: {
          serial_number: ack.certificate_serial_number,
          subject_alt_name: application.domain,
          fingerprint256: "a".repeat(64),
          valid_to: "2027-08-08T00:00:00.000Z",
        },
        xds: {
          version: ack.xds.expected_snapshot_version,
          listener_ack_version: ack.xds.expected_snapshot_version,
          route_ack_version: ack.xds.expected_snapshot_version,
          cluster_ack_version: ack.xds.expected_snapshot_version,
          endpoint_ack_version: ack.xds.expected_snapshot_version,
        },
        sds: {
          gateway_secret_version: ack.sds.expected_gateway_secret_version,
          trust_bundle_version: "trust-bundle-v1",
        },
        checks: {
          tls_ok: true,
          certificate_chain_ok: true,
          certificate_san_ok: true,
          certificate_not_expired: true,
          exact_sni_authority_ok: true,
          xds_generation_ok: true,
          sds_secret_version_ok: true,
        },
      }, {
        probe_id: `probe-${application.id}`,
        correlation_id: target.correlationId,
        request_digest: "c".repeat(64),
        observed_at: "2026-08-08T00:00:00.000Z",
      });
      assert.equal(response.statusCode, 202);
      return { statusCode: 202, body: { ok: true, activation_status: response.body.activation.status } };
    },
  };
}

function registrationEvent() {
  return {
    id: "event-1",
    aggregate_id: app.id,
    payload: {
      application_id: app.id,
      generation: 3,
      correlation_id: "registration-correlation-001",
    },
  };
}

function setGatewayTargetEnv({ cluster = "gateway-a", recordType, target, ttl }) {
  const clusterKey = String(cluster).toUpperCase().replaceAll("-", "_");
  const keys = [
    `HEXSHIELD_GATEWAY_DNS_TARGET_${clusterKey}_RECORD_TYPE`,
    `HEXSHIELD_GATEWAY_DNS_TARGET_${clusterKey}_TARGET`,
    `HEXSHIELD_GATEWAY_DNS_TARGET_${clusterKey}_TTL`,
  ];
  const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  process.env[`HEXSHIELD_GATEWAY_DNS_TARGET_${clusterKey}_RECORD_TYPE`] = recordType;
  process.env[`HEXSHIELD_GATEWAY_DNS_TARGET_${clusterKey}_TARGET`] = target;
  process.env[`HEXSHIELD_GATEWAY_DNS_TARGET_${clusterKey}_TTL`] = ttl;
  return () => {
    for (const key of keys) {
      if (previous[key] === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = previous[key];
      }
    }
  };
}

function createRuntimeClient({ failFirst = false, ackPendingFirst = false } = {}) {
  const calls = [];
  const stateCalls = [];
  return {
    enabled: true,
    calls,
    stateCalls,
    async applyGatewayDeployment(plan) {
      calls.push(plan);
      if (failFirst && calls.length === 1) {
        return {
          xds: { statusCode: 503, body: {} },
          sds: { statusCode: 202, body: { secret_name: plan.sds.gateway_secret_name, gateway_secret_version: plan.sds.gateway_secret_version } },
        };
      }
      return {
        xds: { statusCode: 202, body: { version: plan.xds.snapshot_version } },
        sds: { statusCode: 202, body: { secret_name: plan.sds.gateway_secret_name, gateway_secret_version: plan.sds.gateway_secret_version } },
      };
    },
    async getGatewayRuntimeState() {
      const plan = calls.at(-1);
      stateCalls.push(plan);
      if (ackPendingFirst && stateCalls.length === 1) {
        return createPendingRuntimeState(plan);
      }
      if (plan.operation === "remove") {
        return createFullyAcknowledgedRemovalRuntimeState(plan);
      }
      return {
        xds: createFullyAcknowledgedXdsState(plan),
        sds: await createFullyAcknowledgedSdsState(plan),
      };
    },
  };
}
