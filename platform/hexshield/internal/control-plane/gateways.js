export async function listGatewayInventory(pool, { includeApplications = true } = {}) {
  const [applicationsResult, nodeResult, resourceResult] = await Promise.all([
    pool.query(includeApplications
      ? `SELECT id, domain, environment, site, gateway_cluster, status,
                current_generation, backend_transport_mode,
                last_probe_status, last_backend_health_status
           FROM applications
          ORDER BY gateway_cluster, domain`
      : `SELECT gateway_cluster,
                count(*)::int AS application_count,
                count(*) FILTER (WHERE status = 'ACTIVE')::int AS active_application_count,
                count(*) FILTER (WHERE last_backend_health_status = 'FAIL')::int AS unhealthy_backend_count,
                count(*) FILTER (WHERE last_probe_status = 'FAIL')::int AS failed_probe_count
           FROM applications
          GROUP BY gateway_cluster
          ORDER BY gateway_cluster`),
    pool.query(
      `SELECT plane, node_id, current_generation, desired_version,
              state_document, updated_at
         FROM xds_sds_node_state
        ORDER BY plane, node_id`,
    ),
    pool.query(
      `SELECT plane, node_id, resource_name, desired_generation,
              desired_version, delivered_version, ack_version,
              nack_version, nack_code, last_known_good_version, updated_at
         FROM xds_sds_resource_state
        ORDER BY plane, node_id, resource_name`,
    ),
  ]);

  const gateways = new Map();
  if (includeApplications) {
    for (const app of applicationsResult.rows ?? []) {
      const key = normalizeGatewayCluster(app.gateway_cluster);
      const gateway = ensureGateway(gateways, key);
      gateway.applications.push({
        id: app.id,
        domain: app.domain,
        environment: app.environment,
        site: app.site,
        status: app.status,
        current_generation: Number(app.current_generation ?? 0),
        backend_transport_mode: app.backend_transport_mode ?? null,
        last_probe_status: app.last_probe_status ?? null,
        last_backend_health_status: app.last_backend_health_status ?? null,
      });
    }
  } else {
    for (const summary of applicationsResult.rows ?? []) {
      const gateway = ensureGateway(gateways, normalizeGatewayCluster(summary.gateway_cluster));
      gateway.application_summary = {
        application_count: Number(summary.application_count ?? 0),
        active_application_count: Number(summary.active_application_count ?? 0),
        unhealthy_backend_count: Number(summary.unhealthy_backend_count ?? 0),
        failed_probe_count: Number(summary.failed_probe_count ?? 0),
      };
    }
  }

  const nodeByPlaneAndId = new Map();
  const runtimeResourcesByPlaneAndId = new Map();
  for (const node of nodeResult.rows ?? []) {
    const key = `${node.plane}:${node.node_id}`;
    nodeByPlaneAndId.set(key, node);
    runtimeResourcesByPlaneAndId.set(key, normalizeStateDocument(node.state_document).resources ?? {});
    const gateway = ensureGateway(gateways, normalizeGatewayCluster(node.node_id));
    gateway[node.plane] = summarizePlaneNode(node);
  }

  const resourcesByPlaneAndId = new Map();
  for (const resource of resourceResult.rows ?? []) {
    const key = `${resource.plane}:${resource.node_id}`;
    const resources = resourcesByPlaneAndId.get(key) ?? [];
    resources.push(resource);
    resourcesByPlaneAndId.set(key, resources);
  }

  for (const [key, node] of nodeByPlaneAndId.entries()) {
    const gateway = ensureGateway(gateways, normalizeGatewayCluster(node.node_id));
    gateway[node.plane] = {
      ...gateway[node.plane],
      resources: summarizeResources(resourcesByPlaneAndId.get(key) ?? [], {
        plane: node.plane,
        runtimeResources: runtimeResourcesByPlaneAndId.get(key) ?? {},
      }),
    };
  }

  return {
    gateways: [...gateways.values()]
      .map(finalizeGateway)
      .sort((left, right) => left.gateway_cluster.localeCompare(right.gateway_cluster)),
  };
}

function ensureGateway(gateways, gatewayCluster) {
  const key = normalizeGatewayCluster(gatewayCluster);
  if (!gateways.has(key)) {
    gateways.set(key, {
      gateway_cluster: key,
      applications: [],
      xds: null,
      sds: null,
    });
  }
  return gateways.get(key);
}

function finalizeGateway(gateway) {
  const applications = gateway.applications.sort((left, right) => left.domain.localeCompare(right.domain));
  const activeApplications = gateway.application_summary?.active_application_count ?? applications.filter((app) => app.status === "ACTIVE").length;
  const unhealthyBackends = gateway.application_summary?.unhealthy_backend_count ?? applications.filter((app) => app.last_backend_health_status === "FAIL").length;
  const failedProbes = gateway.application_summary?.failed_probe_count ?? applications.filter((app) => app.last_probe_status === "FAIL").length;
  const applicationCount = gateway.application_summary?.application_count ?? applications.length;
  const status = gatewayStatus({ ...gateway, applications, unhealthyBackends, failedProbes });
  return {
    gateway_cluster: gateway.gateway_cluster,
    status,
    application_count: applicationCount,
    active_application_count: activeApplications,
    unhealthy_backend_count: unhealthyBackends,
    failed_probe_count: failedProbes,
    xds: gateway.xds ?? missingPlane("xds"),
    sds: gateway.sds ?? missingPlane("sds"),
    applications,
    next_safe_action: gatewayNextSafeAction(status),
  };
}

function summarizePlaneNode(node) {
  const state = normalizeStateDocument(node.state_document);
  return {
    node_id: node.node_id,
    connected: true,
    current_generation: Number(node.current_generation ?? 0),
    desired_version: safeText(node.desired_version),
    updated_at: node.updated_at ?? null,
    application_count: Array.isArray(state.applications) ? state.applications.length : null,
    resource_count: objectSize(state.resources),
    processed_request_count: Array.isArray(state.processed_request_ids) ? state.processed_request_ids.length : null,
    last_known_good_count: objectSize(state.last_known_good),
    resources: [],
  };
}

function summarizeResources(resources, { plane = null, runtimeResources = {} } = {}) {
  return resources.map((resource) => {
    const desiredVersion = safeText(resource.desired_version);
    const ackVersion = safeText(resource.ack_version);
    const accepted = acceptedResourceVersion({
      plane,
      resourceName: resource.resource_name,
      desiredVersion,
      ackVersion,
      runtimeResources,
    });
    const nackVersion = safeText(resource.nack_version);
    return {
      name: safeText(resource.resource_name),
      desired_generation: Number(resource.desired_generation ?? 0),
      desired_version: desiredVersion,
      delivered_version: safeText(resource.delivered_version),
      ack_version: ackVersion ?? accepted.version,
      ack_source: accepted.source,
      nack_version: nackVersion,
      nack_code: safeText(resource.nack_code),
      last_known_good_version: safeText(resource.last_known_good_version),
      updated_at: resource.updated_at ?? null,
      status: nackVersion ? "NACKED" : accepted.version === desiredVersion ? "ACKED" : "ACK_PENDING",
    };
  });
}

function acceptedResourceVersion({ plane, resourceName, desiredVersion, ackVersion, runtimeResources }) {
  if (ackVersion) {
    return { version: ackVersion, source: "ACK" };
  }
  if (plane !== "xds" || !desiredVersion) {
    return { version: null, source: null };
  }
  const runtime = runtimeResources?.[resourceName] ?? null;
  if (
    runtime?.last_served_version === desiredVersion &&
    !runtime.last_nack_version &&
    Number(runtime.authenticated_requests ?? 0) > 0
  ) {
    return { version: runtime.last_served_version, source: "AUTHENTICATED_REST_SERVED" };
  }
  return { version: null, source: null };
}

function gatewayStatus(gateway) {
  if (!gateway.xds?.connected || !gateway.sds?.connected) {
    return "CONTROL_PLANE_PENDING";
  }
  if (hasNackedResource(gateway.xds) || hasNackedResource(gateway.sds)) {
    return "GATEWAY_NACKED";
  }
  if (hasPendingResource(gateway.xds) || hasPendingResource(gateway.sds)) {
    return "GATEWAY_ACK_PENDING";
  }
  if (gateway.unhealthyBackends > 0 || gateway.failedProbes > 0) {
    return "APPLICATION_HEALTH_DEGRADED";
  }
  return (gateway.application_summary?.application_count ?? gateway.applications.length) > 0 ? "READY" : "CONNECTED_IDLE";
}

function hasNackedResource(plane) {
  return (plane.resources ?? []).some((resource) => resource.status === "NACKED");
}

function hasPendingResource(plane) {
  return (plane.resources ?? []).some((resource) => resource.status === "ACK_PENDING");
}

function gatewayNextSafeAction(status) {
  const actions = {
    READY: "Gateway is serving acknowledged application state.",
    CONNECTED_IDLE: "Register an application or reconcile an existing application.",
    CONTROL_PLANE_PENDING: "Start xDS and SDS, then reconcile application gateway state.",
    GATEWAY_NACKED: "Inspect xDS/SDS NACK details and retry after fixing the rejected runtime resource.",
    GATEWAY_ACK_PENDING: "Wait for Envoy xDS/SDS ACK or run the independent probe after ACK appears.",
    APPLICATION_HEALTH_DEGRADED: "Inspect failing backend health or probe evidence before declaring the app active.",
  };
  return actions[status] ?? "Inspect gateway state.";
}

function missingPlane(plane) {
  return {
    node_id: null,
    connected: false,
    current_generation: 0,
    desired_version: null,
    updated_at: null,
    application_count: null,
    resource_count: 0,
    processed_request_count: null,
    last_known_good_count: 0,
    resources: [],
    plane,
  };
}

function normalizeGatewayCluster(value) {
  const text = String(value ?? "").trim().toLowerCase();
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(text) ? text : "unknown-gateway";
}

function normalizeStateDocument(value) {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value;
  }
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }
  return {};
}

function objectSize(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? Object.keys(value).length : 0;
}

function safeText(value) {
  const text = String(value ?? "").trim();
  if (!text || /authorization|bearer|password|private[_ -]?key|secret|token/i.test(text)) {
    return null;
  }
  return /^[A-Za-z0-9._:/@ -]{1,240}$/.test(text) ? text : null;
}
