import { createHash } from "node:crypto";
import https from "node:https";
import { readFileSync } from "node:fs";
import { buildGatewaySnapshot } from "../../services/xds/server.js";
import { SDS_TRUST_BUNDLE_SECRET_NAME } from "../../services/sds/server.js";
import { APPLICATION_DNS_STATUS, buildManualDnsRequest } from "./application-dns.js";

export const GATEWAY_DEPLOYMENT_STATUS = Object.freeze({
  PLANNED: "GATEWAY_DEPLOYMENT_PLANNED",
  DELIVERED: "GATEWAY_DEPLOYMENT_DELIVERED",
  ACK_PENDING: "GATEWAY_RUNTIME_ACK_PENDING",
  ACKNOWLEDGED: "GATEWAY_RUNTIME_ACKNOWLEDGED",
  REMOVAL_PLANNED: "GATEWAY_REMOVAL_PLANNED",
  REMOVAL_DELIVERED: "GATEWAY_REMOVAL_DELIVERED",
});

const DNS_LIFECYCLE_STATUSES = [
  APPLICATION_DNS_STATUS.DNS_MANUAL_ACTION_REQUIRED,
  APPLICATION_DNS_STATUS.WAITING_HEXDNS_APPROVAL,
  APPLICATION_DNS_STATUS.WAITING_HEXDNS_AGENT,
  APPLICATION_DNS_STATUS.WAITING_AUTHORITATIVE_VERIFICATION,
  APPLICATION_DNS_STATUS.DNS_OBSERVED,
  "ACTIVE",
];

export function buildGatewayDeploymentPlan(app, { snapshotBuilder = buildGatewaySnapshot, gatewayApplications = null } = {}) {
  const dns = buildManualDnsRequest(app);
  if (!dns.ok) {
    throw Object.assign(new Error(dns.error), {
      code: "gateway_dns_target_not_approved",
      statusCode: dns.statusCode ?? 422,
      retryable: false,
    });
  }
  const backendUrl = new URL(app.backend_url);
  const backendProtocol = app.backend_scheme ?? backendUrl.protocol.slice(0, -1);
  const backendPort = Number(app.backend_port ?? (backendUrl.port || (backendProtocol === "http" ? 80 : 443)));
  const backendTransportMode = app.backend_transport_mode ?? (backendProtocol === "http" ? "HTTP_LEGACY" : "MTLS");
  const backendHost = app.backend_host ?? backendUrl.hostname.toLowerCase();
  const snapshotVersion = gatewaySnapshotVersion(app);
  const authoritativeApplicationList = Array.isArray(gatewayApplications);
  const applications = normalizeGatewayApplications(app, gatewayApplications);
  const snapshot = snapshotBuilder({
    version: snapshotVersion,
    applications: applications.map(snapshotApplicationFromApp),
  });
  const gatewaySecretName = `${app.domain}/gateway-server`;
  const gatewaySecretVersion = gatewaySdsSecretVersion(app);
  const plannedApplications = authoritativeApplicationList ? applications.map((application) => ({
    domain: application.domain,
    gatewaySecretName: `${application.domain}/gateway-server`,
    backend: backendPlanFromApplication(application),
    sds: {
      gateway_secret_name: `${application.domain}/gateway-server`,
      gateway_secret_version: gatewaySdsSecretVersion(application),
    },
  })) : null;
  return {
    status: GATEWAY_DEPLOYMENT_STATUS.PLANNED,
    application_id: app.id,
    application_domain: app.domain,
    generation: app.current_generation,
    environment: app.environment,
    site: app.site,
    gateway_cluster: app.gateway_cluster,
    backend: {
      identity: app.backend_identity,
      tls_sni: backendUrl.hostname,
      host: backendHost,
      port: backendPort,
      protocol: backendProtocol,
      transport_mode: backendTransportMode,
      cluster_name: backendClusterName(app.domain),
    },
    ...(plannedApplications ? { applications: plannedApplications } : {}),
    dns: {
      record_type: dns.request.record_type,
      target: dns.request.target,
      ttl: dns.request.ttl,
    },
    xds: {
      snapshot_version: snapshot.version,
      listener_sni: app.domain,
      route_authority: app.domain,
      resource_counts: {
        listeners: snapshot.listeners.length,
        routes: snapshot.routes.length,
        clusters: snapshot.clusters.length,
        endpoints: snapshot.endpoints.length,
      },
      application_count: snapshot.clusters.length,
      acknowledged: false,
    },
    sds: {
      gateway_secret_name: gatewaySecretName,
      trust_bundle_secret_name: SDS_TRUST_BUNDLE_SECRET_NAME,
      gateway_secret_version: gatewaySecretVersion,
      acknowledged: false,
    },
    runtime_verified: false,
  };
}

function normalizeGatewayApplications(primaryApp, gatewayApplications) {
  const applications = Array.isArray(gatewayApplications) && gatewayApplications.length > 0
    ? gatewayApplications
    : [primaryApp];
  const byDomain = new Map();
  for (const application of applications) {
    if (application?.domain) {
      byDomain.set(String(application.domain).toLowerCase(), application);
    }
  }
  byDomain.set(String(primaryApp.domain).toLowerCase(), primaryApp);
  return [...byDomain.values()].sort((left, right) => String(left.domain).localeCompare(String(right.domain)));
}

function snapshotApplicationFromApp(application) {
  return {
    domain: application.domain,
    gatewaySecretName: `${application.domain}/gateway-server`,
    backend: backendPlanFromApplication(application),
  };
}

function backendPlanFromApplication(application) {
  const backendUrl = new URL(application.backend_url);
  const protocol = application.backend_scheme ?? backendUrl.protocol.slice(0, -1);
  return {
    clusterName: backendClusterName(application.domain),
    host: application.backend_host ?? backendUrl.hostname.toLowerCase(),
    port: Number(application.backend_port ?? (backendUrl.port || (protocol === "http" ? 80 : 443))),
    protocol,
    transportMode: application.backend_transport_mode ?? (protocol === "http" ? "HTTP_LEGACY" : "MTLS"),
    identity: application.backend_identity,
    tls_sni: backendUrl.hostname,
  };
}

export function buildGatewayRemovalPlan(app, { snapshotBuilder = buildGatewaySnapshot, gatewayApplications = null } = {}) {
  const snapshotVersion = gatewaySnapshotVersion(app, { operation: "remove" });
  const authoritativeApplicationList = Array.isArray(gatewayApplications);
  const applications = authoritativeApplicationList
    ? normalizeRemainingGatewayApplications(app, gatewayApplications)
    : [];
  const snapshot = authoritativeApplicationList
    ? snapshotBuilder({
        version: snapshotVersion,
        applications: applications.map(snapshotApplicationFromApp),
      })
    : null;
  const remainingApplications = authoritativeApplicationList ? applications.map((application) => ({
    domain: application.domain,
    gatewaySecretName: `${application.domain}/gateway-server`,
    backend: backendPlanFromApplication(application),
    sds: {
      gateway_secret_name: `${application.domain}/gateway-server`,
      gateway_secret_version: gatewaySdsSecretVersion(application),
    },
  })) : null;
  return {
    operation: "remove",
    status: GATEWAY_DEPLOYMENT_STATUS.REMOVAL_PLANNED,
    application_id: app.id,
    application_domain: app.domain,
    generation: app.current_generation,
    environment: app.environment,
    site: app.site,
    gateway_cluster: app.gateway_cluster,
    ...(remainingApplications ? { applications: remainingApplications } : {}),
    xds: {
      snapshot_version: snapshotVersion,
      listener_sni: app.domain,
      route_authority: app.domain,
      ...(snapshot ? {
        resource_counts: {
          listeners: snapshot.listeners.length,
          routes: snapshot.routes.length,
          clusters: snapshot.clusters.length,
          endpoints: snapshot.endpoints.length,
        },
        application_count: snapshot.clusters.length,
      } : {}),
      acknowledged: false,
    },
    sds: {
      gateway_secret_name: `${app.domain}/gateway-server`,
      trust_bundle_secret_name: SDS_TRUST_BUNDLE_SECRET_NAME,
      acknowledged: false,
    },
    runtime_verified: false,
  };
}

function normalizeRemainingGatewayApplications(removedApp, gatewayApplications) {
  const removedDomain = String(removedApp.domain ?? "").toLowerCase();
  const byDomain = new Map();
  for (const application of gatewayApplications) {
    const domain = String(application?.domain ?? "").toLowerCase();
    if (domain && domain !== removedDomain) {
      byDomain.set(domain, application);
    }
  }
  return [...byDomain.values()].sort((left, right) => String(left.domain).localeCompare(String(right.domain)));
}

function backendClusterName(domain) {
  return `app_${String(domain).toLowerCase().replaceAll(/[^a-z0-9]+/g, "_").replaceAll(/^_|_$/g, "")}`;
}

function gatewaySnapshotVersion(app, { operation = "app" } = {}) {
  const cluster = versionSegment(app.gateway_cluster || "gateway");
  const domain = versionSegment(app.domain || "application").slice(0, 48);
  const generation = Number(app.current_generation);
  const digest = createHash("sha256")
    .update(`${app.id ?? ""}:${app.domain ?? ""}`)
    .digest("hex")
    .slice(0, 12);
  const suffix = Number.isInteger(generation) && generation > 0 ? generation : 1;
  return `${cluster}-${versionSegment(operation)}-${domain}-${digest}-v${suffix}`;
}

function gatewaySdsSecretVersion(app) {
  const cluster = versionSegment(app.gateway_cluster || "gateway");
  const domain = versionSegment(app.domain || "application").slice(0, 48);
  const generation = Number(app.current_generation);
  const digest = createHash("sha256")
    .update(`${app.id ?? ""}:${app.domain ?? ""}:sds`)
    .digest("hex")
    .slice(0, 12);
  const suffix = Number.isInteger(generation) && generation > 0 ? generation : 1;
  return `${cluster}-sds-${domain}-${digest}-v${suffix}`;
}

function versionSegment(value) {
  const text = String(value ?? "")
    .trim()
    .toLowerCase()
    .replaceAll(/[^a-z0-9]+/g, "-")
    .replaceAll(/^-|-$/g, "");
  return text || "unknown";
}

export async function planApplicationGatewayDeployment(pool, applicationId, { generation = null, actor = "worker", correlationId = null } = {}) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT a.*, g.desired_state
       FROM applications a
       JOIN application_generations g
         ON g.application_id = a.id
        AND g.generation = a.current_generation
       WHERE a.id = $1
       FOR UPDATE`,
      [applicationId],
    );
    const app = result.rows[0];
    if (!app) {
      throw Object.assign(new Error("application generation was not found"), {
        code: "application_generation_not_found",
        retryable: false,
      });
    }
    if (generation !== null && Number(generation) !== Number(app.current_generation)) {
      throw Object.assign(new Error("application generation is stale"), {
        code: "application_generation_stale",
        retryable: false,
      });
    }
    const gatewayApplications = await loadGatewayApplicationsForDeployment(client, app);
    const plan = buildGatewayDeploymentPlan(app, { gatewayApplications });
    const desiredState = {
      gateway_deployment: plan,
      xds: plan.xds,
      sds: plan.sds,
    };
    const effectiveCorrelationId = correlationId ?? `gateway-plan-${app.id}-${app.current_generation}`;
    await client.query(
      `UPDATE application_generations
       SET desired_state = desired_state || $3::jsonb,
           status = CASE
             WHEN status = ANY($5::text[]) THEN status
             ELSE $4
           END
       WHERE application_id = $1 AND generation = $2`,
      [app.id, app.current_generation, desiredState, GATEWAY_DEPLOYMENT_STATUS.PLANNED, DNS_LIFECYCLE_STATUSES],
    );
    await client.query(
      `UPDATE applications
       SET status = CASE
             WHEN status = ANY($3::text[]) THEN status
             ELSE $2
           END,
           updated_at = now()
       WHERE id = $1`,
      [app.id, GATEWAY_DEPLOYMENT_STATUS.PLANNED, DNS_LIFECYCLE_STATUSES],
    );
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'gateway_deployment_plan', $3, $4, $5)`,
      [app.id, app.current_generation, GATEWAY_DEPLOYMENT_STATUS.PLANNED, plan, effectiveCorrelationId],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.gateway_deployment_planned', $1, $2, $3, $4)`,
      [actor, effectiveCorrelationId, app.id, {
        generation: app.current_generation,
        gateway_cluster: app.gateway_cluster,
        xds_snapshot_version: plan.xds.snapshot_version,
        sds_gateway_secret_name: plan.sds.gateway_secret_name,
        runtime_verified: false,
      }],
    );
    await client.query("COMMIT");
    return { statusCode: 202, body: { gateway_deployment: plan } };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function loadGatewayApplicationsForDeployment(client, app) {
  const result = await client.query(
    `SELECT a.*
     FROM applications a
     WHERE a.gateway_cluster = $1
       AND a.status NOT IN ('DELETED', 'DISABLED')
     ORDER BY a.domain ASC`,
    [app.gateway_cluster],
  );
  if (result.rowCount === 0) {
    return [app];
  }
  return result.rows;
}

export async function planApplicationGatewayRemoval(pool, applicationId, {
  generation = null,
  actor = "worker",
  correlationId = null,
  gatewayClusterOverride = null,
} = {}) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT a.*, g.desired_state
       FROM applications a
       JOIN application_generations g
         ON g.application_id = a.id
        AND g.generation = a.current_generation
       WHERE a.id = $1
       FOR UPDATE`,
      [applicationId],
    );
    const app = result.rows[0];
    if (!app) {
      throw Object.assign(new Error("application generation was not found"), {
        code: "application_generation_not_found",
        retryable: false,
      });
    }
    if (generation !== null && Number(generation) !== Number(app.current_generation)) {
      throw Object.assign(new Error("application generation is stale"), {
        code: "application_generation_stale",
        retryable: false,
      });
    }
    const removalApp = gatewayClusterOverride
      ? { ...app, gateway_cluster: normalizeGatewayClusterOverride(gatewayClusterOverride) }
      : app;
    const gatewayApplications = await loadGatewayApplicationsForRemoval(client, removalApp);
    const plan = buildGatewayRemovalPlan(removalApp, { gatewayApplications });
    const desiredState = {
      gateway_deployment_removal: plan,
      xds_removal: plan.xds,
      sds_removal: plan.sds,
    };
    const effectiveCorrelationId = correlationId ?? `gateway-remove-${app.id}-${app.current_generation}`;
    await client.query(
      `UPDATE application_generations
       SET desired_state = desired_state || $3::jsonb,
           status = $4
       WHERE application_id = $1 AND generation = $2`,
      [app.id, app.current_generation, desiredState, GATEWAY_DEPLOYMENT_STATUS.REMOVAL_PLANNED],
    );
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'gateway_deployment_removal', $3, $4, $5)`,
      [app.id, app.current_generation, GATEWAY_DEPLOYMENT_STATUS.REMOVAL_PLANNED, plan, effectiveCorrelationId],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.gateway_deployment_removal_planned', $1, $2, $3, $4)`,
      [actor, effectiveCorrelationId, app.id, {
        generation: app.current_generation,
        gateway_cluster: removalApp.gateway_cluster,
        current_gateway_cluster: app.gateway_cluster,
        relocation_cleanup: removalApp.gateway_cluster !== app.gateway_cluster,
        xds_snapshot_version: plan.xds.snapshot_version,
        sds_gateway_secret_name: plan.sds.gateway_secret_name,
        runtime_verified: false,
      }],
    );
    await client.query("COMMIT");
    return { statusCode: 202, body: { gateway_deployment_removal: plan } };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

function normalizeGatewayClusterOverride(value) {
  const normalized = String(value ?? "").trim().toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(normalized)) {
    throw Object.assign(new Error("previous gateway cluster is invalid"), {
      code: "gateway_cluster_invalid",
      retryable: false,
    });
  }
  return normalized;
}

async function loadGatewayApplicationsForRemoval(client, app) {
  const result = await client.query(
    `SELECT a.*
     FROM applications a
     WHERE a.gateway_cluster = $1
       AND a.id <> $2
       AND a.status NOT IN ('DELETED', 'DISABLED')
     ORDER BY a.domain ASC`,
    [app.gateway_cluster, app.id],
  );
  return result.rows;
}

export async function deliverApplicationGatewayRemoval(
  pool,
  applicationId,
  { generation = null, actor = "worker", correlationId = null, runtimeClient = createGatewayRuntimeClientFromEnv() } = {},
) {
  const plan = await loadApplicationGatewayRemovalPlan(pool, applicationId, { generation });
  const deliveryResult = await runtimeClient.applyGatewayDeployment(plan);
  assertRuntimeDeliveryAccepted(deliveryResult);
  const delivery = {
    status: GATEWAY_DEPLOYMENT_STATUS.REMOVAL_DELIVERED,
    generation: plan.generation,
    xds: {
      status_code: deliveryResult.xds.statusCode,
      snapshot_version: deliveryResult.xds.body?.version ?? plan.xds.snapshot_version,
      acknowledged: false,
      runtime_verified: false,
    },
    sds: {
      status_code: deliveryResult.sds.statusCode,
      gateway_secret_name: deliveryResult.sds.body?.secret_name ?? plan.sds.gateway_secret_name,
      acknowledged: false,
      runtime_verified: false,
    },
    runtime_verified: false,
  };
  const desiredState = {
    gateway_removal_delivery: delivery,
  };
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `UPDATE application_generations
       SET desired_state = desired_state || $3::jsonb,
           status = $4
       WHERE application_id = $1 AND generation = $2`,
      [applicationId, plan.generation, desiredState, GATEWAY_DEPLOYMENT_STATUS.REMOVAL_DELIVERED],
    );
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'gateway_deployment_removal_delivery', $3, $4, $5)`,
      [applicationId, plan.generation, GATEWAY_DEPLOYMENT_STATUS.REMOVAL_DELIVERED, delivery, correlationId ?? `gateway-remove-delivery-${applicationId}-${plan.generation}`],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.gateway_deployment_removal_delivered', $1, $2, $3, $4)`,
      [actor, correlationId ?? `gateway-remove-delivery-${applicationId}-${plan.generation}`, applicationId, {
        generation: plan.generation,
        xds_snapshot_version: delivery.xds.snapshot_version,
        sds_gateway_secret_name: delivery.sds.gateway_secret_name,
        runtime_verified: false,
      }],
    );
    await client.query("COMMIT");
    return { statusCode: 202, body: { gateway_removal_delivery: delivery } };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export async function reconcileApplicationGatewayRemovalAck(
  pool,
  applicationId,
  { generation = null, xdsState = {}, sdsState = {}, actor = "worker", correlationId = null } = {},
) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT a.*, g.generation, g.desired_state
       FROM applications a
       JOIN application_generations g
         ON g.application_id = a.id
       WHERE a.id = $1
         AND g.generation = COALESCE($2::integer, a.current_generation)
       FOR UPDATE`,
      [applicationId, generation],
    );
    const app = result.rows[0];
    const plan = app?.desired_state?.gateway_deployment_removal;
    if (!app || !plan) {
      throw Object.assign(new Error("gateway removal plan was not found"), {
        code: "gateway_removal_plan_not_found",
        retryable: false,
      });
    }
    const ack = buildGatewayRemovalRuntimeAck(plan, { xdsState, sdsState });
    const desiredState = {
      gateway_removal_ack: ack,
      xds_removal: {
        ...(app.desired_state.xds_removal ?? plan.xds),
        acknowledged: ack.xds.acknowledged,
        ack: ack.xds,
      },
      sds_removal: {
        ...(app.desired_state.sds_removal ?? plan.sds),
        acknowledged: ack.sds.acknowledged,
        ack: ack.sds,
      },
    };
    const existingDelivery = app.desired_state.gateway_removal_delivery;
    if (existingDelivery) {
      desiredState.gateway_removal_delivery = {
        ...existingDelivery,
        xds: {
          ...existingDelivery.xds,
          acknowledged: ack.xds.acknowledged,
        },
        sds: {
          ...existingDelivery.sds,
          acknowledged: ack.sds.acknowledged,
        },
        runtime_verified: false,
      };
    }
    const effectiveCorrelationId = correlationId ?? `gateway-removal-ack-${applicationId}-${ack.generation}`;
    await client.query(
      `UPDATE application_generations
       SET desired_state = desired_state || $3::jsonb,
           status = $4
       WHERE application_id = $1 AND generation = $2`,
      [applicationId, ack.generation, desiredState, ack.status],
    );
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'gateway_removal_ack', $3, $4, $5)`,
      [applicationId, ack.generation, ack.status, ack, effectiveCorrelationId],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.gateway_removal_ack_reconciled', $1, $2, $3, $4)`,
      [actor, effectiveCorrelationId, applicationId, {
        generation: ack.generation,
        status: ack.status,
        xds_acknowledged: ack.xds.acknowledged,
        sds_acknowledged: ack.sds.acknowledged,
        runtime_verified: false,
      }],
    );
    await client.query("COMMIT");
    return { statusCode: 202, body: { gateway_removal_ack: ack } };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export async function loadApplicationGatewayRemovalPlan(pool, applicationId, { generation = null } = {}) {
  const client = await pool.connect();
  try {
    const result = await client.query(
      `SELECT a.id, a.current_generation, g.generation, g.desired_state
       FROM applications a
       JOIN application_generations g
         ON g.application_id = a.id
       WHERE a.id = $1
         AND g.generation = COALESCE($2::integer, a.current_generation)`,
      [applicationId, generation],
    );
    const row = result.rows[0];
    const plan = row?.desired_state?.gateway_deployment_removal;
    if (!plan) {
      throw Object.assign(new Error("gateway removal plan was not found"), {
        code: "gateway_removal_plan_not_found",
        retryable: false,
      });
    }
    return plan;
  } finally {
    client.release();
  }
}

export async function loadApplicationGatewayDeploymentPlan(pool, applicationId, { generation = null } = {}) {
  const client = await pool.connect();
  try {
    const result = await client.query(
      `SELECT a.id, a.current_generation, g.generation, g.desired_state
       FROM applications a
       JOIN application_generations g
         ON g.application_id = a.id
       WHERE a.id = $1
         AND g.generation = COALESCE($2::integer, a.current_generation)`,
      [applicationId, generation],
    );
    const row = result.rows[0];
    const plan = row?.desired_state?.gateway_deployment;
    if (!plan) {
      throw Object.assign(new Error("gateway deployment plan was not found"), {
        code: "gateway_deployment_plan_not_found",
        retryable: false,
      });
    }
    return plan;
  } finally {
    client.release();
  }
}

export async function deliverApplicationGatewayDeployment(
  pool,
  applicationId,
  { generation = null, actor = "worker", correlationId = null, runtimeClient = createGatewayRuntimeClientFromEnv() } = {},
) {
  const plan = await loadApplicationGatewayDeploymentPlan(pool, applicationId, { generation });
  const deliveryResult = await runtimeClient.applyGatewayDeployment(plan);
  assertRuntimeDeliveryAccepted(deliveryResult);
  const delivery = {
    status: GATEWAY_DEPLOYMENT_STATUS.DELIVERED,
    generation: plan.generation,
    xds: {
      status_code: deliveryResult.xds.statusCode,
      snapshot_version: deliveryResult.xds.body?.version ?? plan.xds.snapshot_version,
      acknowledged: false,
      runtime_verified: false,
    },
    sds: {
      status_code: deliveryResult.sds.statusCode,
      gateway_secret_name: deliveryResult.sds.body?.secret_name ?? plan.sds.gateway_secret_name,
      gateway_secret_version: deliveryResult.sds.body?.gateway_secret_version ?? plan.sds.gateway_secret_version,
      acknowledged: false,
      runtime_verified: false,
    },
    runtime_verified: false,
  };
  const desiredState = {
    gateway_runtime_delivery: delivery,
    xds: {
      ...plan.xds,
      delivery: delivery.xds,
      acknowledged: false,
    },
    sds: {
      ...plan.sds,
      delivery: delivery.sds,
      acknowledged: false,
    },
  };
  const effectiveCorrelationId = correlationId ?? `gateway-delivery-${applicationId}-${plan.generation}`;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `UPDATE application_generations
       SET desired_state = desired_state || $3::jsonb
       WHERE application_id = $1 AND generation = $2`,
      [applicationId, plan.generation, desiredState],
    );
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'gateway_deployment_delivery', $3, $4, $5)`,
      [applicationId, plan.generation, GATEWAY_DEPLOYMENT_STATUS.DELIVERED, delivery, effectiveCorrelationId],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.gateway_deployment_delivered', $1, $2, $3, $4)`,
      [actor, effectiveCorrelationId, applicationId, {
        generation: plan.generation,
        xds_snapshot_version: delivery.xds.snapshot_version,
        sds_gateway_secret_name: delivery.sds.gateway_secret_name,
        runtime_verified: false,
      }],
    );
    await client.query("COMMIT");
    return { statusCode: 202, body: { gateway_delivery: delivery } };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export async function reconcileApplicationGatewayRuntimeAck(
  pool,
  applicationId,
  { generation = null, xdsState = {}, sdsState = {}, actor = "worker", correlationId = null } = {},
) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT a.*, g.generation, g.desired_state
       FROM applications a
       JOIN application_generations g
         ON g.application_id = a.id
       WHERE a.id = $1
         AND g.generation = COALESCE($2::integer, a.current_generation)
       FOR UPDATE`,
      [applicationId, generation],
    );
    const app = result.rows[0];
    const plan = app?.desired_state?.gateway_deployment;
    if (!app || !plan) {
      throw Object.assign(new Error("gateway deployment plan was not found"), {
        code: "gateway_deployment_plan_not_found",
        retryable: false,
      });
    }
    const ack = buildGatewayRuntimeAck(plan, { xdsState, sdsState });
    const desiredState = {
      gateway_runtime_ack: ack,
      xds: {
        ...(app.desired_state.xds ?? plan.xds),
        acknowledged: ack.xds.acknowledged,
        ack: ack.xds,
      },
      sds: {
        ...(app.desired_state.sds ?? plan.sds),
        acknowledged: ack.sds.acknowledged,
        ack: ack.sds,
      },
    };
    const existingDelivery = app.desired_state.gateway_runtime_delivery;
    if (existingDelivery) {
      desiredState.gateway_runtime_delivery = {
        ...existingDelivery,
        xds: {
          ...existingDelivery.xds,
          acknowledged: ack.xds.acknowledged,
        },
        sds: {
          ...existingDelivery.sds,
          acknowledged: ack.sds.acknowledged,
        },
        runtime_verified: false,
      };
    }
    const effectiveCorrelationId = correlationId ?? `gateway-runtime-ack-${applicationId}-${ack.generation}`;
    await client.query(
      `UPDATE application_generations
       SET desired_state = desired_state || $3::jsonb
       WHERE application_id = $1 AND generation = $2`,
      [applicationId, ack.generation, desiredState],
    );
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'gateway_runtime_ack', $3, $4, $5)`,
      [applicationId, ack.generation, ack.status, ack, effectiveCorrelationId],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.gateway_runtime_ack_reconciled', $1, $2, $3, $4)`,
      [actor, effectiveCorrelationId, applicationId, {
        generation: ack.generation,
        status: ack.status,
        xds_acknowledged: ack.xds.acknowledged,
        sds_acknowledged: ack.sds.acknowledged,
        runtime_verified: false,
      }],
    );
    await client.query("COMMIT");
    return { statusCode: 202, body: { gateway_runtime_ack: ack } };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export async function recordCertificateSdsAckForApplicationGateway(pool, {
  applicationId,
  generation = null,
  gatewaySecretName,
  expectedSdsVersion,
  certificateId = null,
  serialNumber = null,
  actor = "worker",
  correlationId = null,
} = {}) {
  if (!applicationId || !gatewaySecretName || !expectedSdsVersion) {
    return {
      updated: false,
      reason: "application_certificate_sds_ack_context_incomplete",
    };
  }
  const client = typeof pool.connect === "function" ? await pool.connect() : pool;
  const transactional = client !== pool;
  try {
    if (transactional) {
      await client.query("BEGIN");
    }
    const result = await client.query(
      `SELECT a.*, g.generation, g.desired_state
       FROM applications a
       JOIN application_generations g
         ON g.application_id = a.id
       WHERE a.id = $1
         AND g.generation = COALESCE($2::integer, a.current_generation)
       FOR UPDATE`,
      [applicationId, generation],
    );
    const app = result.rows[0];
    if (!app) {
      if (transactional) {
        await client.query("COMMIT");
      }
      return {
        updated: false,
        reason: "application_generation_not_found",
      };
    }
    const desiredState = app.desired_state ?? {};
    const plan = desiredState.gateway_deployment;
    const existingAck = desiredState.gateway_runtime_ack;
    if (!plan || !existingAck) {
      if (transactional) {
        await client.query("COMMIT");
      }
      return {
        updated: false,
        reason: plan ? "gateway_runtime_ack_not_recorded" : "gateway_deployment_plan_not_found",
      };
    }
    if (plan.sds?.gateway_secret_name !== gatewaySecretName) {
      throw Object.assign(new Error("certificate SDS ACK does not match the application gateway secret"), {
        code: "application_certificate_sds_secret_mismatch",
        retryable: false,
      });
    }
    const sdsAck = {
      ...(existingAck.sds ?? {}),
      gateway_secret_name: gatewaySecretName,
      expected_gateway_secret_version: expectedSdsVersion,
      gateway_ack_version: expectedSdsVersion,
      acknowledged: true,
      missing_ack_secrets: [],
    };
    const acknowledged = existingAck.xds?.acknowledged === true && sdsAck.acknowledged === true;
    const ack = {
      ...existingAck,
      status: acknowledged ? GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED : GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING,
      sds: sdsAck,
      certificate_id: certificateId,
      certificate_serial_number: serialNumber,
      deployed_certificate_is_active_proof: false,
      runtime_verified: false,
    };
    const nextDesiredState = {
      gateway_runtime_ack: ack,
      sds: {
        ...(desiredState.sds ?? plan.sds ?? {}),
        gateway_secret_name: gatewaySecretName,
        gateway_secret_version: expectedSdsVersion,
        acknowledged: true,
        ack: sdsAck,
      },
    };
    if (desiredState.gateway_runtime_delivery) {
      nextDesiredState.gateway_runtime_delivery = {
        ...desiredState.gateway_runtime_delivery,
        sds: {
          ...(desiredState.gateway_runtime_delivery.sds ?? {}),
          gateway_secret_name: gatewaySecretName,
          gateway_secret_version: expectedSdsVersion,
          acknowledged: true,
        },
        runtime_verified: false,
      };
    }
    const effectiveCorrelationId = correlationId ?? `certificate-sds-ack-${applicationId}-${app.generation}`;
    await client.query(
      `UPDATE application_generations
       SET desired_state = desired_state || $3::jsonb
       WHERE application_id = $1 AND generation = $2`,
      [applicationId, app.generation, nextDesiredState],
    );
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'gateway_certificate_sds_ack', $3, $4, $5)`,
      [applicationId, app.generation, ack.status, {
        application_id: applicationId,
        application_domain: app.domain,
        generation: app.generation,
        gateway_cluster: app.gateway_cluster,
        gateway_secret_name: gatewaySecretName,
        sds_ack_version: expectedSdsVersion,
        certificate_id: certificateId,
        certificate_serial_number: serialNumber,
        xds_acknowledged: existingAck.xds?.acknowledged === true,
        sds_acknowledged: true,
        runtime_verified: false,
        deployed_certificate_is_active_proof: false,
        raw_private_key_returned: false,
        key_reference_returned: false,
      }, effectiveCorrelationId],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.gateway_certificate_sds_ack_recorded', $1, $2, $3, $4)`,
      [actor, effectiveCorrelationId, applicationId, {
        generation: app.generation,
        gateway_secret_name: gatewaySecretName,
        sds_ack_version: expectedSdsVersion,
        certificate_id: certificateId,
        certificate_serial_number: serialNumber,
        gateway_runtime_ack_status: ack.status,
        deployed_certificate_is_active_proof: false,
        raw_private_key_returned: false,
        key_reference_returned: false,
      }],
    );
    if (transactional) {
      await client.query("COMMIT");
    }
    return {
      updated: true,
      gateway_runtime_ack: ack,
    };
  } catch (error) {
    if (transactional) {
      await client.query("ROLLBACK").catch(() => {});
    }
    throw error;
  } finally {
    if (transactional) {
      client.release();
    }
  }
}

export function buildGatewayRuntimeAck(plan, { xdsState = {}, sdsState = {} } = {}) {
  const expectedXdsVersion = plan.xds?.snapshot_version ?? null;
  const expectedSdsVersion = plan.sds?.gateway_secret_version ?? null;
  const gatewaySecretName = plan.sds?.gateway_secret_name ?? null;
  const xds = summarizeXdsAck(xdsState, expectedXdsVersion);
  const sds = summarizeSdsAck(sdsState, gatewaySecretName, expectedSdsVersion);
  const acknowledged = xds.acknowledged && sds.acknowledged;
  return {
    status: acknowledged ? GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED : GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING,
    application_id: plan.application_id,
    application_domain: plan.application_domain,
    generation: plan.generation,
    gateway_cluster: plan.gateway_cluster,
    xds,
    sds,
    runtime_verified: false,
  };
}

export function buildGatewayRemovalRuntimeAck(plan, { xdsState = {}, sdsState = {} } = {}) {
  const expectedXdsVersion = plan.xds?.snapshot_version ?? null;
  const removedDomain = String(plan.application_domain ?? "").trim().toLowerCase();
  const removedSecretName = plan.sds?.gateway_secret_name ?? null;
  const expectedRemainingDomains = Array.isArray(plan.applications)
    ? plan.applications.map((application) => String(application.domain ?? "").trim().toLowerCase()).filter(Boolean)
    : null;
  const expectedRemainingSecrets = Array.isArray(plan.applications)
    ? plan.applications.map((application) => application.sds?.gateway_secret_name ?? application.gatewaySecretName).filter(Boolean)
    : null;
  const xds = summarizeXdsRemovalAck(xdsState, {
    expectedVersion: expectedXdsVersion,
    removedDomain,
    expectedRemainingDomains,
  });
  const sds = summarizeSdsRemovalAck(sdsState, {
    removedSecretName,
    expectedRemainingSecrets,
  });
  const acknowledged = xds.acknowledged && sds.acknowledged;
  return {
    status: acknowledged ? GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED : GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING,
    operation: "remove",
    application_id: plan.application_id,
    application_domain: removedDomain,
    generation: plan.generation,
    gateway_cluster: plan.gateway_cluster,
    xds,
    sds,
    runtime_verified: false,
  };
}

function summarizeXdsAck(state, expectedVersion) {
  const resources = state.resources ?? {};
  const observed = {
    listeners: acceptedXdsVersion(resources.listeners, expectedVersion),
    routes: acceptedXdsVersion(resources.routes, expectedVersion),
    clusters: acceptedXdsVersion(resources.clusters, expectedVersion),
    endpoints: acceptedXdsVersion(resources.endpoints, expectedVersion),
  };
  const missing = Object.entries(observed)
    .filter(([, version]) => version !== expectedVersion)
    .map(([kind]) => kind);
  return {
    expected_snapshot_version: expectedVersion,
    listener_ack_version: observed.listeners,
    route_ack_version: observed.routes,
    cluster_ack_version: observed.clusters,
    endpoint_ack_version: observed.endpoints,
    acknowledged: expectedVersion !== null && missing.length === 0,
    missing_ack_resources: missing,
  };
}

function summarizeXdsRemovalAck(state, { expectedVersion, removedDomain, expectedRemainingDomains }) {
  const versionAck = summarizeXdsAck(state, expectedVersion);
  const observedDomains = Array.isArray(state.applications)
    ? state.applications.map((application) => String(application.domain ?? "").trim().toLowerCase()).filter(Boolean)
    : null;
  const removedApplicationPresent = observedDomains ? observedDomains.includes(removedDomain) : true;
  const missingRemainingApplications = expectedRemainingDomains && observedDomains
    ? expectedRemainingDomains.filter((domain) => !observedDomains.includes(domain))
    : [];
  const unexpectedApplications = expectedRemainingDomains && observedDomains
    ? observedDomains.filter((domain) => domain !== removedDomain && !expectedRemainingDomains.includes(domain))
    : [];
  const applicationStateObserved = observedDomains !== null;
  const applicationStateMatches = applicationStateObserved &&
    !removedApplicationPresent &&
    missingRemainingApplications.length === 0 &&
    unexpectedApplications.length === 0;
  return {
    ...versionAck,
    removed_application_present: removedApplicationPresent,
    application_state_observed: applicationStateObserved,
    expected_remaining_applications: expectedRemainingDomains ?? [],
    observed_applications: observedDomains ?? [],
    missing_remaining_applications: missingRemainingApplications,
    unexpected_applications: unexpectedApplications,
    acknowledged: versionAck.acknowledged && applicationStateMatches,
  };
}

function acceptedXdsVersion(resource = {}, expectedVersion) {
  if (resource.last_ack_version) {
    return resource.last_ack_version;
  }
  if (
    expectedVersion !== null &&
    resource.last_served_version === expectedVersion &&
    !resource.last_nack_version &&
    Number(resource.authenticated_requests ?? 0) > 0
  ) {
    return resource.last_served_version;
  }
  return null;
}

function summarizeSdsAck(state, secretName, expectedVersion) {
  const secret = secretName ? state.secrets?.[secretName] : null;
  const observedVersion = secret?.last_ack_version ?? null;
  return {
    gateway_secret_name: secretName,
    expected_gateway_secret_version: expectedVersion,
    gateway_ack_version: observedVersion,
    acknowledged: expectedVersion !== null && observedVersion === expectedVersion,
    missing_ack_secrets: observedVersion === expectedVersion ? [] : [secretName].filter(Boolean),
  };
}

function summarizeSdsRemovalAck(state, { removedSecretName, expectedRemainingSecrets }) {
  const secrets = state.secrets ?? {};
  const observedSecrets = Object.keys(secrets).filter((secretName) => secretName.endsWith("/gateway-server"));
  const removedSecretPresent = removedSecretName ? Object.hasOwn(secrets, removedSecretName) : true;
  const missingRemainingSecrets = expectedRemainingSecrets
    ? expectedRemainingSecrets.filter((secretName) => !Object.hasOwn(secrets, secretName))
    : [];
  const unexpectedSecrets = expectedRemainingSecrets
    ? observedSecrets.filter((secretName) => secretName !== removedSecretName && !expectedRemainingSecrets.includes(secretName))
    : [];
  const acknowledged = Boolean(removedSecretName) &&
    !removedSecretPresent &&
    missingRemainingSecrets.length === 0 &&
    unexpectedSecrets.length === 0;
  return {
    gateway_secret_name: removedSecretName,
    removed_secret_present: removedSecretPresent,
    expected_remaining_secrets: expectedRemainingSecrets ?? [],
    observed_gateway_secrets: observedSecrets,
    missing_remaining_secrets: missingRemainingSecrets,
    unexpected_gateway_secrets: unexpectedSecrets,
    acknowledged,
    missing_ack_secrets: acknowledged ? [] : [removedSecretName].filter(Boolean),
  };
}

function assertRuntimeDeliveryAccepted(result) {
  if (result?.xds?.statusCode === 202 && result?.sds?.statusCode === 202) {
    return;
  }
  const error = new Error("gateway runtime delivery was not accepted");
  error.code = "gateway_runtime_delivery_failed";
  error.retryable = true;
  throw error;
}

export function createGatewayRuntimeClientFromEnv(env = process.env) {
  const enabled = String(env.HEXSHIELD_GATEWAY_RUNTIME_DELIVERY_ENABLED ?? "false").toLowerCase() === "true";
  if (!enabled) {
    return {
      enabled: false,
      async applyGatewayDeployment() {
        throw Object.assign(new Error("gateway runtime delivery is not configured"), {
          code: "gateway_runtime_delivery_not_configured",
          retryable: false,
        });
      },
    };
  }
  const xdsUrl = normalizeRuntimeDeliveryUrl(env.HEXSHIELD_XDS_GATEWAY_DEPLOYMENT_URL ?? "https://hexshield-xds:8083/gateway-deployment", "xds");
  const sdsUrl = normalizeRuntimeDeliveryUrl(env.HEXSHIELD_SDS_GATEWAY_DEPLOYMENT_URL ?? "https://hexshield-sds:8087/gateway-deployment", "sds");
  const xdsServername = normalizeRuntimeServerName(env.HEXSHIELD_XDS_GATEWAY_SERVERNAME ?? "xds.hexshield.test", "xds");
  const sdsServername = normalizeRuntimeServerName(env.HEXSHIELD_SDS_GATEWAY_SERVERNAME ?? "sds.hexshield.test", "sds");
  const xdsStateUrl = runtimeStateUrl(xdsUrl);
  const sdsStateUrl = runtimeStateUrl(sdsUrl);
  const tls = loadRuntimeDeliveryTls(env);
  return {
    enabled: true,
    async applyGatewayDeployment(plan) {
      const [xds, sds] = await Promise.all([
        postRuntimeDeploymentJson(xdsUrl, plan, tls, xdsServername),
        postRuntimeDeploymentJson(sdsUrl, plan, tls, sdsServername),
      ]);
      return { xds, sds };
    },
    async getGatewayRuntimeState() {
      const [xds, sds] = await Promise.all([
        getRuntimeStateJson(xdsStateUrl, tls, xdsServername),
        getRuntimeStateJson(sdsStateUrl, tls, sdsServername),
      ]);
      assertRuntimeStateLoaded({ xds, sds });
      return { xds: xds.body, sds: sds.body };
    },
  };
}

function normalizeRuntimeDeliveryUrl(value, label) {
  let url;
  try {
    url = new URL(String(value ?? ""));
  } catch {
    throw Object.assign(new Error(`${label} gateway deployment URL is invalid`), { code: `${label}_gateway_delivery_url_invalid` });
  }
  if (url.protocol !== "https:" || url.pathname !== "/gateway-deployment" || url.username || url.password || url.search || url.hash) {
    throw Object.assign(new Error(`${label} gateway deployment URL must be https /gateway-deployment without credentials, query, or fragment`), {
      code: `${label}_gateway_delivery_url_unsafe`,
    });
  }
  return url;
}

function normalizeRuntimeServerName(value, label) {
  const text = String(value ?? "").trim().toLowerCase();
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(text)) {
    throw Object.assign(new Error(`${label} gateway deployment server name must be a DNS name`), {
      code: `${label}_gateway_delivery_servername_invalid`,
    });
  }
  return text;
}

function runtimeStateUrl(url) {
  const stateUrl = new URL(url.toString());
  stateUrl.pathname = "/state";
  return stateUrl;
}

function loadRuntimeDeliveryTls(env) {
  const certPath = env.HEXSHIELD_GATEWAY_RUNTIME_CLIENT_CERT;
  const keyPath = env.HEXSHIELD_GATEWAY_RUNTIME_CLIENT_KEY;
  const caPath = env.HEXSHIELD_GATEWAY_RUNTIME_CA;
  if (!certPath || !keyPath || !caPath) {
    throw Object.assign(new Error("gateway runtime delivery requires client cert, key, and CA paths"), {
      code: "gateway_runtime_delivery_tls_incomplete",
    });
  }
  return {
    cert: readFileSync(certPath),
    key: readFileSync(keyPath),
    ca: readFileSync(caPath),
  };
}

function postRuntimeDeploymentJson(url, plan, tls, servername) {
  const payload = Buffer.from(JSON.stringify({ gateway_deployment: plan }));
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "POST",
      hostname: url.hostname,
      port: url.port || 443,
      path: url.pathname,
      cert: tls.cert,
      key: tls.key,
      ca: tls.ca,
      servername,
      minVersion: "TLSv1.3",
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
      let body = {};
      try {
        body = text ? JSON.parse(text) : {};
      } catch {
        body = {};
      }
      resolve({ statusCode: response.statusCode, body });
    });
    request.on("error", (cause) => {
      reject(Object.assign(new Error("gateway runtime delivery request failed", { cause }), {
        code: "gateway_runtime_delivery_request_failed",
        retryable: true,
      }));
    });
    request.write(payload);
    request.end();
  });
}

function getRuntimeStateJson(url, tls, servername) {
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: url.hostname,
      port: url.port || 443,
      path: url.pathname,
      cert: tls.cert,
      key: tls.key,
      ca: tls.ca,
      servername,
      minVersion: "TLSv1.3",
      headers: {
        accept: "application/json",
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      let body = {};
      try {
        body = text ? JSON.parse(text) : {};
      } catch {
        body = {};
      }
      resolve({ statusCode: response.statusCode, body });
    });
    request.on("error", (cause) => {
      reject(Object.assign(new Error("gateway runtime state request failed", { cause }), {
        code: "gateway_runtime_state_request_failed",
        retryable: true,
      }));
    });
    request.end();
  });
}

function assertRuntimeStateLoaded(result) {
  if (result?.xds?.statusCode === 200 && result?.sds?.statusCode === 200) {
    return;
  }
  const error = new Error("gateway runtime state was not available");
  error.code = "gateway_runtime_state_unavailable";
  error.retryable = true;
  throw error;
}
