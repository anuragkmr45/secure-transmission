import { providerError } from "./auth.js";
import { payloadDigestSha256 } from "./signing.js";

const MAX_SAFE_GENERATION = 9_007_199_254_740_991;
const DEFAULT_VALIDITY_MS = 120_000;
const DEFAULT_MAX_BODY_BYTES = 1_048_576;

export async function buildSecureTransmissionSnapshot(pool, {
  afterGeneration,
  reader,
  signer,
  requestId,
  now = () => new Date(),
  validityMs = DEFAULT_VALIDITY_MS,
  maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
  schemaVersion = 1,
} = {}) {
  if (schemaVersion !== 1 && schemaVersion !== 2) {
    return providerError(400, "INVALID_REQUEST", "snapshot schema version is unsupported", requestId, false);
  }
  if (!signer) {
    return providerError(503, "MAINTENANCE", "snapshot signing is not configured", requestId, true);
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    const generationResult = await client.query(
      "SELECT source_generation FROM secure_transmission_provider_state WHERE singleton = true",
    );
    const sourceGeneration = Number(generationResult.rows[0]?.source_generation);
    if (!Number.isSafeInteger(sourceGeneration) || sourceGeneration <= 0 || sourceGeneration > MAX_SAFE_GENERATION) {
      await client.query("ROLLBACK");
      return providerError(503, "TEMPORARY_UNAVAILABLE", "snapshot provider generation is unavailable", requestId, true);
    }
    if (afterGeneration > sourceGeneration) {
      await client.query("ROLLBACK");
      return providerError(409, "CURSOR_AHEAD", "after_generation is ahead of provider state", requestId, false);
    }
    const [applications, certificates, events, runtime, tombstones] = await Promise.all([
      client.query(applicationProjectionQuery(), [reader.allowedSites, reader.allowedEnvironments, reader.allowedApplicationIds, reader.allowedTenants]),
      client.query(certificateProjectionQuery(), [reader.allowedApplicationIds]),
      client.query(activationProjectionQuery(), [reader.allowedApplicationIds]),
      client.query(runtimeProjectionQuery()),
      client.query(tombstoneProjectionQuery(), [reader.allowedApplicationIds]),
    ]);
    const data = projectSnapshotData({
      applications: applications.rows,
      certificates: certificates.rows,
      events: events.rows,
      runtime: runtime.rows,
      tombstones: tombstones.rows,
    });
    if (sourceGeneration === 1 && data.applications.length === 0 && data.tombstones.length === 0) {
      await client.query("ROLLBACK");
      return providerError(503, "TEMPORARY_UNAVAILABLE", "positive bootstrap snapshot is not ready", requestId, true);
    }
    const observedAt = canonicalTimestamp(now());
    const validUntil = canonicalTimestamp(new Date(Date.parse(observedAt) + boundedInteger(validityMs, 1_000, 3_600_000, "snapshot validity")));
    const digestSha256 = payloadDigestSha256(data);
    const unsignedEnvelope = {
      source: "hexshield",
      schemaVersion,
      sourceGeneration,
      observedAt,
      validUntil,
      payloadDigestSha256: digestSha256,
      ...(schemaVersion === 2 ? { projectionScope: {
        sites: [...reader.allowedSites].sort(),
        environments: [...reader.allowedEnvironments].sort(),
        zones: [],
        applicationIds: [...reader.allowedApplicationIds].sort(),
        tenants: [...reader.allowedTenants].sort(),
      } } : {}),
      data,
    };
    const signature = schemaVersion === 2
      ? signer.signEnvelopeV2(unsignedEnvelope, observedAt)
      : signer.signData(data, observedAt);
    const envelope = { ...unsignedEnvelope, signature };
    const encoded = JSON.stringify(envelope);
    if (Buffer.byteLength(encoded, "utf8") > boundedInteger(maxBodyBytes, 1_024, DEFAULT_MAX_BODY_BYTES, "snapshot maximum body")) {
      await client.query("ROLLBACK");
      return providerError(503, "TEMPORARY_UNAVAILABLE", "snapshot exceeds the configured response bound", requestId, true);
    }
    await client.query("COMMIT");
    return { ok: true, statusCode: 200, body: envelope, encoded };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export function projectSnapshotData({ applications = [], certificates = [], events = [], runtime = [], tombstones = [] } = {}) {
  const certificateByApplication = new Map(certificates.map((row) => [String(row.application_id), row]));
  const eventsByApplication = groupByApplication(events);
  const tombstoneByApplication = new Map(tombstones.map((row) => [String(row.application_id), row]));
  const runtimeByDomain = groupRuntimeByDomain(runtime);
  return {
    applications: applications.map((app) => projectApplication(
      app,
      certificateByApplication.get(String(app.id)),
      eventsByApplication.get(String(app.id)) ?? [],
      runtimeByDomain.get(String(app.domain).toLowerCase()) ?? [],
      tombstoneByApplication.get(String(app.id)),
    )).sort((left, right) => rawCompare(left.applicationId, right.applicationId)),
    tombstones: tombstones.map(projectTombstone).sort((left, right) => rawCompare(left.applicationId, right.applicationId)),
  };
}

function projectApplication(app, certificate, events, runtime, tombstone) {
  const dnsRequest = latestEvent(events, "hexdns_application_record_request");
  const probe = latestEvent(events, "independent_probe");
  const gatewayAck = latestEvent(events, "gateway_runtime_ack");
  const sdsAck = latestEvent(events, "gateway_certificate_sds_ack") ?? gatewayAck;
  const change = latestEvent(events);
  const vipValues = normalizedArray(dnsRequest?.evidence?.request?.values);
  const xds = latestRuntime(runtime, "xds");
  const sds = latestRuntime(runtime, "sds");
  const state = providerApplicationState(app, { certificate, gatewayAck, sdsAck, probe, tombstone });
  const backendProtocol = String(app.backend_scheme ?? new URL(app.backend_url).protocol.slice(0, -1)).toLowerCase();
  return {
    applicationId: String(app.id),
    applicationGeneration: Number(app.current_generation),
    generation: Number(app.current_generation),
    displayName: String(app.name ?? app.domain),
    site: String(app.site),
    environment: String(app.environment),
    tenant: String(app.tenant ?? "default"),
    fqdn: String(app.domain).toLowerCase(),
    vip: vipValues[0] ?? "pending",
    listenerProtocol: "tls",
    listenerPort: 443,
    state,
    proxyIdentity: `spiffe://${String(app.site).toLowerCase()}/hexshield/proxy/${String(app.id)}`,
    certificate: projectCertificate(certificate, app),
    route: {
      hostSni: [String(app.domain).toLowerCase()],
      desiredGeneration: Number(app.current_generation),
      deployedGeneration: runtimeGeneration(xds, gatewayAck),
      configuredGeneration: runtimeGeneration(xds, gatewayAck),
      ack: runtimeAck(xds, gatewayAck),
      nack: runtimeNack(xds, gatewayAck),
      lastKnownGood: xds?.last_known_good_version ?? null,
      failureReason: safeFailure(xds?.nack_code ?? gatewayAck?.evidence?.failure?.code),
      xds: projectRuntimePlane(xds, gatewayAck),
      sds: projectRuntimePlane(sds, sdsAck),
    },
    backends: [{
      backendId: String(app.backend_id),
      host: String(app.backend_host ?? new URL(app.backend_url).hostname).toLowerCase(),
      port: Number(app.backend_port ?? (backendProtocol === "http" ? 80 : 443)),
      protocol: backendProtocol,
      expectedIdentity: String(app.backend_identity),
      mtlsProfile: String(app.backend_transport_mode) === "MTLS" ? "gateway-client" : "none",
      trustProfile: String(app.backend_transport_mode) === "HTTP_LEGACY" ? "loopback-legacy-only" : "site-pki",
      health: {
        status: app.last_backend_health_status === "PASS" ? "healthy" : app.last_backend_health_status === "FAIL" ? "unhealthy" : "pending",
        observedAt: timestampOrNull(app.last_backend_health_at),
        evidenceReference: app.last_backend_health_at ? `application_backend_health:${app.id}` : null,
      },
      weight: 100,
      priority: 0,
    }],
    activationEvidence: {
      dnsObserved: latestEvent(events, "hexdns_application_record_observation")?.status === "DNS_OBSERVED",
      certificateHealthy: certificateHealthy(certificate),
      routeAcked: runtimeAck(xds, gatewayAck),
      sdsAcked: runtimeAck(sds, sdsAck),
      backendHealthy: app.last_backend_health_status === "PASS",
      probePassed: app.last_probe_status === "PASS" || probe?.status === "EXTERNAL_PROBE_PASSED",
      observedAt: timestampOrNull(probe?.created_at ?? app.last_probe_at),
      evidenceReference: probe ? `activation_event:${probe.id}` : null,
    },
    change: {
      status: String(change?.status ?? "PENDING").toLowerCase(),
      generation: Number(change?.generation ?? app.current_generation),
      observedAt: timestampOrNull(change?.created_at),
      correlationId: String(change?.correlation_id ?? "none"),
    },
    retirement: tombstone ? {
      status: "retired",
      requestedAt: timestampOrNull(app.secure_transmission_retirement_requested_at),
      retiredAt: timestampOrNull(tombstone.retired_at),
      hexdnsChangeId: String(tombstone.hexdns_change_id),
      hexdnsSourceGeneration: Number(tombstone.hexdns_source_generation),
      evidenceReference: String(tombstone.evidence_reference),
    } : {
      status: ["DELETED", "DISABLED"].includes(String(app.status)) ? "suspended" : "none",
      requestedAt: timestampOrNull(app.secure_transmission_retirement_requested_at),
      retiredAt: null,
      hexdnsChangeId: null,
      hexdnsSourceGeneration: null,
      evidenceReference: null,
    },
  };
}

function projectCertificate(row, app) {
  if (!row) {
    return { leafFingerprint: null, profile: "gateway-server", chainProfileId: null, notBefore: null, notAfter: null, state: "pending", revocation: "unknown", currentGeneration: Number(app.current_generation), nextGeneration: null };
  }
  return {
    leafFingerprint: String(row.fingerprint),
    profile: String(row.profile_id),
    chainProfileId: String(row.trust_bundle_version),
    notBefore: timestampOrNull(row.not_before),
    notAfter: timestampOrNull(row.not_after),
    state: String(row.status).toLowerCase(),
    revocation: String(row.status).includes("REVOK") || String(row.status).includes("RETIRED") ? "revoked_or_retired" : "not_revoked",
    currentGeneration: Number(row.application_generation),
    nextGeneration: null,
  };
}

function projectRuntimePlane(row, event) {
  return {
    desiredGeneration: Number(row?.desired_generation ?? event?.generation ?? 0),
    desiredVersion: String(row?.desired_version ?? "pending"),
    deliveredVersion: row?.delivered_version ? String(row.delivered_version) : null,
    ackVersion: row?.ack_version ? String(row.ack_version) : null,
    nackVersion: row?.nack_version ? String(row.nack_version) : null,
    nackCode: row?.nack_code ? String(row.nack_code) : null,
    lastKnownGoodVersion: row?.last_known_good_version ? String(row.last_known_good_version) : null,
    acknowledged: runtimeAck(row, event),
  };
}

function projectTombstone(row) {
  return {
    applicationId: String(row.application_id),
    applicationGeneration: Number(row.application_generation),
    fqdn: String(row.fqdn).toLowerCase(),
    recordType: String(row.record_type).toUpperCase(),
    expectedValues: normalizedArray(row.expected_values),
    expectedTtl: Number(row.expected_ttl),
    hexdnsChangeId: String(row.hexdns_change_id),
    hexdnsSourceGeneration: Number(row.hexdns_source_generation),
    removedObservedAt: timestampOrNull(row.removed_observed_at),
    retiredAt: timestampOrNull(row.retired_at),
    evidenceReference: String(row.evidence_reference),
    correlationId: String(row.correlation_id),
  };
}

function providerApplicationState(app, evidence) {
  if (evidence.tombstone && String(app.status) === "RETIRED") return "retired";
  if (["DISABLED", "DELETED", "RETIRED"].includes(String(app.status))) return "suspended";
  const active = String(app.status) === "ACTIVE"
    && certificateHealthy(evidence.certificate)
    && runtimeAck(null, evidence.gatewayAck)
    && runtimeAck(null, evidence.sdsAck)
    && app.last_backend_health_status === "PASS"
    && app.last_probe_status === "PASS"
    && evidence.probe?.status === "EXTERNAL_PROBE_PASSED";
  return active ? "active" : "pending";
}

function certificateHealthy(row) {
  return Boolean(row && ["ISSUED", "DEPLOYED"].includes(String(row.status)) && Date.parse(row.not_after) > Date.now());
}

function groupByApplication(rows) {
  const grouped = new Map();
  for (const row of rows) {
    const key = String(row.application_id);
    const values = grouped.get(key) ?? [];
    values.push(row);
    grouped.set(key, values);
  }
  return grouped;
}

function groupRuntimeByDomain(rows) {
  const grouped = new Map();
  for (const row of rows) {
    const match = String(row.resource_name ?? "").toLowerCase().match(/([a-z0-9](?:[a-z0-9-]*\.)+[a-z]{2,})/);
    if (!match) continue;
    const values = grouped.get(match[1]) ?? [];
    values.push(row);
    grouped.set(match[1], values);
  }
  return grouped;
}

function latestEvent(rows, eventType = null) {
  return [...rows].filter((row) => !eventType || row.event_type === eventType).at(-1) ?? null;
}

function latestRuntime(rows, plane) {
  return [...rows].filter((row) => row.plane === plane).sort((a, b) => rawCompare(String(a.updated_at), String(b.updated_at))).at(-1) ?? null;
}

function rawCompare(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function runtimeAck(row, event) {
  return Boolean(row?.ack_version && !row?.nack_version) || event?.status === "GATEWAY_RUNTIME_ACKNOWLEDGED";
}

function runtimeNack(row, event) {
  return Boolean(row?.nack_version) || Boolean(event?.evidence?.failure);
}

function runtimeGeneration(row, event) {
  return Number(row?.desired_generation ?? event?.generation ?? 0);
}

function safeFailure(value) {
  return value ? String(value).slice(0, 256) : null;
}

function normalizedArray(value) {
  return Array.isArray(value) ? [...new Set(value.map(String))].sort() : [];
}

function timestampOrNull(value) {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isFinite(date.getTime()) ? canonicalTimestamp(date) : null;
}

function canonicalTimestamp(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(date.getTime())) throw new Error("snapshot timestamp is invalid");
  return date.toISOString();
}

function boundedInteger(value, minimum, maximum, label) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < minimum || number > maximum) throw new Error(`${label} is invalid`);
  return number;
}

function applicationProjectionQuery() {
  return `SELECT * FROM applications
    WHERE site = ANY($1::text[])
      AND environment = ANY($2::text[])
      AND id = ANY($3::uuid[])
      AND tenant = ANY($4::text[])
    ORDER BY id`;
}

function certificateProjectionQuery() {
  return `SELECT DISTINCT ON (application_id) * FROM certificate_versions
    WHERE application_id = ANY($1::uuid[])
    ORDER BY application_id, application_generation DESC, created_at DESC`;
}

function activationProjectionQuery() {
  return `SELECT * FROM application_activation_events
    WHERE application_id = ANY($1::uuid[])
    ORDER BY application_id, created_at, id`;
}

function runtimeProjectionQuery() {
  return `SELECT * FROM xds_sds_resource_state ORDER BY plane, node_id, resource_name`;
}

function tombstoneProjectionQuery() {
  return `SELECT * FROM secure_transmission_application_tombstones
    WHERE application_id = ANY($1::uuid[])
    ORDER BY application_id`;
}
