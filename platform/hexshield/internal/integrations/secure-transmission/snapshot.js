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
    if (error.code === "HEXSHIELD_RETIREMENT_CONFLICT") {
      return providerError(503, "TEMPORARY_UNAVAILABLE", "retirement projection is inconsistent", requestId, true);
    }
    throw error;
  } finally {
    client.release();
  }
}

export function projectSnapshotData({ applications = [], certificates = [], events = [], runtime = [], tombstones = [] } = {}) {
  const certificateByApplication = new Map(certificates.map((row) => [String(row.application_id), row]));
  const eventsByApplication = groupByApplication(events);
  const tombstoneByApplication = new Map(tombstones.map((row) => [String(row.application_id), row]));
  if (tombstoneByApplication.size !== tombstones.length ||
    applications.some(app => tombstoneByApplication.has(String(app.id)) && app.status !== "RETIRED")) {
    throw Object.assign(new Error("Conflicting application retirement projection"), {
      code: "HEXSHIELD_RETIREMENT_CONFLICT",
    });
  }
  const byNode = indexResources(runtime);
  return {
    applications: applications.filter(app => !tombstoneByApplication.has(String(app.id))).map((app) => projectApplication(
      app,
      certificateByApplication.get(String(app.id)),
      eventsByApplication.get(String(app.id)) ?? [],
      byNode.get(app.gateway_cluster) ?? new Map(),
    )).sort((left, right) => rawCompare(left.applicationId, right.applicationId)),
    tombstones: tombstones.map(projectTombstone).sort((left, right) => rawCompare(left.applicationId, right.applicationId)),
  };
}

function projectApplication(app, certificate, events, runtime) {
  events = events.filter(event => Number(event.generation) === Number(app.current_generation));
  const dnsRequest = latestEvent(events, "hexdns_application_record_request");
  const dnsObserved = latestEvent(events, "hexdns_application_record_observation")?.status === "DNS_OBSERVED";
  const probe = latestEvent(events, "independent_probe");
  const change = latestEvent(events, "application_activation");
  const vipValues = normalizedArray(dnsRequest?.evidence?.request?.values);
  const { xds, sds } = correlatedRuntime(app, runtime, events, certificate);
  const healthy = certificateHealthy(certificate, app, probe);
  const active = app.status === "ACTIVE" && change?.status === "ACTIVE"
    && change.correlation_id && change.correlation_id === probe?.correlation_id
    && dnsObserved && vipValues.length === 1 && healthy && xds.acknowledged && sds.acknowledged
    && app.last_backend_health_status === "PASS" && app.last_probe_status === "PASS"
    && probe?.status === "EXTERNAL_PROBE_PASSED";
  const state = ["DISABLED", "DELETED", "RETIRED"].includes(app.status) ? "suspended"
      : active ? "active" : "pending";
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
      deployedGeneration: xds.acknowledged ? xds.desiredGeneration : 0,
      configuredGeneration: xds.desiredGeneration,
      ack: xds.acknowledged,
      nack: Boolean(xds.nackVersion || xds.nackCode),
      lastKnownGood: xds.lastKnownGoodVersion,
      failureReason: safeFailure(xds.nackCode),
      xds,
      sds,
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
      dnsObserved,
      certificateHealthy: healthy,
      routeAcked: xds.acknowledged,
      sdsAcked: sds.acknowledged,
      backendHealthy: app.last_backend_health_status === "PASS",
      probePassed: app.last_probe_status === "PASS" && probe?.status === "EXTERNAL_PROBE_PASSED",
      observedAt: timestampOrNull(probe?.created_at ?? app.last_probe_at),
      evidenceReference: probe ? `activation_event:${probe.id}` : null,
    },
    change: {
      status: String(change?.status ?? "PENDING").toLowerCase(),
      generation: Number(change?.generation ?? app.current_generation),
      observedAt: timestampOrNull(change?.created_at),
      correlationId: String(change?.correlation_id ?? "none"),
    },
    retirement: {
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
    leafFingerprint: canonicalLeafFingerprint(row.fingerprint),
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

function projectRuntimePlane(row, acknowledged) {
  return {
    desiredGeneration: Number(row?.desired_generation ?? 0),
    desiredVersion: String(row?.desired_version ?? "pending"),
    deliveredVersion: row?.delivered_version ? String(row.delivered_version) : null,
    ackVersion: row?.ack_version ? String(row.ack_version) : null,
    nackVersion: row?.nack_version ? String(row.nack_version) : null,
    nackCode: row?.nack_code ? String(row.nack_code) : null,
    lastKnownGoodVersion: row?.last_known_good_version ? String(row.last_known_good_version) : null,
    acknowledged,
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

function canonicalLeafFingerprint(value) {
  if (typeof value !== "string") return null;
  if (/^(?:sha256:)?[a-f0-9]{64}$/i.test(value)) return "sha256:" + value.slice(-64).toLowerCase();
  if (/^(?:[a-f0-9]{2}:){31}[a-f0-9]{2}$/i.test(value)) return "sha256:" + value.replaceAll(":", "").toLowerCase();
  return null;
}

function certificateHealthy(row, app, probe) {
  // Evaluate the persisted proof, not wall time. The VPN separately checks
  // validity at admission; re-polling a generation must never alter its digest.
  const at = Date.parse(probe?.created_at);
  const fingerprint = canonicalLeafFingerprint(row?.fingerprint);
  return Boolean(row && Number(row.application_generation) === Number(app.current_generation)
    && row.profile_id === "gateway-server" && ["ISSUED", "DEPLOYED"].includes(row.status)
    && fingerprint && fingerprint === canonicalLeafFingerprint(probe?.evidence?.gateway_certificate?.fingerprint256)
    && Date.parse(row.not_before) <= at && at < Date.parse(row.not_after));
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

function indexResources(rows) {
  const byNode = new Map();
  for (const row of rows) {
    const index = byNode.get(row.node_id) ?? new Map();
    const key = row.plane + ":" + row.resource_name;
    index.set(key, index.has(key) ? null : row);
    byNode.set(row.node_id, index);
  }
  return byNode;
}

function latestEvent(rows, type) {
  const matching = rows.filter(row => row.event_type === type);
  matching.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)
    || rawCompare(String(b.id), String(a.id)));
  const [first, second] = matching;
  if (second && Date.parse(first.created_at) === Date.parse(second.created_at)
    && first.status !== second.status) return null;
  return first ?? null;
}

function matchesBinding(app, event) {
  const proof = event?.evidence;
  return proof && !proof.failure && proof.application_id === app.id
    && proof.application_domain === app.domain && proof.gateway_cluster === app.gateway_cluster
    && Number(proof.generation) === Number(app.current_generation);
}

function accepted(row, version, generation) {
  return Boolean(row && version && Number(row.desired_generation) === generation
    && row.desired_version === version && row.delivered_version === version
    && row.ack_version === version && row.last_known_good_version === version
    && row.nack_version == null && row.nack_code == null);
}

function correlatedRuntime(app, index, events, certificate) {
  const gateway = latestEvent(events, "gateway_runtime_ack");
  const independent = latestEvent(events, "gateway_certificate_sds_ack");
  const xds = gateway?.evidence?.xds;
  const sds = independent?.evidence;
  const generation = Number(app.current_generation);
  const version = xds?.expected_snapshot_version;
  const kinds = ["listener", "route", "cluster", "endpoint"];
  const rows = kinds.map(kind => index.get("xds:" + kind + "s"));
  // A gateway event can precede certificate deployment. Require its actual
  // xDS ACKs and a separate, certificate-specific SDS acknowledgement.
  const xdsOk = Boolean(matchesBinding(app, gateway) && xds?.acknowledged === true
    && rows.every((row, i) => accepted(row, version, generation) && xds[kinds[i] + "_ack_version"] === version));
  const secret = app.domain + "/gateway-server";
  const row = index.get("sds:" + secret);
  const sdsOk = Boolean(matchesBinding(app, independent) && independent.status === "GATEWAY_RUNTIME_ACKNOWLEDGED"
    && sds.sds_acknowledged === true && sds.xds_acknowledged === true && sds.gateway_secret_name === secret
    && certificate?.id && sds.certificate_id === certificate.id && accepted(row, sds.sds_ack_version, generation));
  const representative = rows.find(value => value?.nack_version || value?.nack_code)
    ?? rows.find(value => !accepted(value, version, generation)) ?? rows[0];
  return { xds: projectRuntimePlane(representative, xdsOk), sds: projectRuntimePlane(row, sdsOk) };
}

function rawCompare(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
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
    ORDER BY application_id, application_generation DESC, created_at DESC, id DESC`;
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
