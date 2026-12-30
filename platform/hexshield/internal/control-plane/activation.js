import { randomUUID } from "node:crypto";
import { listApplications } from "./application-registry.js";
import { GATEWAY_DEPLOYMENT_STATUS } from "./gateway-deployment.js";
import { redactSensitive } from "../logging/redaction.js";

export const ACTIVATION_STATUS = Object.freeze({
  EXTERNAL_PROBE_PASSED: "EXTERNAL_PROBE_PASSED",
  ACTIVE: "ACTIVE",
  FAILED: "FAILED",
});

export const ACTIVATION_SAGA_STEPS = Object.freeze([
  "DNS_OBSERVED",
  "CERTIFICATE_ISSUED",
  "SDS_ROTATED",
  "TRUST_BUNDLE_ACCEPTED",
  "EXTERNAL_PROBE_PASSED",
  "ACTIVE",
]);

const COMMON_REQUIRED_PASS_CHECKS = [
  "tls_ok",
  "certificate_chain_ok",
  "certificate_san_ok",
  "certificate_not_expired",
  "exact_sni_authority_ok",
  "xds_generation_ok",
  "sds_secret_version_ok",
];

const MTLS_REQUIRED_PASS_CHECKS = [
  "backend_mtls_authorized",
  "identity_headers_sanitized",
  "access_policy_authorized",
];

export function evaluateProbeResult(app, input = {}) {
  const checks = input.checks ?? {};
  const failures = [];
  const transportMode = backendTransportMode(app);
  if (input.result !== "PASS") {
    failures.push("probe_result_not_pass");
  }
  if (input.application_domain !== app.domain) {
    failures.push("application_domain_mismatch");
  }
  if (input.generation !== app.current_generation) {
    failures.push("application_generation_mismatch");
  }
  if (!successfulProbeStatus(input.status_code)) {
    failures.push("unexpected_status_code");
  }
  if (transportMode === "MTLS" && input.backend_client_subject !== expectedGatewayClientSubject(app)) {
    failures.push("backend_client_subject_mismatch");
  }
  for (const check of requiredProbeChecks(app)) {
    if (checks[check] !== true) {
      failures.push(`${check}_missing`);
    }
  }
  return {
    ok: failures.length === 0,
    status: failures.length === 0 ? ACTIVATION_STATUS.ACTIVE : ACTIVATION_STATUS.FAILED,
    failures,
  };
}

function successfulProbeStatus(statusCode) {
  return Number.isInteger(statusCode) && statusCode >= 200 && statusCode < 400;
}

export function buildActivationSagaEvent({
  generation,
  step,
  status,
  evidence = {},
  correlationId = randomUUID(),
} = {}) {
  if (!Number.isInteger(Number(generation)) || Number(generation) < 1) {
    return { ok: false, reason: "GENERATION_REQUIRED" };
  }
  if (!ACTIVATION_SAGA_STEPS.includes(step)) {
    return { ok: false, reason: "ACTIVATION_STEP_UNSUPPORTED" };
  }
  if (!["PENDING", "PASSED", "FAILED", "ACTIVE"].includes(status)) {
    return { ok: false, reason: "ACTIVATION_STATUS_UNSUPPORTED" };
  }
  return {
    ok: true,
    event: {
      generation: Number(generation),
      step,
      status,
      evidence: safeSagaEvidence(evidence),
      correlation_id: correlationId,
      raw_private_key_returned: false,
      raw_dns01_value_returned: false,
    },
  };
}

export function evaluateActivationSagaRecovery({
  currentGeneration,
  events = [],
} = {}) {
  const generation = Number(currentGeneration);
  if (!Number.isInteger(generation) || generation < 1) {
    return { ok: false, reason: "CURRENT_GENERATION_REQUIRED" };
  }
  const scoped = events
    .filter((event) => Number(event.generation) === generation)
    .sort((left, right) => ACTIVATION_SAGA_STEPS.indexOf(left.step) - ACTIVATION_SAGA_STEPS.indexOf(right.step));
  const failed = scoped.find((event) => event.status === "FAILED");
  const completed = new Set(scoped.filter((event) => ["PASSED", "ACTIVE"].includes(event.status)).map((event) => event.step));
  if (failed) {
    const forwardOnly = ["CERTIFICATE_ISSUED", "SDS_ROTATED", "TRUST_BUNDLE_ACCEPTED", "EXTERNAL_PROBE_PASSED", "ACTIVE"].includes(failed.step);
    return {
      ok: false,
      status: "FORWARD_RECOVERY_REQUIRED",
      failed_step: failed.step,
      next_generation: forwardOnly ? generation + 1 : generation,
      rollback_allowed: false,
      completed_steps: [...completed],
      next_safe_action: forwardOnly
        ? "Create a forward recovery generation and rerun activation from safe material"
        : "Correct the failed activation input and retry the current generation",
      raw_private_key_returned: false,
      raw_dns01_value_returned: false,
    };
  }
  const nextStep = ACTIVATION_SAGA_STEPS.find((step) => !completed.has(step));
  return {
    ok: nextStep === undefined,
    status: nextStep ? "IN_PROGRESS" : "ACTIVE",
    completed_steps: [...completed],
    next_step: nextStep ?? null,
    next_generation: generation,
    rollback_allowed: false,
    next_safe_action: nextStep ? `Continue activation at ${nextStep}` : "Monitor active application and renewal automation",
    raw_private_key_returned: false,
    raw_dns01_value_returned: false,
  };
}

export async function recordApplicationProbeResult(pool, applicationId, input = {}, authentication = {}) {
  if (!validProbeAuthentication(authentication)) {
    return { statusCode: 401, body: { error: "authenticated probe evidence is required" } };
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const appResult = await client.query(
      "SELECT * FROM applications WHERE id = $1 FOR UPDATE",
      [applicationId],
    );
    if (appResult.rowCount === 0) {
      await client.query("ROLLBACK");
      return { statusCode: 404, body: { error: "application not found" } };
    }

    const app = appResult.rows[0];
    const lifecycle = await evaluateLifecyclePrerequisites(client, app, input, authentication);
    const probeEvaluation = evaluateProbeResult(app, input);
    const failures = [...new Set([...lifecycle.failures, ...probeEvaluation.failures])];
    const evaluation = {
      ok: failures.length === 0,
      status: failures.length === 0 ? ACTIVATION_STATUS.ACTIVE : ACTIVATION_STATUS.FAILED,
      failures,
    };
    const evidence = safeProbeEvidence(input, evaluation);

    await client.query(
      `INSERT INTO probe_evidence (
        application_id, generation, probe_id, correlation_id, request_digest,
        observed_at, decision, evidence
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        app.id,
        app.current_generation,
        authentication.probe_id,
        authentication.correlation_id,
        authentication.request_digest,
        authentication.observed_at,
        evaluation.ok ? "ACCEPTED" : "REJECTED",
        evidence,
      ],
    );
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'independent_probe', $3, $4, $5)`,
      [
        app.id,
        app.current_generation,
        evaluation.ok ? ACTIVATION_STATUS.EXTERNAL_PROBE_PASSED : ACTIVATION_STATUS.FAILED,
        evidence,
        authentication.correlation_id,
      ],
    );
    if (evaluation.ok) {
      await client.query(
        `INSERT INTO application_activation_events (
          application_id, generation, event_type, status, evidence, correlation_id
         )
         VALUES ($1, $2, 'application_activation', 'ACTIVE', $3, $4)`,
        [app.id, app.current_generation, evidence, authentication.correlation_id],
      );
      await client.query(
        `UPDATE applications
         SET status = 'ACTIVE', last_probe_at = now(), last_probe_status = 'PASS',
             last_probe_summary = $2, updated_at = now()
         WHERE id = $1`,
        [app.id, evidence],
      );
      await client.query(
        `UPDATE application_generations
         SET status = 'ACTIVE'
         WHERE application_id = $1 AND generation = $2`,
        [app.id, app.current_generation],
      );
    } else {
      await client.query(
        `UPDATE applications
         SET last_probe_at = now(), last_probe_status = 'FAIL',
             last_probe_summary = $2, updated_at = now()
         WHERE id = $1`,
        [app.id, evidence],
      );
    }
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.probe_recorded', $1, $2, $3, $4)`,
      [
        `probe:${authentication.probe_id}`,
        authentication.correlation_id,
        app.id,
        {
          status: evaluation.status,
          generation: app.current_generation,
          failures: evaluation.failures,
          request_digest: authentication.request_digest,
        },
      ],
    );
    await client.query("COMMIT");
    const bindingFailure = evaluation.failures.some((failure) => [
      "application_domain_mismatch",
      "application_generation_mismatch",
      "correlation_id_mismatch",
      "application_lifecycle_not_ready",
      "application_generation_not_ready",
      "issued_certificate_missing",
      "served_certificate_serial_mismatch",
      "gateway_runtime_ack_missing",
      "gateway_runtime_ack_generation_mismatch",
      "gateway_runtime_ack_domain_mismatch",
      "xds_runtime_ack_mismatch",
      "sds_runtime_ack_mismatch",
      "policy_bundle_missing",
    ].includes(failure));
    return {
      statusCode: evaluation.ok ? 202 : bindingFailure ? 409 : 422,
      body: {
        activation: {
          application_id: app.id,
          generation: app.current_generation,
          status: evaluation.status,
          probe_result: evaluation.ok ? "PASS" : "FAIL",
          failures: evaluation.failures,
          correlation_id: authentication.correlation_id,
        },
      },
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    if (error?.code === "23505") {
      return { statusCode: 409, body: { error: "probe evidence was already recorded" } };
    }
    throw error;
  } finally {
    client.release();
  }
}

async function evaluateLifecyclePrerequisites(client, app, input, authentication) {
  const failures = [];
  if (!["DNS_OBSERVED", "ACTIVE"].includes(app.status)) {
    failures.push("application_lifecycle_not_ready");
  }
  if (input.correlation_id !== authentication.correlation_id) {
    failures.push("correlation_id_mismatch");
  }

  const generationResult = await client.query(
    `SELECT status, desired_state
     FROM application_generations
     WHERE application_id = $1 AND generation = $2`,
    [app.id, app.current_generation],
  );
  const generation = generationResult.rows[0];
  const generationStatus = generation?.status;
  if (!["DNS_OBSERVED", "ACTIVE"].includes(generationStatus)) {
    failures.push("application_generation_not_ready");
  }
  failures.push(...evaluateGatewayRuntimeAckBinding(generation?.desired_state, app, input));

  const certificateResult = await client.query(
    `SELECT serial_number, fingerprint, not_after
     FROM certificate_versions
     WHERE application_id = $1
       AND application_generation = $2
       AND status IN ('ISSUED', 'DEPLOYED')
       AND not_after > now()
     ORDER BY issued_at DESC
     LIMIT 1`,
    [app.id, app.current_generation],
  );
  const certificate = certificateResult.rows[0];
  if (!certificate) {
    failures.push("issued_certificate_missing");
  } else if (normalizeSerial(input.gateway_certificate?.serial_number) !== normalizeSerial(certificate.serial_number)) {
    failures.push("served_certificate_serial_mismatch");
  }

  if (backendTransportMode(app) === "MTLS") {
    const policyResult = await client.query(
      `SELECT bundle_version, digest, contains_live_opa_evidence
       FROM policy_bundle_versions
       WHERE status = 'ACCEPTED'
         AND (expires_at IS NULL OR expires_at > now())
       ORDER BY accepted_at DESC NULLS LAST, created_at DESC
       LIMIT 1`,
    );
    if (policyResult.rowCount === 0) {
      failures.push("policy_bundle_missing");
    }
  }
  return { failures };
}

function evaluateGatewayRuntimeAckBinding(desiredState = {}, app = {}, input = {}) {
  const failures = [];
  const ack = desiredState?.gateway_runtime_ack;
  if (!gatewayRuntimeAckAcknowledged(ack)) {
    return ["gateway_runtime_ack_missing"];
  }
  if (Number(ack.generation) !== Number(app.current_generation)) {
    failures.push("gateway_runtime_ack_generation_mismatch");
  }
  if (ack.application_domain !== app.domain) {
    failures.push("gateway_runtime_ack_domain_mismatch");
  }
  const expectedXdsVersion = ack.xds?.expected_snapshot_version;
  const observedXdsVersions = [
    input.xds?.version,
    input.xds?.listener_ack_version,
    input.xds?.route_ack_version,
    input.xds?.cluster_ack_version,
    input.xds?.endpoint_ack_version,
  ];
  if (!expectedXdsVersion || observedXdsVersions.some((version) => version !== expectedXdsVersion)) {
    failures.push("xds_runtime_ack_mismatch");
  }
  const expectedSdsVersion = ack.sds?.expected_gateway_secret_version;
  if (!expectedSdsVersion || input.sds?.gateway_secret_version !== expectedSdsVersion) {
    failures.push("sds_runtime_ack_mismatch");
  }
  return failures;
}

function gatewayRuntimeAckAcknowledged(ack = {}) {
  return ack?.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED
    && ack?.xds?.acknowledged === true
    && ack?.sds?.acknowledged === true;
}

function validProbeAuthentication(authentication) {
  return typeof authentication.probe_id === "string"
    && typeof authentication.correlation_id === "string"
    && typeof authentication.request_digest === "string"
    && /^[a-f0-9]{64}$/.test(authentication.request_digest)
    && Number.isFinite(Date.parse(authentication.observed_at));
}

function normalizeSerial(value) {
  return String(value ?? "").replaceAll(":", "").toLowerCase();
}

function requiredProbeChecks(app = {}) {
  return backendTransportMode(app) === "MTLS"
    ? [...COMMON_REQUIRED_PASS_CHECKS, ...MTLS_REQUIRED_PASS_CHECKS]
    : COMMON_REQUIRED_PASS_CHECKS;
}

function backendTransportMode(app = {}) {
  const mode = String(app.backend_transport_mode ?? "").trim().toUpperCase().replaceAll("-", "_");
  if (["HTTP_LEGACY", "HTTPS", "MTLS"].includes(mode)) {
    return mode;
  }
  const scheme = String(app.backend_scheme ?? "").trim().toLowerCase();
  if (scheme === "http") {
    return "HTTP_LEGACY";
  }
  return "MTLS";
}

function expectedGatewayClientSubject(app = {}) {
  const gatewayCluster = String(app.gateway_cluster ?? "gateway-a").trim().toLowerCase();
  return `${gatewayCluster}.hexshield.test`;
}

export async function getApplicationActivation(pool, applicationId) {
  const app = await findApplication(pool, applicationId);
  if (!app) {
    return null;
  }
  const result = await pool.query(
    `SELECT *
     FROM application_activation_events
     WHERE application_id = $1
     ORDER BY created_at ASC`,
    [applicationId],
  );
  return {
    application_id: app.id,
    domain: app.domain,
    status: app.status,
    current_generation: app.current_generation,
    last_probe_at: app.last_probe_at,
    last_probe_status: app.last_probe_status,
    last_probe_summary: app.last_probe_summary,
    last_backend_health_at: app.last_backend_health_at,
    last_backend_health_status: app.last_backend_health_status,
    last_backend_health_summary: app.last_backend_health_summary,
    timeline: result.rows.map(mapActivationEvent),
    components: activationComponentSummary(app, result.rows),
    next_safe_action: activationNextSafeAction(app.status, result.rows, app.current_generation),
  };
}

export async function listApplicationActivations(pool, options = {}) {
  const page = await listApplications(pool, options);
  const applicationIds = page.applications.map((application) => application.id);
  if (applicationIds.length === 0) {
    return { activations: [], pagination: page.pagination };
  }
  const result = await pool.query(
    `SELECT *
     FROM application_activation_events
     WHERE application_id = ANY($1::uuid[])
     ORDER BY application_id, created_at ASC`,
    [applicationIds],
  );
  const eventsByApplication = new Map();
  for (const row of result.rows) {
    const events = eventsByApplication.get(row.application_id) ?? [];
    events.push(row);
    eventsByApplication.set(row.application_id, events);
  }
  return {
    activations: page.applications.map((app) => {
      const events = eventsByApplication.get(app.id) ?? [];
      return {
        application_id: app.id,
        domain: app.domain,
        status: app.status,
        current_generation: app.current_generation,
        last_probe_at: app.last_probe_at,
        last_probe_status: app.last_probe_status,
        last_probe_summary: app.last_probe_summary,
        last_backend_health_at: app.last_backend_health_at,
        last_backend_health_status: app.last_backend_health_status,
        last_backend_health_summary: app.last_backend_health_summary,
        timeline: events.map(mapActivationEvent),
        components: activationComponentSummary(app, events),
        next_safe_action: activationNextSafeAction(app.status, events, app.current_generation),
      };
    }),
    pagination: page.pagination,
  };
}

function activationComponentSummary(app, events = []) {
  const dns = latestDnsEvent(events, app.current_generation);
  const certificate = latestEvent(events, [
    "gateway_certificate_sds_ack",
    "certificate_issued",
    "certificate_waiting_dns",
    "certificate_failed",
  ], app.current_generation);
  const gateway = latestEvent(events, [
    "gateway_runtime_ack",
    "gateway_certificate_sds_ack",
    "gateway_deployment_delivery",
    "gateway_deployment_plan",
    "gateway_removal_ack",
    "gateway_deployment_removal_delivery",
    "gateway_deployment_removal",
  ], app.current_generation);
  const backend = latestEvent(events, ["backend_health_check"], app.current_generation);
  const probe = latestEvent(events, ["application_activation", "independent_probe"], app.current_generation);
  return {
    dns: componentState({
      component: "dns",
      event: dns,
      fallbackStatus: app.status === "DNS_OBSERVED" || app.status === "ACTIVE" ? "DNS_OBSERVED" : "PENDING",
      pendingStatus: "PENDING",
      nextSafeAction: dnsNextSafeAction(dns, app.status),
    }),
    certificate: componentState({
      component: "certificate",
      event: certificate,
      fallbackStatus: "PENDING",
      pendingStatus: "PENDING",
      statusDetail: certificateComponentStatusDetail(certificate),
      nextSafeAction: certificateNextSafeAction(certificate),
    }),
    gateway: componentState({
      component: "gateway",
      event: gateway,
      fallbackStatus: "PENDING",
      pendingStatus: "PENDING",
      statusDetail: gatewayComponentStatusDetail(gateway),
      nextSafeAction: gatewayComponentNextSafeAction(gateway, app.status),
    }),
    backend_health: componentState({
      component: "backend_health",
      event: backend,
      fallbackStatus: app.last_backend_health_status ?? "PENDING",
      pendingStatus: "PENDING",
      nextSafeAction: backendNextSafeAction(app.last_backend_health_status ?? backend?.status),
    }),
    probe: componentState({
      component: "probe",
      event: probe,
      fallbackStatus: app.last_probe_status ?? "PENDING",
      pendingStatus: "PENDING",
      nextSafeAction: probeNextSafeAction(app.last_probe_status ?? probe?.status),
    }),
  };
}

function componentState({ component, event, fallbackStatus, pendingStatus, statusDetail = null, nextSafeAction }) {
  return {
    component,
    status: event?.status ?? fallbackStatus ?? pendingStatus,
    status_detail: statusDetail,
    generation: event?.generation ?? null,
    event_type: event?.event_type ?? null,
    correlation_id: event?.correlation_id ?? null,
    observed_at: event?.created_at ?? null,
    next_safe_action: nextSafeAction,
  };
}

function latestEvent(events = [], eventTypes = [], currentGeneration = null) {
  const allowed = new Set(eventTypes);
  let candidates = events.filter((event) => allowed.has(event.event_type));
  const generation = Number(currentGeneration);
  if (Number.isInteger(generation) && generation > 0) {
    candidates = candidates.filter((event) => Number(event.generation) === generation);
  }
  return candidates.at(-1) ?? null;
}

function latestDnsEvent(events = [], currentGeneration = null) {
  let indexedDnsEvents = events
    .map((event, index) => ({ event, index }))
    .filter(({ event }) => (
      event.event_type === "hexdns_application_record_observation" ||
      event.event_type === "hexdns_application_record_request" ||
      event.event_type === "manual_dns_observation" ||
      event.event_type === "manual_dns_request" ||
      event.event_type === "hexdns_application_record_cleanup"
    ));
  const generation = Number(currentGeneration);
  if (Number.isInteger(generation) && generation > 0) {
    const currentGenerationEvents = indexedDnsEvents.filter(({ event }) => Number(event.generation) === generation);
    if (currentGenerationEvents.length > 0) {
      indexedDnsEvents = currentGenerationEvents;
    }
  }
  if (indexedDnsEvents.length === 0) {
    return null;
  }

  const latestCleanup = indexedDnsEvents
    .filter(({ event }) => event.event_type === "hexdns_application_record_cleanup")
    .at(-1);
  const latestObserved = indexedDnsEvents
    .filter(({ event }) => (
      (event.event_type === "hexdns_application_record_observation" || event.event_type === "manual_dns_observation") &&
      event.status === "DNS_OBSERVED"
    ))
    .at(-1);
  const latestHexDnsGate = indexedDnsEvents
    .filter(({ event }) => event.event_type === "hexdns_application_record_request" && event.status === "FAILED")
    .at(-1);
  const latestHexDnsProgress = indexedDnsEvents
    .filter(({ event }) => (
      (event.event_type === "hexdns_application_record_request" && event.status !== "FAILED") ||
      event.event_type === "hexdns_application_record_observation"
    ))
    .at(-1);

  if (latestCleanup && (!latestHexDnsGate || isIndexedEventAfter(latestCleanup, latestHexDnsGate))) {
    return latestCleanup.event;
  }
  if (latestObserved && (!latestHexDnsGate || isIndexedEventAfter(latestObserved, latestHexDnsGate))) {
    return latestObserved.event;
  }
  if (latestHexDnsProgress && (!latestHexDnsGate || isIndexedEventAfter(latestHexDnsProgress, latestHexDnsGate))) {
    return latestHexDnsProgress.event;
  }
  if (latestHexDnsGate) {
    return latestHexDnsGate.event;
  }
  return indexedDnsEvents.at(-1).event;
}

function isIndexedEventAfter(left, right) {
  const leftTime = Date.parse(left.event.created_at ?? "");
  const rightTime = Date.parse(right.event.created_at ?? "");
  if (Number.isFinite(leftTime) && Number.isFinite(rightTime) && leftTime !== rightTime) {
    return leftTime > rightTime;
  }
  return left.index > right.index;
}

function dnsNextSafeAction(event, applicationStatus) {
  if (event?.status === "DNS_OBSERVED" || applicationStatus === "DNS_OBSERVED" || applicationStatus === "ACTIVE") {
    return "DNS is observed; continue certificate, gateway, and probe verification";
  }
  const hexDnsGateAction = hexDnsApplicationRecordGateNextSafeAction(event);
  if (hexDnsGateAction) {
    return hexDnsGateAction;
  }
  if (event?.event_type === "hexdns_application_record_request") {
    return "Wait for HexDNS authoritative application-record observation";
  }
  if (event?.event_type === "hexdns_application_record_observation") {
    return event.status === "WAITING_HEXDNS_AGENT"
      ? "Wait for HexDNS agent delivery and authoritative application-record observation"
      : "Wait for HexDNS authoritative application-record observation";
  }
  if (event?.event_type === "manual_dns_request") {
    return "Apply the generated DNS record and record trusted authoritative observation";
  }
  if (event?.event_type === "hexdns_application_record_cleanup") {
    return event.status === "HEXDNS_APPLICATION_RECORD_RELEASED"
      ? "Application DNS record was released"
      : "Complete scoped HexDNS application-record cleanup";
  }
  return "Request application DNS or run reconciliation";
}

function certificateNextSafeAction(event) {
  if (event?.event_type === "gateway_certificate_sds_ack" && event.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED) {
    return "Certificate is served through SDS; continue independent probe verification";
  }
  if (event?.event_type === "certificate_issued") {
    return "Deploy issued certificate through SDS and reconcile gateway ACK";
  }
  if (event?.event_type === "certificate_waiting_dns" || event?.status === "CERTIFICATE_WAITING_DNS") {
    return "Wait for application DNS to be observed before issuing the certificate";
  }
  if (event?.status === "FAILED") {
    const externalGate = event.evidence?.failure?.external_gate;
    if (externalGate === "hexdns_dns01_change_set_publication_required") {
      return "Enable a HexDNS DNS-01 publication path compatible with managed zone change sets, then retry certificate issuance";
    }
    if (externalGate === "hexdns_agent_dns01_publication") {
      return "Enable HexDNS DNS-01 agent publication, then retry certificate issuance";
    }
    return "Fix certificate issuance failure and retry reconciliation";
  }
  return "Wait for automatic certificate issuance and SDS delivery";
}

function certificateComponentStatusDetail(event) {
  if (event?.event_type === "gateway_certificate_sds_ack" && event.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED) {
    return "Certificate served through SDS";
  }
  if (event?.status === "FAILED") {
    const externalGate = event.evidence?.failure?.external_gate;
    if (externalGate === "hexdns_dns01_change_set_publication_required") {
      return "HexDNS DNS-01 publication required";
    }
    if (externalGate === "hexdns_agent_dns01_publication") {
      return "HexDNS DNS-01 agent publication required";
    }
    return "Certificate issuance failed";
  }
  return null;
}

function gatewayComponentStatusDetail(event) {
  if (!event) {
    return null;
  }
  if (event.event_type === "gateway_runtime_ack" && event.status === GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING) {
    const evidence = event.evidence ?? {};
    const xdsAcknowledged = evidence.xds?.acknowledged === true;
    const sdsAcknowledged = evidence.sds?.acknowledged === true;
    if (xdsAcknowledged && !sdsAcknowledged) {
      return "xDS accepted; certificate SDS pending";
    }
    if (!xdsAcknowledged && sdsAcknowledged) {
      return "SDS accepted; xDS ACK pending";
    }
    return "xDS/SDS ACK pending";
  }
  if (event.event_type === "gateway_certificate_sds_ack" && event.status === GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING) {
    return "Certificate SDS ACK pending";
  }
  if (event.event_type === "gateway_certificate_sds_ack" && event.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED) {
    return "xDS and certificate SDS ACK reconciled";
  }
  return null;
}

function gatewayComponentNextSafeAction(event, applicationStatus) {
  if (event?.event_type === "gateway_removal_ack" && event.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED) {
    return "Application is removed from gateway runtime";
  }
  if ((event?.event_type === "gateway_runtime_ack" || event?.event_type === "gateway_certificate_sds_ack") && event.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED) {
    return "Gateway runtime acknowledged; continue probe verification";
  }
  if (event?.event_type === "gateway_runtime_ack" && event.status === GATEWAY_DEPLOYMENT_STATUS.ACK_PENDING) {
    if (event.evidence?.xds?.acknowledged === true && event.evidence?.sds?.acknowledged !== true) {
      return "xDS route is acknowledged; wait for certificate issuance and SDS secret ACK";
    }
    return "Poll xDS and SDS runtime state until gateway ACK is reconciled";
  }
  if (event?.event_type === "gateway_deployment_delivery") {
    return "Poll xDS and SDS runtime state until gateway ACK is reconciled";
  }
  if (event?.event_type === "gateway_deployment_plan") {
    return "Deliver planned gateway state to xDS and SDS";
  }
  if (applicationStatus === "DISABLED" || applicationStatus === "DELETED") {
    return "Remove application from gateway runtime";
  }
  return "Plan and deliver gateway runtime state";
}

function backendNextSafeAction(status) {
  if (status === "PASS" || status === "BACKEND_HEALTHY") {
    return "Backend health is passing";
  }
  if (status === "FAIL" || status === "BACKEND_UNREACHABLE") {
    return "Fix backend URL, port, or health path and reconcile";
  }
  return "Run backend health verification";
}

function probeNextSafeAction(status) {
  if (status === "PASS" || status === "ACTIVE" || status === ACTIVATION_STATUS.EXTERNAL_PROBE_PASSED) {
    return "Probe passed; monitor renewal and runtime health";
  }
  if (status === "FAIL" || status === "FAILED") {
    return "Review probe failures and rerun after remediation";
  }
  return "Run independent probe after DNS, certificate, and gateway prerequisites pass";
}

function activationNextSafeAction(status, events, currentGeneration = null) {
  if (status === "ACTIVE") {
    return "Monitor the active application and keep renewal/probe automation running";
  }
  if (status === "DISABLED" || status === "DELETED") {
    const removalAck = latestGatewayRemovalAck(events);
    const cleanup = latestHexDnsApplicationRecordCleanup(events);
    const prefix = status === "DELETED" ? "Application deleted" : "Application disabled";
    if (removalAck?.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED) {
      if (status === "DELETED" && cleanup?.status === "HEXDNS_APPLICATION_RECORD_RELEASED") {
        return "Application removed from gateway runtime and DNS record released";
      }
      if (status === "DELETED" && cleanup?.status === "BLOCKED_EXTERNAL") {
        return "Application removed from gateway runtime; complete external HexDNS record cleanup";
      }
      return `${prefix} and removed from gateway runtime`;
    }
    if (removalAck) {
      return "Wait for xDS and SDS runtime removal ACK reconciliation";
    }
    if (events.some((event) => event.event_type === "gateway_deployment_removal_delivery")) {
      return "Poll xDS and SDS runtime state until gateway removal ACK evidence is reconciled";
    }
    if (events.some((event) => event.event_type === "gateway_deployment_removal")) {
      return "Deliver gateway removal to xDS and SDS";
    }
    return "Run application reconciliation to remove gateway runtime state";
  }
  const unresolvedHexDnsGateAction = hexDnsApplicationRecordGateNextSafeAction(latestDnsEvent(events, currentGeneration));
  if (unresolvedHexDnsGateAction) {
    return unresolvedHexDnsGateAction;
  }
  if (status === "DNS_MANUAL_ACTION_REQUIRED") {
    return "Apply the generated DNS record through HexDNS, then record independent authoritative DNS observation";
  }
  if (status === "WAITING_HEXDNS_AGENT") {
    return "Wait for HexDNS agent delivery and authoritative application-record observation";
  }
  if (status === "WAITING_AUTHORITATIVE_VERIFICATION") {
    return "Wait for HexDNS authoritative application-record observation";
  }
  const certificateEvent = latestEvent(events, [
    "gateway_certificate_sds_ack",
    "certificate_issued",
    "certificate_waiting_dns",
    "certificate_failed",
  ], currentGeneration);
  if (certificateEvent?.status === "FAILED") {
    return certificateNextSafeAction(certificateEvent);
  }
  if (status === "BACKEND_UNREACHABLE") {
    return "Fix the backend URL, port, or health endpoint, then reconcile the application";
  }
  if (status === "CERTIFICATE_ISSUED") {
    return "Continue DNS and gateway reconciliation before running the independent probe";
  }
  const failedProbeFailures = latestFailedActivationFailures(events);
  if (failedProbeFailures.includes("policy_bundle_missing")) {
    return "Accept a signed OPA policy bundle before rerunning the independent probe";
  }
  if (failedProbeFailures.some((failure) => failure.startsWith("gateway_runtime_ack") || failure.endsWith("_runtime_ack_mismatch"))) {
    return "Reconcile xDS and SDS runtime ACK evidence before rerunning the independent probe";
  }
  if (failedProbeFailures.includes("served_certificate_serial_mismatch") || failedProbeFailures.includes("issued_certificate_missing")) {
    return "Issue and deploy the expected certificate before rerunning the independent probe";
  }
  const hexDnsGateAction = hexDnsApplicationRecordGateNextSafeAction(latestDnsEvent(events, currentGeneration));
  if (hexDnsGateAction) {
    return hexDnsGateAction;
  }
  if (status === "DNS_OBSERVED") {
    const gatewayAck = latestGatewayRuntimeAck(events);
    if (gatewayAck?.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED) {
      return "Run the independent probe before marking the application active";
    }
    if (gatewayAck) {
      return "Wait for xDS and SDS runtime ACK reconciliation before running the independent probe";
    }
    if (events.some((event) => event.event_type === "gateway_deployment_delivery")) {
      return "Poll xDS and SDS runtime state until Envoy ACK evidence is reconciled";
    }
    return "Continue certificate and gateway activation before running the independent probe";
  }
  if (events.some((event) => event.status === "FAILED")) {
    return "Review probe evidence and fix the gateway or backend path";
  }
  return "Run the independent probe before marking the application active";
}

function hexDnsApplicationRecordGateNextSafeAction(event) {
  if (event?.event_type !== "hexdns_application_record_request" || event.status !== "FAILED") {
    return null;
  }
  const externalGate = event.evidence?.failure?.external_gate;
  if (externalGate === "hexdns_zone_required") {
    return "Create the HexDNS zone for this hostname, then retry application DNS";
  }
  if (externalGate === "hexdns_zone_change_sets_required") {
    return "Enable HexDNS zone change sets, then retry application DNS";
  }
  if (externalGate === "hexdns_zone_soa_required") {
    return "Initialize the HexDNS zone SOA desired state, then retry application DNS";
  }
  return "Fix the HexDNS application-record external gate, then retry application DNS";
}

function latestGatewayRuntimeAck(events = []) {
  return events.filter((event) => (
    event.event_type === "gateway_runtime_ack" ||
    event.event_type === "gateway_certificate_sds_ack"
  )).at(-1);
}

function latestGatewayRemovalAck(events = []) {
  return events.filter((event) => event.event_type === "gateway_removal_ack").at(-1);
}

function latestHexDnsApplicationRecordCleanup(events = []) {
  return events.filter((event) => event.event_type === "hexdns_application_record_cleanup").at(-1);
}

function latestHexDnsApplicationRecordRequest(events = []) {
  return events.filter((event) => event.event_type === "hexdns_application_record_request").at(-1);
}

function latestFailedActivationFailures(events = []) {
  const failed = events.filter((event) => event.status === "FAILED").at(-1);
  const failures = failed?.evidence?.failures;
  return Array.isArray(failures) ? failures.map((failure) => String(failure)) : [];
}

function safeProbeEvidence(input, evaluation) {
  return {
    result: evaluation.ok ? "PASS" : "FAIL",
    application_domain: safeProbeText(input.application_domain),
    generation: input.generation,
    status_code: input.status_code,
    backend_service: safeProbeText(input.backend_service),
    backend_client_subject: safeProbeText(input.backend_client_subject),
    gateway_certificate: {
      serial_number: safeProbeText(input.gateway_certificate?.serial_number),
      fingerprint256: safeProbeText(input.gateway_certificate?.fingerprint256),
      subject_alt_name: safeProbeText(input.gateway_certificate?.subject_alt_name),
      valid_to: safeProbeText(input.gateway_certificate?.valid_to),
    },
    xds: {
      version: safeProbeText(input.xds?.version),
      listener_ack_version: safeProbeText(input.xds?.listener_ack_version),
      route_ack_version: safeProbeText(input.xds?.route_ack_version),
      cluster_ack_version: safeProbeText(input.xds?.cluster_ack_version),
      endpoint_ack_version: safeProbeText(input.xds?.endpoint_ack_version),
    },
    sds: {
      gateway_secret_version: safeProbeText(input.sds?.gateway_secret_version),
      trust_bundle_version: safeProbeText(input.sds?.trust_bundle_version),
    },
    checks: {
      tls_ok: input.checks?.tls_ok === true,
      certificate_chain_ok: input.checks?.certificate_chain_ok === true,
      certificate_san_ok: input.checks?.certificate_san_ok === true,
      certificate_not_expired: input.checks?.certificate_not_expired === true,
      exact_sni_authority_ok: input.checks?.exact_sni_authority_ok === true,
      backend_mtls_authorized: input.checks?.backend_mtls_authorized === true,
      identity_headers_sanitized: input.checks?.identity_headers_sanitized === true,
      access_policy_authorized: input.checks?.access_policy_authorized === true,
      xds_generation_ok: input.checks?.xds_generation_ok === true,
      sds_secret_version_ok: input.checks?.sds_secret_version_ok === true,
    },
    failures: evaluation.failures,
  };
}

function safeProbeText(value) {
  if (value === null || value === undefined) {
    return null;
  }
  return redactSensitive(String(value)).slice(0, 512);
}

function safeSagaEvidence(evidence) {
  return {
    dns_state: evidence.dns_state ?? null,
    certificate_id: evidence.certificate_id ?? null,
    certificate_serial: evidence.certificate_serial ?? null,
    sds_version: evidence.sds_version ?? null,
    trust_bundle_version: evidence.trust_bundle_version ?? null,
    probe_result: evidence.probe_result ?? null,
    failure_code: evidence.failure_code ?? null,
  };
}

async function findApplication(pool, id) {
  const result = await pool.query("SELECT * FROM applications WHERE id = $1", [id]);
  return result.rowCount === 0 ? null : result.rows[0];
}

function mapActivationEvent(row) {
  return {
    id: row.id,
    application_id: row.application_id,
    generation: row.generation,
    event_type: row.event_type,
    status: row.status,
    evidence: row.evidence,
    correlation_id: row.correlation_id,
    created_at: row.created_at,
  };
}
