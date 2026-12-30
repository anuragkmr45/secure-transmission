#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { hostname } from "node:os";

import { createPool, runMigrations } from "../../internal/control-plane/db.js";
import {
  processRenewedCertificateGatewayAckEvent,
  processRenewedCertificateDeploymentEvent,
  processRenewalIssuanceEvent,
  processRenewalSchedulerOnce,
} from "../../internal/control-plane/certificate-lifecycle.js";
import {
  recordHexDnsApplicationRecordCleanupStatus,
  createManualDnsObserver,
  reconcileHexDnsApplicationRecord,
  recordManualDnsObservation,
  requestManualApplicationDns,
  requestHexDnsApplicationRecord,
} from "../../internal/control-plane/application-dns.js";
import { createBackendHealthClientFromEnv, runApplicationBackendHealthCheck } from "../../internal/control-plane/backend-health.js";
import { retireApplicationCertificatesForRemoval } from "../../internal/control-plane/certificates.js";
import {
  GATEWAY_DEPLOYMENT_STATUS,
  createGatewayRuntimeClientFromEnv,
  deliverApplicationGatewayDeployment,
  deliverApplicationGatewayRemoval,
  planApplicationGatewayDeployment,
  planApplicationGatewayRemoval,
  reconcileApplicationGatewayRuntimeAck,
  reconcileApplicationGatewayRemovalAck,
} from "../../internal/control-plane/gateway-deployment.js";
import { createCp2IssuerFromEnv } from "../../internal/control-plane/pki-issuer.js";
import { processOutboxOnce } from "../../internal/control-plane/worker.js";
import { createHexDnsApplicationRecordsClient } from "../../internal/integrations/hexdns/application-records.js";

const HEXDNS_APPLICATION_RECORD_RETRY_DELAY_MS = Number(process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORD_RETRY_DELAY_MS ?? 15_000);
const HEXDNS_APPLICATION_RECORD_MAX_ATTEMPTS = Number(process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORD_MAX_ATTEMPTS ?? 120);
const HEXDNS_APPLICATION_RECORD_PENDING_RETRY_DELAY_MS = Number(process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORD_PENDING_RETRY_DELAY_MS ?? 300_000);
const HEXDNS_APPLICATION_RECORD_PENDING_MAX_ATTEMPTS = Number(process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORD_PENDING_MAX_ATTEMPTS ?? 10_000);
const BACKEND_HEALTH_RETRY_DELAY_MS = Number(process.env.HEXSHIELD_BACKEND_HEALTH_RETRY_DELAY_MS ?? 15_000);
const BACKEND_HEALTH_MAX_ATTEMPTS = Number(process.env.HEXSHIELD_BACKEND_HEALTH_MAX_ATTEMPTS ?? 120);
const GATEWAY_RUNTIME_ACK_RETRY_DELAY_MS = Number(process.env.HEXSHIELD_GATEWAY_RUNTIME_ACK_RETRY_DELAY_MS ?? 300_000);
const GATEWAY_RUNTIME_ACK_MAX_ATTEMPTS = Number(process.env.HEXSHIELD_GATEWAY_RUNTIME_ACK_MAX_ATTEMPTS ?? 10_000);
const CP2_ISSUANCE_DISABLED_RETRY_DELAY_MS = Number(process.env.HEXSHIELD_CP2_ISSUANCE_DISABLED_RETRY_DELAY_MS ?? 300_000);
const CP2_ISSUANCE_DISABLED_MAX_ATTEMPTS = Number(process.env.HEXSHIELD_CP2_ISSUANCE_DISABLED_MAX_ATTEMPTS ?? 10_000);
const PROBE_RUN_RETRY_DELAY_MS = Number(process.env.HEXSHIELD_PROBE_RUN_RETRY_DELAY_MS ?? 15_000);
const PROBE_RUN_MAX_ATTEMPTS = Number(process.env.HEXSHIELD_PROBE_RUN_MAX_ATTEMPTS ?? 120);

export async function runWorkerOnce({
  pool = createPool(undefined, { purpose: "worker" }),
  handlers = createWorkerHandlers(pool),
  renewalsEnabled = process.env.HEXSHIELD_CP5_RENEWALS_ENABLED === "true",
  workerId = createWorkerId(),
} = {}) {
  await runMigrations(pool);
  return processWorkerCycle(pool, { handlers, renewalsEnabled, workerId });
}

export async function processWorkerCycle(
  pool,
  {
    handlers = createWorkerHandlers(pool),
    renewalsEnabled = process.env.HEXSHIELD_CP5_RENEWALS_ENABLED === "true",
    workerId = createWorkerId(),
  } = {},
) {
  if (renewalsEnabled && typeof handlers["certificate.renewal.requested"] !== "function") {
    throw new Error("HEXSHIELD_CP5_RENEWALS_ENABLED requires certificate renewal issuance handler configuration");
  }
  const outbox = await processOutboxOnce(pool, { handlers, workerId });
  if (!renewalsEnabled) {
    return outbox;
  }
  const renewals = await processRenewalSchedulerOnce(pool);
  return { ...outbox, renewal_jobs_selected: renewals.selected_count, renewal_jobs_skipped: renewals.skipped_count };
}

export async function runWorkerLoop({
  pool = createPool(undefined, { purpose: "worker" }),
  intervalMs = Number(process.env.HEXSHIELD_WORKER_INTERVAL_MS ?? 1000),
  handlers = createWorkerHandlers(pool),
  renewalsEnabled = process.env.HEXSHIELD_CP5_RENEWALS_ENABLED === "true",
  workerId = createWorkerId(),
  maxIterations = Number.POSITIVE_INFINITY,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  logger = console.log,
  processCycle = processWorkerCycle,
} = {}) {
  await runMigrations(pool);
  let stopped = false;
  const stop = () => {
    stopped = true;
  };
  process.once("SIGTERM", stop);
  process.once("SIGINT", stop);

  let iterations = 0;
  while (!stopped && iterations < maxIterations) {
    iterations += 1;
    const result = await processCycle(pool, { handlers, renewalsEnabled, workerId });
    if (result.processed > 0 || result.failed > 0 || result.lease_lost > 0 || result.renewal_jobs_selected > 0) {
      logger(JSON.stringify({ worker: "hexshield-worker", ...result }));
    }
    await sleep(intervalMs);
  }
}

function createWorkerId() {
  return `${hostname()}:${process.pid}:${randomUUID()}`;
}

export function createWorkerHandlers(pool, {
  applicationRecordsClient = createHexDnsApplicationRecordsClient(),
  manualDnsObserver = createManualDnsObserver(process.env),
  backendHealthClient = createBackendHealthClientFromEnv(),
  gatewayRuntimeClient = createGatewayRuntimeClientFromEnv(),
  probeRunClient = createProbeRunClientFromEnv(),
  sdsRenewalClient = null,
  issuer = null,
  certificateHandlersEnabled = process.env.HEXSHIELD_CP2_ISSUANCE_ENABLED === "true",
  certificateIssuanceDisabledRetryDelayMs = CP2_ISSUANCE_DISABLED_RETRY_DELAY_MS,
  certificateIssuanceDisabledMaxAttempts = CP2_ISSUANCE_DISABLED_MAX_ATTEMPTS,
} = {}) {
  const handlers = {
    "application.registered": createApplicationRegisteredHandler(pool, { applicationRecordsClient, manualDnsObserver, backendHealthClient, gatewayRuntimeClient }),
    "application.disabled": createApplicationRemovedHandler(pool, { gatewayRuntimeClient }),
    "application.deleted": createApplicationRemovedHandler(pool, { applicationRecordsClient, gatewayRuntimeClient }),
    "hexdns.application_record.reconcile": createHexDnsApplicationRecordReconcileHandler(pool, applicationRecordsClient, { probeRunClient }),
  };
  if (certificateHandlersEnabled !== true) {
    return {
      ...handlers,
      "certificate.requested": createCertificateIssuanceDisabledHandler({
        retryDelayMs: certificateIssuanceDisabledRetryDelayMs,
        maxAttempts: certificateIssuanceDisabledMaxAttempts,
      }),
    };
  }
  const certificateIssuer = issuer ?? createCp2IssuerFromEnv();
  const renewalDeploymentClient = sdsRenewalClient ?? createSdsRenewalDeploymentClientFromEnv();
  return {
    ...handlers,
    "certificate.requested": async (event, context) => {
      const requestId = event.payload.certificate_request_id;
      const dnsReadiness = await getCertificateApplicationDnsReadiness(pool, event);
      if (!dnsReadiness.ready) {
        await context.runSideEffectOnce(`certificate.wait_for_dns:${requestId}`, () => (
          recordCertificateWaitingForDns(pool, event, dnsReadiness)
        ));
        return;
      }
      const issued = await context.runSideEffectOnce(`certificate.issue:${requestId}`, (sideEffect) => (
        certificateIssuer.issueRequest(pool, requestId, sideEffect)
      ));
      const certificate = issued.value?.certificate ?? await findIssuedCertificateForRequest(pool, requestId);
      if (renewalDeploymentClient?.enabled === true && certificate?.id) {
        await context.runSideEffectOnce(`certificate.initial.deploy:${certificate.id}`, () => (
          processRenewedCertificateDeploymentEvent(pool, {
            aggregate_id: certificate.id,
            payload: {
              new_certificate_id: certificate.id,
              certificate_request_id: requestId,
              application_id: certificate.application_id ?? event.payload.application_id ?? null,
              application_generation: certificate.application_generation ?? event.payload.application_generation ?? event.payload.generation ?? null,
              correlation_id: event.payload.correlation_id ?? certificate.correlation_id ?? null,
              gateway_secret_name: gatewaySecretNameFromCertificate(certificate),
              require_gateway_ack: true,
            },
          }, { sdsClient: renewalDeploymentClient })
        ));
      }
    },
    "certificate.renewal.requested": async (event, context) => {
      const requestId = event.payload.certificate_request_id ?? event.payload.renewal_job_id;
      await context.runSideEffectOnce(`certificate.renewal.issue:${requestId}`, (sideEffect) => (
        processRenewalIssuanceEvent(pool, event, { issuer: certificateIssuer, workerContext: sideEffect })
      ));
    },
    "certificate.renewal.deployment_requested": async (event, context) => {
      const certificateId = event.payload.new_certificate_id ?? event.aggregate_id;
      await context.runSideEffectOnce(`certificate.renewal.deploy:${certificateId}`, () => (
        processRenewedCertificateDeploymentEvent(pool, event, { sdsClient: renewalDeploymentClient })
      ));
    },
    "certificate.renewal.gateway_ack_reconcile_requested": async (event, context) => {
      const certificateId = event.payload.new_certificate_id ?? event.aggregate_id;
      const expectedVersion = event.payload.expected_sds_version ?? "unknown";
      let ack = await context.runSideEffectOnce(`certificate.renewal.ack:${certificateId}:${expectedVersion}`, () => (
        processRenewedCertificateGatewayAckEvent(pool, event, { sdsClient: renewalDeploymentClient })
      ));
      if (ack.skipped === true) {
        ack = await context.runSideEffectOnce(`certificate.renewal.ack.verify:${certificateId}:${expectedVersion}`, () => (
          processRenewedCertificateGatewayAckEvent(pool, event, { sdsClient: renewalDeploymentClient })
        ));
      }
      if (probeRunClient?.enabled !== true) {
        return;
      }
      const probeTarget = probeTargetFromCertificateAck(event.payload, ack.value);
      await context.runSideEffectOnce(
        `probe.run:${probeTarget.applicationId}:${probeTarget.generation ?? "current"}`,
        () => runConfiguredApplicationProbe(probeRunClient, probeTarget),
      );
    },
  };
}

function createCertificateIssuanceDisabledHandler({ retryDelayMs, maxAttempts } = {}) {
  return async () => {
    const error = new Error("certificate issuance is disabled; set HEXSHIELD_CP2_ISSUANCE_ENABLED=true before processing certificate requests");
    error.code = "certificate_issuance_disabled";
    error.retryable = true;
    error.retryDelayMs = normalizePositiveInteger(retryDelayMs, 300_000);
    error.maxAttempts = normalizePositiveInteger(maxAttempts, 10_000);
    throw error;
  };
}

async function getCertificateApplicationDnsReadiness(pool, event) {
  const requestId = event.payload?.certificate_request_id;
  if (!requestId) {
    return { ready: true };
  }
  const result = await pool.query(
    `SELECT cr.id,
            cr.status AS request_status,
            cr.application_id,
            cr.application_generation,
            app.status AS application_status,
            gen.status AS generation_status
     FROM certificate_requests cr
     LEFT JOIN applications app ON app.id = cr.application_id
     LEFT JOIN application_generations gen
       ON gen.application_id = cr.application_id
      AND gen.generation = cr.application_generation
     WHERE cr.id = $1`,
    [requestId],
  );
  if (result.rowCount === 0) {
    return { ready: true };
  }
  const row = result.rows[0];
  if (String(row.request_status ?? "").startsWith("CANCELLED") || ["DISABLED", "DELETED"].includes(row.application_status)) {
    const error = new Error("certificate request is no longer eligible for issuance");
    error.code = "certificate_application_not_eligible";
    error.retryable = false;
    throw error;
  }
  if (isDnsReadyStatus(row.application_status) && isDnsReadyStatus(row.generation_status)) {
    return { ready: true, row };
  }
  return {
    ready: false,
    row,
    code: "application_dns_not_ready_for_certificate",
  };
}

async function recordCertificateWaitingForDns(pool, event, dnsReadiness) {
  const row = dnsReadiness.row ?? {};
  const requestId = event.payload?.certificate_request_id ?? row.id ?? null;
  const applicationId = row.application_id ?? event.payload?.application_id ?? null;
  const generation = Number(row.application_generation ?? event.payload?.application_generation ?? event.payload?.generation);
  if (!applicationId || !Number.isInteger(generation)) {
    const error = new Error("certificate DNS wait evidence is missing application identity");
    error.code = "certificate_dns_wait_identity_missing";
    error.retryable = false;
    throw error;
  }
  const correlationId = event.payload?.correlation_id ?? randomUUID();
  const evidence = {
    request_id: requestId,
    application_id: applicationId,
    generation,
    application_status: row.application_status ?? null,
    generation_status: row.generation_status ?? null,
    next_required_status: "DNS_OBSERVED",
    retrying_outbox_event: false,
  };
  await pool.query(
    `INSERT INTO application_activation_events (
      application_id, generation, event_type, status, evidence, correlation_id
     )
     VALUES ($1, $2, 'certificate_waiting_dns', 'CERTIFICATE_WAITING_DNS', $3, $4)`,
    [applicationId, generation, evidence, correlationId],
  );
  await pool.query(
    `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
     VALUES ('certificate.waiting_for_dns', 'worker', $1, $2, $3)`,
    [correlationId, applicationId, {
      request_id: requestId,
      generation,
      application_status: row.application_status ?? null,
      generation_status: row.generation_status ?? null,
      automatic_onboarding: true,
    }],
  );
}

function isDnsReadyStatus(status) {
  return status === "DNS_OBSERVED" || status === "ACTIVE";
}

function normalizePositiveInteger(value, fallback) {
  const number = Number(value);
  if (!Number.isFinite(number) || number < 1) {
    return fallback;
  }
  return Math.trunc(number);
}

async function findIssuedCertificateForRequest(pool, requestId) {
  if (!requestId) {
    return null;
  }
  const result = await pool.query(
    `SELECT *
     FROM certificate_versions
     WHERE request_id = $1
       AND status IN ('ISSUED', 'DEPLOYED')
     ORDER BY issued_at DESC, id DESC
     LIMIT 1`,
    [requestId],
  );
  return result.rowCount > 0 ? result.rows[0] : null;
}

function gatewaySecretNameFromCertificate(certificate) {
  const identity = String(certificate?.identity_id ?? certificate?.subject ?? "").trim().toLowerCase();
  return identity ? `${identity}/gateway-server` : undefined;
}

export function createSdsRenewalDeploymentClientFromEnv(env = process.env) {
  const enabled = String(env.HEXSHIELD_CP5_RENEWAL_SDS_DEPLOYMENT_ENABLED ?? env.HEXSHIELD_GATEWAY_RUNTIME_DELIVERY_ENABLED ?? "false").toLowerCase() === "true";
  if (!enabled) {
    return {
      enabled: false,
      async rotateRenewedCertificate() {
        throw Object.assign(new Error("renewed certificate SDS deployment is not configured"), {
          code: "renewed_certificate_sds_deployment_not_configured",
          retryable: true,
        });
      },
    };
  }
  const url = normalizeSdsRenewalDeploymentUrl(
    env.HEXSHIELD_SDS_RENEWED_CERTIFICATE_DEPLOYMENT_URL ?? "https://hexshield-sds:8087/rotate-renewed-certificate",
  );
  const servername = normalizeSdsRenewalServerName(
    env.HEXSHIELD_SDS_RENEWAL_SERVERNAME ?? env.HEXSHIELD_SDS_GATEWAY_SERVERNAME ?? url.hostname,
  );
  const tls = loadSdsRenewalDeploymentTls(env);
  return {
    enabled: true,
    async rotateRenewedCertificate(certificateVersion, options = {}) {
      return postRenewedCertificateDeployment(url, certificateVersion, tls, options, servername);
    },
    async getSdsState() {
      return getSdsRenewalDeploymentState(stateUrlFromSdsRenewalDeploymentUrl(url), tls, servername);
    },
  };
}

export function createApplicationRegisteredHandler(pool, {
  applicationRecordsClient = createHexDnsApplicationRecordsClient(),
  manualDnsObserver = null,
  backendHealthClient = createBackendHealthClientFromEnv(),
  gatewayRuntimeClient = createGatewayRuntimeClientFromEnv(),
} = {}) {
  return async (event, context) => {
    const applicationId = safeApplicationId(event.payload?.application_id ?? event.aggregate_id);
    const generation = event.payload?.generation;
    const correlationId = event.payload?.correlation_id;
    const previousGatewayCluster = optionalGatewayCluster(event.payload ?? {}, "previous_gateway_cluster");
    if (previousGatewayCluster) {
      await context.runSideEffectOnce(`gateway.deployment.relocate.remove.plan:${applicationId}:${generation ?? "current"}:${previousGatewayCluster}`, () => (
        planApplicationGatewayRemoval(pool, applicationId, {
          generation,
          actor: "worker",
          correlationId,
          gatewayClusterOverride: previousGatewayCluster,
        })
      ));
      if (gatewayRuntimeClient?.enabled === true) {
        await context.runSideEffectOnce(`gateway.deployment.relocate.remove.deliver:${applicationId}:${generation ?? "current"}:${previousGatewayCluster}`, () => (
          deliverApplicationGatewayRemoval(pool, applicationId, {
            generation,
            actor: "worker",
            correlationId,
            runtimeClient: gatewayRuntimeClient,
          })
        ));
        if (typeof gatewayRuntimeClient.getGatewayRuntimeState === "function") {
          await context.runSideEffectOnce(`gateway.deployment.relocate.remove.ack:${applicationId}:${generation ?? "current"}:${previousGatewayCluster}`, async () => {
            const runtimeState = await gatewayRuntimeClient.getGatewayRuntimeState(previousGatewayCluster);
            const result = await reconcileApplicationGatewayRemovalAck(pool, applicationId, {
              generation,
              actor: "worker",
              correlationId,
              xdsState: runtimeState.xds,
              sdsState: runtimeState.sds,
            });
            assertGatewayRemovalAckComplete(result);
            return result;
          });
        }
      }
    }
    if (applicationRecordsClient?.enabled === true) {
      const applicationRecordResult = await context.runSideEffectOnce(`hexdns.application_record.request:${applicationId}:${generation ?? "current"}`, async () => {
        const result = await requestHexDnsApplicationRecord(
          pool,
          applicationId,
          {
            application_generation: generation,
            cname_approved: true,
          },
          {
            "idempotency-key": `hexdns-application-record-${applicationId}-${generation ?? "current"}-${context.idempotencyKey}`,
            "x-correlation-id": correlationId,
          },
          {
            actor: "worker",
            applicationRecordsClient,
            serviceIdentity: "hexshield-worker",
          },
        );
        if (result.statusCode >= 400) {
          if (result.body?.retryable === false) {
            return result;
          }
          const error = new Error(result.body?.error ?? "HexDNS application-record request failed");
          error.code = result.body?.code ?? "hexdns_application_record_request_failed";
          error.statusCode = result.statusCode;
          error.retryable = result.body?.retryable !== false;
          throw error;
        }
        return result;
      });
      if (applicationRecordResult.value?.statusCode >= 400) {
        await runBackendHealthSideEffect({
          pool,
          context,
          applicationId,
          generation,
          correlationId,
          backendHealthClient,
          throwOnFailure: false,
        });
        return;
      }
    } else {
      await context.runSideEffectOnce(`manual_dns.request:${applicationId}:${generation ?? "current"}`, async () => {
        const result = await requestManualApplicationDns(
          pool,
          applicationId,
          {},
          {
            "idempotency-key": `manual-dns-onboarding-${applicationId}-${generation ?? "current"}-${context.idempotencyKey}`,
            "x-correlation-id": correlationId,
          },
          {
            actor: "worker",
          },
        );
        if (result.statusCode >= 400) {
          const error = new Error(result.body?.error ?? "manual DNS fallback request failed");
          error.code = result.body?.code ?? "manual_dns_fallback_request_failed";
          error.statusCode = result.statusCode;
          error.retryable = result.statusCode >= 500 || result.body?.retryable === true;
          throw error;
        }
        return result;
      });
      if (manualDnsObserver) {
        await context.runSideEffectOnce(`manual_dns.observe:${applicationId}:${generation ?? "current"}`, async () => {
          const result = await recordManualDnsObservation(
            pool,
            applicationId,
            {},
            {
              "idempotency-key": `manual-dns-observe-onboarding-${applicationId}-${generation ?? "current"}-${context.idempotencyKey}`,
              "x-correlation-id": correlationId,
            },
            {
              actor: "worker",
              observer: manualDnsObserver,
            },
          );
          if (result.statusCode >= 400) {
            const error = new Error(result.body?.error ?? "manual DNS observation failed");
            error.code = result.body?.code ?? "manual_dns_observation_failed";
            error.statusCode = result.statusCode;
            error.retryable = result.statusCode >= 500 || result.body?.retryable === true;
            throw error;
          }
          return result;
        });
      }
    }
    await runBackendHealthSideEffect({
      pool,
      context,
      applicationId,
      generation,
      correlationId,
      backendHealthClient,
      throwOnFailure: true,
    });
    await context.runSideEffectOnce(`gateway.deployment.plan:${applicationId}:${generation ?? "current"}`, () => (
      planApplicationGatewayDeployment(pool, applicationId, {
        generation,
        actor: "worker",
        correlationId,
      })
    ));
    if (gatewayRuntimeClient?.enabled !== true) {
      return;
    }
    await context.runSideEffectOnce(`gateway.deployment.deliver:${applicationId}:${generation ?? "current"}`, () => (
      deliverApplicationGatewayDeployment(pool, applicationId, {
        generation,
        actor: "worker",
        correlationId,
        runtimeClient: gatewayRuntimeClient,
      })
    ));
    if (typeof gatewayRuntimeClient.getGatewayRuntimeState !== "function") {
      return;
    }
    await context.runSideEffectOnce(`gateway.deployment.ack:${applicationId}:${generation ?? "current"}`, async () => {
      const runtimeState = await gatewayRuntimeClient.getGatewayRuntimeState();
      const result = await reconcileApplicationGatewayRuntimeAck(pool, applicationId, {
        generation,
        actor: "worker",
        correlationId,
        xdsState: runtimeState.xds,
        sdsState: runtimeState.sds,
      });
      assertGatewayRuntimeAckComplete(result);
      return result;
    });
  };
}

export function createApplicationRemovedHandler(pool, {
  applicationRecordsClient = createHexDnsApplicationRecordsClient(),
  gatewayRuntimeClient = createGatewayRuntimeClientFromEnv(),
} = {}) {
  return async (event, context) => {
    const applicationId = safeApplicationId(event.payload?.application_id ?? event.aggregate_id);
    const generation = event.payload?.generation;
    const previousGeneration = event.payload?.previous_generation;
    const correlationId = event.payload?.correlation_id;
    await context.runSideEffectOnce(`gateway.deployment.remove.plan:${applicationId}:${generation ?? "current"}`, () => (
      planApplicationGatewayRemoval(pool, applicationId, {
        generation,
        actor: "worker",
        correlationId,
      })
    ));
    if (event.topic === "application.deleted") {
      await context.runSideEffectOnce(`certificate.application_removed.cleanup:${applicationId}:${generation ?? "current"}`, async () => {
        const client = await pool.connect();
        try {
          await client.query("BEGIN");
          const result = await retireApplicationCertificatesForRemoval(client, applicationId, {
            actor: "worker",
            correlationId,
          });
          await client.query("COMMIT");
          return result;
        } catch (error) {
          await client.query("ROLLBACK").catch(() => {});
          throw error;
        } finally {
          client.release();
        }
      });
    }
    if (event.topic === "application.deleted" && applicationRecordsClient?.enabled === true) {
      await context.runSideEffectOnce(`hexdns.application_record.cleanup:${applicationId}:${previousGeneration ?? generation ?? "current"}`, () => (
        recordHexDnsApplicationRecordCleanupStatus(
          pool,
          applicationId,
          {
            application_generation: generation,
            previous_application_generation: previousGeneration,
          },
          {
            actor: "worker",
            applicationRecordsClient,
          },
        )
      ));
    }
    if (gatewayRuntimeClient?.enabled !== true) {
      return;
    }
    await context.runSideEffectOnce(`gateway.deployment.remove.deliver:${applicationId}:${generation ?? "current"}`, () => (
      deliverApplicationGatewayRemoval(pool, applicationId, {
        generation,
        actor: "worker",
        correlationId,
        runtimeClient: gatewayRuntimeClient,
      })
    ));
    if (typeof gatewayRuntimeClient.getGatewayRuntimeState !== "function") {
      return;
    }
    await context.runSideEffectOnce(`gateway.deployment.remove.ack:${applicationId}:${generation ?? "current"}`, async () => {
      const runtimeState = await gatewayRuntimeClient.getGatewayRuntimeState();
      const result = await reconcileApplicationGatewayRemovalAck(pool, applicationId, {
        generation,
        actor: "worker",
        correlationId,
        xdsState: runtimeState.xds,
        sdsState: runtimeState.sds,
      });
      assertGatewayRemovalAckComplete(result);
      return result;
    });
  };
}

async function runBackendHealthSideEffect({
  pool,
  context,
  applicationId,
  generation,
  correlationId,
  backendHealthClient,
  throwOnFailure,
}) {
  if (backendHealthClient?.enabled === false) {
    return null;
  }
  return context.runSideEffectOnce(`backend.health.check:${applicationId}:${generation ?? "current"}`, async () => {
    const result = await runApplicationBackendHealthCheck(pool, applicationId, {
      generation,
      actor: "worker",
      correlationId,
      backendHealthClient,
    });
    if (result.body?.backend_health?.status !== "PASS" && throwOnFailure) {
      const error = new Error("backend health check failed");
      error.code = result.body?.backend_health?.evidence?.error_code ?? "backend_health_check_failed";
      error.retryable = result.body?.backend_health?.retryable !== false;
      if (error.retryable) {
        error.retryDelayMs = normalizePositiveInteger(BACKEND_HEALTH_RETRY_DELAY_MS, 15_000);
        error.maxAttempts = normalizePositiveInteger(BACKEND_HEALTH_MAX_ATTEMPTS, 120);
      }
      throw error;
    }
    return result;
  });
}

function optionalGatewayCluster(payload, field) {
  if (!Object.hasOwn(payload, field) || payload[field] === null || payload[field] === undefined || payload[field] === "") {
    return null;
  }
  const value = payload[field];
  if (typeof value !== "string") {
    throw Object.assign(new Error(`${field} must be a gateway cluster identifier`), {
      code: `${field}_invalid`,
      retryable: false,
    });
  }
  const normalized = value.trim().toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(normalized)) {
    throw Object.assign(new Error(`${field} must be a gateway cluster identifier`), {
      code: `${field}_invalid`,
      retryable: false,
    });
  }
  return normalized;
}

function assertGatewayRuntimeAckComplete(result) {
  if (result?.body?.gateway_runtime_ack?.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED) {
    return;
  }
  const error = new Error("gateway runtime ACK is pending");
  error.code = "gateway_runtime_ack_pending";
  error.retryable = true;
  error.retryDelayMs = normalizePositiveInteger(GATEWAY_RUNTIME_ACK_RETRY_DELAY_MS, 300_000);
  error.maxAttempts = normalizePositiveInteger(GATEWAY_RUNTIME_ACK_MAX_ATTEMPTS, 10_000);
  throw error;
}

function assertGatewayRemovalAckComplete(result) {
  if (result?.body?.gateway_removal_ack?.status === GATEWAY_DEPLOYMENT_STATUS.ACKNOWLEDGED) {
    return;
  }
  const error = new Error("gateway removal ACK is pending");
  error.code = "gateway_removal_ack_pending";
  error.retryable = true;
  error.retryDelayMs = normalizePositiveInteger(GATEWAY_RUNTIME_ACK_RETRY_DELAY_MS, 300_000);
  error.maxAttempts = normalizePositiveInteger(GATEWAY_RUNTIME_ACK_MAX_ATTEMPTS, 10_000);
  throw error;
}

export function createHexDnsApplicationRecordReconcileHandler(pool, applicationRecordsClient, { probeRunClient = null } = {}) {
  return async (event, context) => {
    const applicationId = safeApplicationId(event.payload?.application_id ?? event.aggregate_id);
    const generation = event.payload?.application_generation;
    const reconciled = await context.runSideEffectOnce(`hexdns.application_record.reconcile:${event.id}`, async () => {
      const result = await reconcileHexDnsApplicationRecord(
        pool,
        applicationId,
        generation === undefined ? {} : { application_generation: generation },
        {
          actor: "worker",
          applicationRecordsClient,
        },
      );
      if (result.statusCode === 202 && result.body?.dns_observation?.status === "DNS_OBSERVED") {
        return result;
      }
      const status = result.body?.dns_observation?.status;
      const evidence = result.body?.dns_observation?.evidence ?? {};
      const providerRetryable = evidence.change?.retryable === true
        || evidence.observed_state?.retryable === true
        || evidence.authoritative_verification?.retryable === true;
      const code = result.body?.code ?? (
        status
          ? "hexdns_application_record_authoritative_pending"
          : "hexdns_application_record_reconcile_failed"
      );
      const externalPending = status === "WAITING_HEXDNS_AGENT" || status === "WAITING_AUTHORITATIVE_VERIFICATION";
      const error = new Error(code);
      error.code = code;
      error.retryable = providerRetryable || result.statusCode >= 500 || externalPending;
      if (error.retryable) {
        error.retryDelayMs = externalPending
          ? HEXDNS_APPLICATION_RECORD_PENDING_RETRY_DELAY_MS
          : HEXDNS_APPLICATION_RECORD_RETRY_DELAY_MS;
        error.maxAttempts = externalPending
          ? HEXDNS_APPLICATION_RECORD_PENDING_MAX_ATTEMPTS
          : HEXDNS_APPLICATION_RECORD_MAX_ATTEMPTS;
      }
      throw error;
    });
    if (probeRunClient?.enabled !== true) {
      return;
    }
    const probeTarget = probeTargetFromDnsObservation(event.payload, reconciled.value);
    await context.runSideEffectOnce(
      `probe.run:${probeTarget.applicationId}:${probeTarget.generation ?? "current"}`,
      () => runConfiguredApplicationProbe(probeRunClient, probeTarget),
    );
  };
}

export function createProbeRunClientFromEnv(env = process.env) {
  const enabled = String(env.HEXSHIELD_PROBE_RUN_ENABLED ?? "false").toLowerCase() === "true";
  if (!enabled) {
    return {
      enabled: false,
      async runApplicationProbe() {
        throw Object.assign(new Error("independent probe runner is not configured"), {
          code: "independent_probe_runner_not_configured",
          retryable: true,
        });
      },
    };
  }
  const url = normalizeProbeRunUrl(env.HEXSHIELD_PROBE_RUN_URL ?? "http://hexshield-probe:8084/run-once", env);
  return {
    enabled: true,
    async runApplicationProbe({ domain }) {
      return postProbeRun(url, domain);
    },
  };
}

function normalizeProbeRunUrl(value, env = process.env) {
  let url;
  try {
    url = new URL(String(value ?? ""));
  } catch {
    throw Object.assign(new Error("independent probe run URL is invalid"), {
      code: "independent_probe_run_url_invalid",
    });
  }
  if (!["http:", "https:"].includes(url.protocol) || url.pathname !== "/run-once" || url.username || url.password || url.search || url.hash) {
    throw Object.assign(new Error("independent probe run URL must target /run-once without credentials, query, or fragment"), {
      code: "independent_probe_run_url_unsafe",
    });
  }
  if (url.protocol === "http:" && !probeHttpAllowed(env)) {
    throw Object.assign(new Error("independent probe run URL may use HTTP only in explicit lab/dev configuration"), {
      code: "independent_probe_run_url_http_not_allowed",
    });
  }
  return url;
}

function probeHttpAllowed(env) {
  const profile = String(env.HEXSHIELD_DEPLOYMENT_PROFILE ?? "").toLowerCase();
  return env.HEXSHIELD_PROBE_RUN_ALLOW_HTTP === "true" || ["dev", "local", "lab", "test"].includes(profile);
}

function probeTargetFromCertificateAck(payload = {}, ack = {}) {
  const applicationId = safeApplicationId(payload.application_id);
  const generation = payload.application_generation;
  const domain = probeDomainFromSecretName(payload.gateway_secret_name ?? ack.gateway_secret_name);
  if (!applicationId || !domain) {
    const error = new Error("independent probe target is missing application identity");
    error.code = "independent_probe_target_invalid";
    error.retryable = false;
    throw error;
  }
  return {
    applicationId,
    generation,
    domain,
    correlationId: payload.correlation_id ?? null,
  };
}

function probeTargetFromDnsObservation(payload = {}, result = {}) {
  const applicationId = safeApplicationId(payload.application_id);
  const generation = payload.application_generation;
  const domain = normalizeProbeDomain(
    payload.fqdn
      ?? result?.body?.dns_observation?.evidence?.request?.fqdn
      ?? result?.body?.dns_observation?.fqdn,
  );
  if (!applicationId || !domain) {
    const error = new Error("independent probe target is missing application DNS identity");
    error.code = "independent_probe_target_invalid";
    error.retryable = false;
    throw error;
  }
  return {
    applicationId,
    generation,
    domain,
    correlationId: payload.correlation_id ?? result?.body?.dns_observation?.correlation_id ?? null,
  };
}

function probeDomainFromSecretName(value) {
  const [domain, role, extra] = String(value ?? "").split("/");
  if (role !== "gateway-server" || extra !== undefined) {
    return null;
  }
  return normalizeProbeDomain(domain);
}

function normalizeProbeDomain(value) {
  const normalized = String(value ?? "").trim().toLowerCase().replace(/\.$/, "");
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(normalized)
    ? normalized
    : null;
}

async function runConfiguredApplicationProbe(probeRunClient, probeTarget) {
  let result;
  try {
    result = await probeRunClient.runApplicationProbe(probeTarget);
  } catch (error) {
    throw applyProbeRetryPolicy(error);
  }
  if (result?.statusCode === 202 && result?.body?.ok === true) {
    return result;
  }
  const error = new Error("independent probe run did not activate application");
  error.code = result?.body?.error ?? "independent_probe_run_failed";
  error.retryable = result?.statusCode !== 400;
  throw applyProbeRetryPolicy(error);
}

function applyProbeRetryPolicy(error) {
  if (error.retryable) {
    error.retryDelayMs = normalizePositiveInteger(PROBE_RUN_RETRY_DELAY_MS, 15_000);
    error.maxAttempts = normalizePositiveInteger(PROBE_RUN_MAX_ATTEMPTS, 120);
  }
  return error;
}

function postProbeRun(url, domain) {
  const requestUrl = new URL(url.toString());
  requestUrl.searchParams.set("domain", domain);
  const client = requestUrl.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const request = client.request({
      method: "POST",
      hostname: requestUrl.hostname,
      port: requestUrl.port || (requestUrl.protocol === "https:" ? 443 : 80),
      path: `${requestUrl.pathname}${requestUrl.search}`,
      headers: {
        accept: "application/json",
        "content-length": 0,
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
      reject(Object.assign(new Error("independent probe run request failed", { cause }), {
        code: "independent_probe_run_request_failed",
        retryable: true,
      }));
    });
    request.end();
  });
}

function normalizeSdsRenewalDeploymentUrl(value) {
  let url;
  try {
    url = new URL(String(value ?? ""));
  } catch {
    throw Object.assign(new Error("SDS renewed-certificate deployment URL is invalid"), {
      code: "sds_renewed_certificate_deployment_url_invalid",
    });
  }
  if (url.protocol !== "https:" || url.pathname !== "/rotate-renewed-certificate" || url.username || url.password || url.search || url.hash) {
    throw Object.assign(new Error("SDS renewed-certificate deployment URL must be https /rotate-renewed-certificate without credentials, query, or fragment"), {
      code: "sds_renewed_certificate_deployment_url_unsafe",
    });
  }
  return url;
}

function normalizeSdsRenewalServerName(value) {
  const text = String(value ?? "").trim().toLowerCase();
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(text)) {
    throw Object.assign(new Error("SDS renewed-certificate deployment server name must be a DNS name"), {
      code: "sds_renewed_certificate_deployment_servername_invalid",
    });
  }
  return text;
}

function loadSdsRenewalDeploymentTls(env) {
  const certPath = env.HEXSHIELD_SDS_RENEWAL_CLIENT_CERT ?? env.HEXSHIELD_GATEWAY_RUNTIME_CLIENT_CERT;
  const keyPath = env.HEXSHIELD_SDS_RENEWAL_CLIENT_KEY ?? env.HEXSHIELD_GATEWAY_RUNTIME_CLIENT_KEY;
  const caPath = env.HEXSHIELD_SDS_RENEWAL_CA ?? env.HEXSHIELD_GATEWAY_RUNTIME_CA;
  if (!certPath || !keyPath || !caPath) {
    throw Object.assign(new Error("SDS renewed-certificate deployment requires client cert, key, and CA paths"), {
      code: "sds_renewed_certificate_deployment_tls_incomplete",
    });
  }
  return {
    cert: readFileSync(certPath),
    key: readFileSync(keyPath),
    ca: readFileSync(caPath),
  };
}

function stateUrlFromSdsRenewalDeploymentUrl(url) {
  const stateUrl = new URL(url.toString());
  stateUrl.pathname = "/state";
  return stateUrl;
}

function postRenewedCertificateDeployment(url, certificateVersion, tls, options = {}, servername = url.hostname) {
  const payload = Buffer.from(JSON.stringify({
    certificate_version: certificateVersion,
    ...(options.gatewaySecretName ? { gateway_secret_name: options.gatewaySecretName } : {}),
  }));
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
      reject(Object.assign(new Error("SDS renewed-certificate deployment request failed", { cause }), {
        code: "sds_renewed_certificate_deployment_request_failed",
        retryable: true,
      }));
    });
    request.write(payload);
    request.end();
  });
}

function getSdsRenewalDeploymentState(url, tls, servername = url.hostname) {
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
      reject(Object.assign(new Error("SDS renewed-certificate state request failed", { cause }), {
        code: "sds_renewed_certificate_state_request_failed",
        retryable: true,
      }));
    });
    request.end();
  });
}

function safeApplicationId(value) {
  const normalized = String(value ?? "").trim();
  if (/^[a-zA-Z0-9._:-]{1,200}$/.test(normalized)) {
    return normalized;
  }
  return "";
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const pool = createPool(undefined, { purpose: "worker" });
  const run = process.env.HEXSHIELD_WORKER_ONCE === "true"
    ? runWorkerOnce({ pool }).then((result) => {
      console.log(JSON.stringify({ worker: "hexshield-worker", ...result }));
    })
    : runWorkerLoop({ pool });

  run.finally(() => pool.end());
}
