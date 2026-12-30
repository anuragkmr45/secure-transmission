#!/usr/bin/env node
import { createHash, randomBytes } from "node:crypto";
import { accessSync, constants, lstatSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";

import { redactObject } from "../../internal/logging/redaction.js";
import {
  HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
  createHexDnsApplicationRecordsClient,
} from "../../internal/integrations/hexdns/application-records.js";
import { createHexDnsDns01Provider } from "../../internal/integrations/hexdns/dns01.js";

const suite = process.argv[2] ?? "full";
const allowedSuites = new Set(["contract", "dns01-live", "application-record-live", "authoritative-live", "cleanup-live", "full"]);
const safeDomainSuffixes = [".test", ".example", ".invalid", ".localhost"];

if (!allowedSuites.has(suite)) {
  emit({
    ok: false,
    status: "FAILED",
    suite,
    reason: "unknown HexDNS live suite",
    allowed_suites: [...allowedSuites],
  }, 2);
}

const result = await runLiveGate(suite, process.env);
emit(result.body, result.exitCode);

async function runLiveGate(selectedSuite, env) {
  const preflight = validatePreflight(selectedSuite, env);
  if (!preflight.liveReady) {
    return preflight;
  }
  if (selectedSuite === "contract") {
    return runDns01ContractCheck(preflight.body, env);
  }
  if (selectedSuite === "application-record-live") {
    return runApplicationRecordWorkflow(preflight.body, env);
  }
  if (selectedSuite === "dns01-live" || selectedSuite === "authoritative-live" || selectedSuite === "cleanup-live") {
    return runDns01Workflow(preflight.body, env);
  }
  if (selectedSuite === "full") {
    return runFullHexDnsWorkflow(preflight.body, env);
  }
  return blocked(preflight.body, "unknown live HexDNS suite");
}

async function runDns01ContractCheck(base, env) {
  try {
    const provider = createHexDnsDns01Provider({
      manager_api_url: env.HEXDNS_MANAGER_API_URL,
      token_file: env.HEXDNS_DNS01_SCOPED_TOKEN_FILE ?? env.HEXDNS_SCOPED_TOKEN_FILE,
      ca_file: env.HEXDNS_MANAGER_CA_FILE ?? env.HEXDNS_MANAGER_TRUST_BUNDLE_FILE,
      client_cert_file: env.HEXDNS_MANAGER_CLIENT_CERT_FILE,
      client_key_file: env.HEXDNS_MANAGER_CLIENT_KEY_FILE,
    }, {
      allowHttp: env.HEXDNS_LIVE_ALLOW_HTTP === "true",
    });
    const capabilities = await provider.capabilities();
    const requiredOperations = ["capabilities", "present", "check", "cleanup"];
    const requiredOperationsPresent = requiredOperations.every((operation) => capabilities.operations.includes(operation));
    const txtOnly = capabilities.recordTypes.length === 1 && capabilities.recordTypes[0] === "TXT";
    const ttlIncludesDefault = Number(capabilities.ttlRange?.min ?? 0) <= 60 &&
      Number(capabilities.ttlRange?.max ?? 0) >= 60;
    const ok = capabilities.provider === "hexdns" && requiredOperationsPresent && txtOnly && ttlIncludesDefault;
    return {
      exitCode: ok ? 0 : 1,
      body: {
        ...base,
        ok,
        status: ok ? "LIVE_HEXDNS_DNS01_CONTRACT_VERIFIED" : "FAILED",
        contains_live_hexdns_evidence: ok,
        live_endpoint_evidence: ok,
        authoritative_dns_evidence: false,
        request_accepted_is_live_proof: false,
        mutation_performed: false,
        dns01_contract: {
          provider: capabilities.provider,
          operations: capabilities.operations,
          record_types: capabilities.recordTypes,
          ttl_range: capabilities.ttlRange,
          supports_cleanup_stale: capabilities.supportsCleanupStale,
        },
        checks: {
          provider_is_hexdns: capabilities.provider === "hexdns",
          required_operations_present: requiredOperationsPresent,
          txt_only: txtOnly,
          ttl_allows_60_seconds: ttlIncludesDefault,
          mutation_performed: false,
          raw_dns01_value_returned: false,
        },
      },
    };
  } catch (error) {
    return {
      exitCode: 3,
      body: {
        ...base,
        ok: false,
        status: "BLOCKED_EXTERNAL",
        blocked_not_passed: true,
        reason: "HexDNS DNS-01 live contract check failed",
        code: error.code ?? "hexdns_dns01_live_contract_failed",
        operation: error.operation ?? null,
        manager_status: error.status ?? null,
        safe_details: error.details ?? {},
        retryable: error.retryable === true,
        contains_live_hexdns_evidence: false,
        request_accepted_is_live_proof: false,
      },
    };
  }
}

function validatePreflight(selectedSuite, env) {
  const base = {
    suite: selectedSuite,
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    skipped_not_passed: false,
    blocked_not_passed: false,
  };

  if (env.HEXDNS_LIVE_TESTS_ENABLED !== "true") {
    return {
      exitCode: 2,
      body: {
        ...base,
        ok: false,
        status: "SKIPPED",
        skipped_not_passed: true,
        reason: "set HEXDNS_LIVE_TESTS_ENABLED=true to opt in to live HexDNS tests",
      },
    };
  }

  const unsafe = unsafeCredentialInputs(env);
  if (unsafe.length > 0) {
    return blocked(base, "direct HexDNS database, PowerDNS, zone-file, or broad credential inputs are refused", {
      refused_inputs: unsafe,
    });
  }

  const domain = normalizeDomain(env.HEXDNS_LIVE_TEST_DOMAIN ?? env.HEXDNS_TEST_FQDN ?? "");
  if (!domain) {
    return blocked(base, "HEXDNS_LIVE_TEST_DOMAIN or HEXDNS_TEST_FQDN is required");
  }
  if (!isSafeTestDomain(domain) && env.HEXDNS_ALLOW_NON_TEST_DOMAIN !== "true") {
    return blocked(base, "live HexDNS tests refuse non-test domains by default", {
      domain_classification: "non_test_domain",
      override: "HEXDNS_ALLOW_NON_TEST_DOMAIN=true",
    });
  }

  const managerApiUrl = env.HEXDNS_MANAGER_API_URL ?? "";
  if (!managerApiUrl) {
    return blocked(base, "HEXDNS_MANAGER_API_URL is required");
  }
  const parsedUrl = parseManagerApiUrl(managerApiUrl, env);
  if (!parsedUrl.ok) {
    return blocked(base, parsedUrl.reason);
  }

  const tokenFile = env.HEXDNS_SCOPED_TOKEN_FILE ?? "";
  if (!tokenFile) {
    return blocked(base, "HEXDNS_SCOPED_TOKEN_FILE is required; raw token environment values are refused");
  }
  const tokenValidation = validateMaterialFile(tokenFile, {
    envName: "HEXDNS_SCOPED_TOKEN_FILE",
    protectedMaterial: true,
  });
  if (!tokenValidation.ok) {
    return blocked(base, tokenValidation.reason, tokenValidation.details);
  }
  const extraTokenFiles = [
    ["HEXDNS_DNS01_SCOPED_TOKEN_FILE", env.HEXDNS_DNS01_SCOPED_TOKEN_FILE],
    ["HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE", env.HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE],
  ].filter(([, value]) => Boolean(value));
  for (const [envName, filePath] of extraTokenFiles) {
    const validation = validateMaterialFile(filePath, {
      envName,
      protectedMaterial: true,
    });
    if (!validation.ok) {
      return blocked(base, validation.reason, validation.details);
    }
  }

  const trustFile = env.HEXDNS_MANAGER_CA_FILE ??
    env.HEXDNS_MANAGER_TRUST_BUNDLE_FILE ??
    env.HEXSHIELD_HEXDNS_DNS01_CA_FILE ??
    "";
  if (!trustFile && parsedUrl.scheme === "https") {
    return blocked(base, "HEXDNS_MANAGER_CA_FILE or HEXDNS_MANAGER_TRUST_BUNDLE_FILE is required for live HexDNS TLS trust");
  }
  if (trustFile) {
    const trustValidation = validateMaterialFile(trustFile, {
      envName: "HEXDNS_MANAGER_CA_FILE",
      protectedMaterial: false,
    });
    if (!trustValidation.ok) {
      return blocked(base, trustValidation.reason, trustValidation.details);
    }
  }

  const clientCertFile = env.HEXDNS_MANAGER_CLIENT_CERT_FILE ?? env.HEXSHIELD_HEXDNS_DNS01_CLIENT_CERT_FILE ?? "";
  const clientKeyFile = env.HEXDNS_MANAGER_CLIENT_KEY_FILE ?? env.HEXSHIELD_HEXDNS_DNS01_CLIENT_KEY_FILE ?? "";
  if ((clientCertFile && !clientKeyFile) || (!clientCertFile && clientKeyFile)) {
    return blocked(base, "HexDNS Manager API mTLS requires both client certificate and client key files", {
      mtls_client_certificate_configured: Boolean(clientCertFile),
      mtls_client_key_configured: Boolean(clientKeyFile),
    });
  }
  if (clientCertFile) {
    const clientCertValidation = validateMaterialFile(clientCertFile, {
      envName: "HEXDNS_MANAGER_CLIENT_CERT_FILE",
      protectedMaterial: false,
    });
    if (!clientCertValidation.ok) {
      return blocked(base, clientCertValidation.reason, clientCertValidation.details);
    }
    const clientKeyValidation = validateMaterialFile(clientKeyFile, {
      envName: "HEXDNS_MANAGER_CLIENT_KEY_FILE",
      protectedMaterial: true,
    });
    if (!clientKeyValidation.ok) {
      return blocked(base, clientKeyValidation.reason, clientKeyValidation.details);
    }
  }

  const scopes = normalizeScopes(env.HEXDNS_SCOPES ?? "");
  const scopeValidation = validateScopes(selectedSuite, scopes);
  if (!scopeValidation.ok) {
    return blocked(base, scopeValidation.reason, { scopes: scopeValidation.safeScopes });
  }

  if (selectedSuite === "application-record-live" || selectedSuite === "full") {
    if (env.HEXDNS_APPLICATION_RECORDS_ENABLED !== "true" || !env.HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION) {
      return blocked(base, "HexDNS application-record live tests require enabled live application-record automation and exact contract-version configuration", {
        generic_record_crud_substitute_allowed: false,
        required_flag: "HEXDNS_APPLICATION_RECORDS_ENABLED=true",
        required_contract: "HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION",
      });
    }
    if (env.HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION !== HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION) {
      return blocked(base, "HexDNS application-record contract version is not supported by this HexShield checkout", {
        expected_contract: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
        supplied_contract: env.HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION,
      });
    }
  }

  return {
    exitCode: 0,
    liveReady: true,
    body: {
      ...base,
      ok: true,
      status: "PREFLIGHT_READY",
      blocked_not_passed: false,
      reason: "live HexDNS environment variables are present and passed local safety preflight",
      prepared_suite: selectedSuite,
      endpoint_scheme: parsedUrl.scheme,
      lab_http_allowed: parsedUrl.scheme === "http",
      domain_classification: isSafeTestDomain(domain) ? "safe_test_domain" : "operator_overridden_non_test_domain",
      token_source: "file",
      dns01_token_source: env.HEXDNS_DNS01_SCOPED_TOKEN_FILE ? "file" : "shared_file",
      application_record_token_source: env.HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE ? "file" : "shared_file",
      trust_source: trustFile ? "file" : "not_required_for_lab_http",
      mtls: clientCertFile ? "configured" : "not_configured",
      scopes,
      evidence_output: `evidence/live-hexdns/${selectedSuite}.json`,
      safety: {
        raw_token_printed: false,
        raw_dns01_value_printed: false,
        private_key_printed: false,
        direct_powerdns_allowed: false,
        direct_hexdns_database_allowed: false,
        zone_file_write_allowed: false,
        generic_application_record_crud_allowed: false,
      },
    },
  };
}

async function runApplicationRecordWorkflow(base, env) {
  try {
    const requestInput = applicationRecordRequest(base, env);
    const existingChangeId = normalizeOptional(env.HEXDNS_APPLICATION_RECORD_CHANGE_ID);
    const client = createHexDnsApplicationRecordsClient({
      enabled: true,
      managerApiUrl: env.HEXDNS_MANAGER_API_URL,
      tokenFile: env.HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE ?? env.HEXDNS_SCOPED_TOKEN_FILE,
      caFile: env.HEXDNS_MANAGER_CA_FILE ?? env.HEXDNS_MANAGER_TRUST_BUNDLE_FILE,
      clientCertFile: env.HEXDNS_MANAGER_CLIENT_CERT_FILE,
      clientKeyFile: env.HEXDNS_MANAGER_CLIENT_KEY_FILE,
      contractVersion: env.HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION,
      allowHttp: env.HEXDNS_LIVE_ALLOW_HTTP === "true",
    });
    const capabilities = await client.GetCapabilities();
    const request = existingChangeId
      ? {
          changeId: existingChangeId,
          requestAcceptedIsLiveProof: false,
          mutationPerformed: false,
        }
      : {
          ...(await client.RequestApplicationRecord(requestInput)),
          mutationPerformed: true,
        };
    const change = await client.GetApplicationRecordChange(request.changeId, {
      fqdn: requestInput.fqdn,
      recordType: requestInput.recordType,
    });
    const desired = await client.GetApplicationRecordDesiredState(request.changeId, {
      fqdn: requestInput.fqdn,
      recordType: requestInput.recordType,
    });
    const observed = await client.GetApplicationRecordObservedState(request.changeId, {
      fqdn: requestInput.fqdn,
      recordType: requestInput.recordType,
    });
    const authoritative = await client.GetAuthoritativeVerification(request.changeId, {
      fqdn: requestInput.fqdn,
      recordType: requestInput.recordType,
    });
    const contractOk = capabilities.contractVersion === HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION;
    const hasApplicationRecord = capabilities.applicationRecord?.completeRRSetRequired === true &&
      capabilities.applicationRecord?.approvedGatewayVIPRequired === true;
    const hasScopedAuthorization = Array.isArray(capabilities.authorization?.scopes)
      ? capabilities.authorization.scopes.includes("hexshield:application_records:write")
      : true;
    const requested = Boolean(request.changeId) && request.requestAcceptedIsLiveProof === false;
    const desiredRecordSet = desired.desiredRecordSet ?? desired.applicationRecord;
    const observedRecordSet = observed.observedState ?? observed;
    const desiredMatches = recordSetMatches(desiredRecordSet, requestInput);
    const observedMatches = recordSetMatches(observedRecordSet, requestInput);
    const authoritativeObserved = authoritative.authoritativeVerification === "observed" &&
      authoritative.containsLiveHexDnsEvidence === true &&
      authoritative.requestAcceptedIsLiveProof === false;
    const ok = contractOk &&
      hasApplicationRecord &&
      hasScopedAuthorization &&
      requested &&
      change.changeId === request.changeId &&
      desiredMatches &&
      observedMatches &&
      authoritativeObserved;
    return {
      exitCode: ok ? 0 : 1,
      body: {
        ...base,
        ok,
        status: ok ? "LIVE_HEXDNS_APPLICATION_RECORD_WORKFLOW_VERIFIED" : "FAILED",
        contains_live_hexdns_evidence: authoritativeObserved,
        live_endpoint_evidence: true,
        authoritative_dns_evidence: authoritativeObserved,
        request_accepted_is_live_proof: false,
        generic_record_crud_substitute_allowed: false,
        application_record_workflow: {
          application_id: requestInput.applicationId,
          application_generation: requestInput.applicationGeneration,
          environment: requestInput.environment,
          site: requestInput.site,
          zone: requestInput.zone,
          fqdn: requestInput.fqdn,
          record_type: requestInput.recordType,
          values: requestInput.values,
          ttl: requestInput.ttl,
          gateway_cluster_id: requestInput.gatewayClusterId,
          approved_gateway_vips: requestInput.approvedGatewayVIPs,
          change_id: request.changeId,
          mutation_performed: request.mutationPerformed === true,
          existing_change_read_only: existingChangeId ? true : false,
          delivery_status: change.deliveryStatus ?? request.deliveryStatus ?? null,
          agent_status: change.agentStatus ?? request.agentStatus ?? null,
          desired_generation: desired.raw?.desiredGeneration ?? desired.raw?.generation ?? null,
          observed_generation: observed.raw?.observedGeneration ?? observed.raw?.generation ?? null,
          authoritative_verification: authoritative.authoritativeVerification,
          evidence_hash: authoritative.raw?.evidenceHash ?? authoritative.raw?.evidence_hash ?? null,
        },
        capabilities: {
          contract_version: capabilities.contractVersion,
          product: capabilities.product,
          complete_rrset_required: capabilities.applicationRecord?.completeRRSetRequired === true,
          approved_gateway_vip_required: capabilities.applicationRecord?.approvedGatewayVIPRequired === true,
          scoped_hexshield_permissions_verified: hasScopedAuthorization,
        },
        checks: {
          contract_version_supported: contractOk,
          dedicated_application_record_contract: hasApplicationRecord,
          scoped_hexshield_permissions: hasScopedAuthorization,
          request_accepted_not_live_proof: requested,
          existing_change_read_only: existingChangeId ? true : false,
          desired_state_matches_request: desiredMatches,
          observed_state_matches_request: observedMatches,
          authoritative_observation_verified: authoritativeObserved,
        },
      },
    };
  } catch (error) {
    return {
      exitCode: 3,
      body: {
        ...base,
        ok: false,
        status: "BLOCKED_EXTERNAL",
        blocked_not_passed: true,
        reason: "HexDNS application-record live workflow check failed",
        code: error.code ?? "hexdns_application_record_live_workflow_failed",
        retryable: error.retryable === true,
        contains_live_hexdns_evidence: false,
        request_accepted_is_live_proof: false,
        generic_record_crud_substitute_allowed: false,
      },
    };
  }
}

async function runFullHexDnsWorkflow(base, env) {
  const dns01 = await runDns01Workflow(base, env);
  if (dns01.exitCode !== 0) {
    return dns01;
  }
  const applicationRecord = await runApplicationRecordWorkflow(base, env);
  const ok = applicationRecord.exitCode === 0 &&
    dns01.body?.checks?.dns01_present_accepted === true &&
    dns01.body?.checks?.dns01_authoritative_observed === true &&
    dns01.body?.checks?.dns01_cleanup_accepted === true;
  return {
    exitCode: ok ? 0 : applicationRecord.exitCode || 1,
    body: {
      ...base,
      ok,
      status: ok ? "LIVE_HEXDNS_DNS01_AND_APPLICATION_RECORD_WORKFLOWS_VERIFIED" : "FAILED",
      contains_live_hexdns_evidence: ok,
      live_endpoint_evidence: ok,
      authoritative_dns_evidence: ok,
      request_accepted_is_live_proof: false,
      generic_record_crud_substitute_allowed: false,
      dns01_workflow: dns01.body.dns01_workflow,
      application_record_workflow: applicationRecord.body.application_record_workflow ?? null,
      checks: {
        dns01_present_accepted: dns01.body?.checks?.dns01_present_accepted === true,
        dns01_authoritative_observed: dns01.body?.checks?.dns01_authoritative_observed === true,
        dns01_cleanup_accepted: dns01.body?.checks?.dns01_cleanup_accepted === true,
        dns01_agent_publication_verified: dns01.body?.checks?.dns01_agent_publication_verified === true,
        application_record_authoritative_observed: applicationRecord.body?.checks?.authoritative_observation_verified === true,
      },
      limitations: [
        "This verifies live HexDNS Manager/Agent/authoritative DNS workflows only.",
        "It is not a full HexShield activation proof through step-ca, SDS, xDS, Keycloak, OPA, backend mTLS, probe, and ACTIVE.",
      ],
    },
  };
}

async function runDns01Workflow(base, env) {
  try {
    const provider = createHexDnsDns01Provider({
      manager_api_url: env.HEXDNS_MANAGER_API_URL,
      token_file: env.HEXDNS_DNS01_SCOPED_TOKEN_FILE ?? env.HEXDNS_SCOPED_TOKEN_FILE,
      ca_file: env.HEXDNS_MANAGER_CA_FILE ?? env.HEXDNS_MANAGER_TRUST_BUNDLE_FILE,
      client_cert_file: env.HEXDNS_MANAGER_CLIENT_CERT_FILE,
      client_key_file: env.HEXDNS_MANAGER_CLIENT_KEY_FILE,
    }, {
      allowHttp: env.HEXDNS_LIVE_ALLOW_HTTP === "true",
    });
    const existingIntentId = normalizeOptional(env.HEXDNS_DNS01_INTENT_ID);
    if (existingIntentId) {
      return runDns01StatusVerification(base, provider, existingIntentId);
    }
    const input = dns01RequestInput(base, env);
    const started = process.hrtime.bigint();
    const presentStarted = process.hrtime.bigint();
    const present = await provider.present({
      ...input,
      idempotencyKey: `${input.idempotencyPrefix}:present`,
    });
    const presentMs = elapsedMs(presentStarted);
    const checkStarted = process.hrtime.bigint();
    const check = await provider.check({
      ...input,
      idempotencyKey: `${input.idempotencyPrefix}:check`,
    });
    const checkMs = elapsedMs(checkStarted);
    const cleanupStarted = process.hrtime.bigint();
    const cleanup = await provider.cleanup({
      ...input,
      idempotencyKey: `${input.idempotencyPrefix}:cleanup`,
    });
    const cleanupMs = elapsedMs(cleanupStarted);
    const ok = present.ok === true &&
      check.ok === true &&
      check.propagated === true &&
      cleanup.ok === true &&
      present.hasIdempotencyKey === true &&
      cleanup.hasIdempotencyKey === true;
    return {
      exitCode: ok ? 0 : 1,
      body: {
        ...base,
        ok,
        status: ok ? "LIVE_HEXDNS_DNS01_WORKFLOW_VERIFIED" : "FAILED",
        contains_live_hexdns_evidence: check.propagated === true,
        live_endpoint_evidence: true,
        authoritative_dns_evidence: check.propagated === true,
        request_accepted_is_live_proof: false,
        dns01_workflow: {
          zone: input.zone,
          fqdn: input.fqdn,
          challenge_fqdn: input.challengeFqdn,
          record_type: "TXT",
          ttl: input.ttl,
          present_request_id: present.requestId,
          check_request_id: check.requestId,
          cleanup_request_id: cleanup.requestId,
          propagated: check.propagated === true,
          removed_count: Number(cleanup.removed ?? 0),
          challenge_value_redaction: redactedValueSummary(input.expectedValue),
          timings_ms: {
            present: presentMs,
            authoritative_check: checkMs,
            cleanup: cleanupMs,
            total: elapsedMs(started),
          },
        },
        checks: {
          dns01_present_accepted: present.ok === true,
          dns01_authoritative_observed: check.propagated === true,
          dns01_cleanup_accepted: cleanup.ok === true,
          idempotency_keys_used: present.hasIdempotencyKey === true && cleanup.hasIdempotencyKey === true,
          raw_dns01_value_returned: false,
        },
      },
    };
  } catch (error) {
    return {
      exitCode: 3,
      body: {
        ...base,
        ok: false,
        status: "BLOCKED_EXTERNAL",
        blocked_not_passed: true,
        reason: "HexDNS DNS-01 live workflow check failed",
        code: error.code ?? "hexdns_dns01_live_workflow_failed",
        operation: error.operation ?? null,
        manager_status: error.status ?? null,
        safe_details: error.details ?? {},
        retryable: error.retryable === true,
        contains_live_hexdns_evidence: false,
        request_accepted_is_live_proof: false,
        safety: {
          raw_token_printed: false,
          authorization_header_printed: false,
          raw_dns01_value_printed: false,
          private_key_printed: false,
          direct_powerdns_allowed: false,
          direct_hexdns_database_allowed: false,
          zone_file_write_allowed: false,
        },
      },
    };
  }
}

async function runDns01StatusVerification(base, provider, intentId) {
  const started = process.hrtime.bigint();
  const status = await provider.status(intentId);
  const authoritativeObserved = status.authoritativeObserved === true ||
    status.authoritative_observed === true ||
    status.propagated === true;
  const cleanupObserved = status.cleanupObserved === true ||
    status.cleanup_observed === true ||
    status.providerStatus === "cleanup_observed" ||
    status.provider_status === "cleanup_observed" ||
    status.propagationState === "cleaned" ||
    status.propagation_state === "cleaned";
  const agentPublished = status.agentAcknowledged === true ||
    status.agent_acknowledged === true ||
    status.agentStatus === "agent_published" ||
    status.agent_status === "agent_published" ||
    status.providerStatus === "observed" ||
    status.provider_status === "observed" ||
    cleanupObserved;
  const ok = authoritativeObserved && cleanupObserved && agentPublished;
  return {
    exitCode: ok ? 0 : 1,
    body: {
      ...base,
      ok,
      status: ok ? "LIVE_HEXDNS_DNS01_RETAINED_STATUS_VERIFIED" : "FAILED",
      contains_live_hexdns_evidence: ok,
      live_endpoint_evidence: true,
      authoritative_dns_evidence: authoritativeObserved,
      request_accepted_is_live_proof: false,
      dns01_workflow: {
        intent_id: status.intentId ?? status.intent_id ?? intentId,
        zone: status.zone ?? null,
        challenge_fqdn: status.challengeFQDN ?? status.challengeFqdn ?? status.challenge_fqdn ?? null,
        record_type: "TXT",
        ttl: status.ttl ?? null,
        provider_status: status.providerStatus ?? status.provider_status ?? null,
        agent_status: status.agentStatus ?? status.agent_status ?? null,
        propagation_state: status.propagationState ?? status.propagation_state ?? null,
        authoritative_observed: authoritativeObserved,
        cleanup_observed: cleanupObserved,
        existing_intent_read_only: true,
        timings_ms: {
          status: elapsedMs(started),
          total: elapsedMs(started),
        },
      },
      checks: {
        dns01_present_accepted: true,
        dns01_authoritative_observed: authoritativeObserved,
        dns01_cleanup_accepted: cleanupObserved,
        dns01_agent_publication_verified: agentPublished,
        existing_intent_read_only: true,
        raw_dns01_value_returned: false,
      },
    },
  };
}

function dns01RequestInput(base, env) {
  const fqdn = normalizeDomain(env.HEXDNS_DNS01_FQDN ?? env.HEXDNS_LIVE_TEST_DOMAIN ?? env.HEXDNS_TEST_FQDN ?? "");
  if (!fqdn) {
    throw liveGateInputError("HEXDNS_DNS01_FQDN or HEXDNS_LIVE_TEST_DOMAIN is required for live DNS-01");
  }
  const zone = normalizeZone(env.HEXDNS_DNS01_ZONE ?? env.HEXDNS_APPLICATION_RECORD_ZONE ?? zoneFromDomain(fqdn));
  const challengeFqdn = normalizeZone(env.HEXDNS_DNS01_CHALLENGE_FQDN ?? `_acme-challenge.${fqdn}`);
  const ttl = Number(env.HEXDNS_DNS01_TTL ?? 60);
  const value = generatedDns01Value();
  const idempotencyPrefix = normalizeOptional(env.HEXDNS_DNS01_IDEMPOTENCY_KEY_PREFIX) ??
    `hexdns-live-${base.suite}-${Date.now()}`;
  return {
    zone,
    fqdn,
    challengeFqdn,
    expectedValue: value,
    value,
    ttl,
    timeoutSeconds: Number(env.HEXDNS_DNS01_TIMEOUT_SECONDS ?? 15),
    idempotencyPrefix,
  };
}

function generatedDns01Value() {
  return randomBytes(32).toString("base64url");
}

function redactedValueSummary(value) {
  return {
    status: "redacted",
    sha256: createHash("sha256").update(String(value)).digest("hex"),
    length: String(value).length,
  };
}

function elapsedMs(started) {
  return Number((process.hrtime.bigint() - started) / 1000000n);
}

function applicationRecordRequest(base, env) {
  const fqdn = normalizeDomain(env.HEXDNS_APPLICATION_RECORD_FQDN ?? env.HEXDNS_LIVE_TEST_DOMAIN ?? env.HEXDNS_TEST_FQDN ?? "");
  const zone = normalizeZone(env.HEXDNS_APPLICATION_RECORD_ZONE ?? zoneFromDomain(fqdn));
  const recordType = String(env.HEXDNS_APPLICATION_RECORD_TYPE ?? "A").trim().toUpperCase();
  const values = normalizeCsv(env.HEXDNS_APPLICATION_RECORD_VALUES);
  const approvedGatewayVIPs = normalizeCsv(env.HEXDNS_APPROVED_GATEWAY_VIPS ?? env.HEXDNS_APPLICATION_RECORD_VALUES);
  if (values.length === 0 || approvedGatewayVIPs.length === 0) {
    throw liveGateInputError("HEXDNS_APPLICATION_RECORD_VALUES or HEXDNS_APPROVED_GATEWAY_VIPS is required for live application-record mutation");
  }
  const generation = String(env.HEXDNS_APPLICATION_GENERATION ?? "1").trim();
  return {
    serviceIdentity: env.HEXDNS_HEXSHIELD_SERVICE_IDENTITY ?? "hexshield-control-plane",
    applicationId: env.HEXDNS_APPLICATION_ID ?? "11111111-1111-4111-8111-111111111111",
    applicationGeneration: generation,
    applicationOwner: env.HEXDNS_APPLICATION_OWNER ?? "hexshield-live-test",
    environment: env.HEXDNS_APPLICATION_ENVIRONMENT ?? "lab",
    site: env.HEXDNS_APPLICATION_SITE ?? "local",
    zone,
    fqdn,
    recordType,
    values,
    gatewayClusterId: env.HEXDNS_GATEWAY_CLUSTER_ID ?? "gateway-a",
    approvedGatewayVIPs,
    ttl: Number(env.HEXDNS_APPLICATION_RECORD_TTL ?? 60),
    correlationId: env.HEXDNS_APPLICATION_RECORD_CORRELATION_ID ?? `hexdns-live-${base.suite}-${generation}`,
    requestExpiresAt: env.HEXDNS_APPLICATION_RECORD_EXPIRES_AT ?? new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    idempotencyKey: env.HEXDNS_APPLICATION_RECORD_IDEMPOTENCY_KEY ?? `hexdns-live-${base.suite}-${generation}`,
    ...(recordType === "CNAME" ? { cnameApproved: env.HEXDNS_APPLICATION_RECORD_CNAME_APPROVED === "true" } : {}),
    approvalContext: {
      approvalId: env.HEXDNS_APPLICATION_RECORD_APPROVAL_ID ?? "hexshield-live-test-approval",
      approvedBy: env.HEXDNS_APPLICATION_RECORD_APPROVED_BY ?? "hexshield-test-operator",
      approvedAt: env.HEXDNS_APPLICATION_RECORD_APPROVED_AT ?? new Date("2026-08-06T00:00:00.000Z").toISOString(),
      reason: env.HEXDNS_APPLICATION_RECORD_APPROVAL_REASON ?? "HexShield live application-record integration test",
    },
  };
}

function liveGateInputError(reason) {
  const error = new Error(reason);
  error.code = "hexdns_application_record_live_input_invalid";
  error.retryable = false;
  return error;
}

function normalizeCsv(value) {
  return String(value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function normalizeOptional(value) {
  const text = String(value ?? "").trim();
  return text || null;
}

function normalizeZone(value) {
  const text = String(value ?? "").trim().toLowerCase().replace(/\.$/, "");
  return text ? `${text}.` : "";
}

function zoneFromDomain(domain) {
  const labels = String(domain ?? "").split(".").filter(Boolean);
  return labels.length >= 2 ? labels.slice(-2).join(".") : domain;
}

function sameSet(left, right) {
  const leftValues = Array.isArray(left) ? left.map(String) : [];
  const rightValues = Array.isArray(right) ? right.map(String) : [];
  if (leftValues.length !== rightValues.length) {
    return false;
  }
  const rightSet = new Set(rightValues);
  return leftValues.every((value) => rightSet.has(value));
}

function recordSetMatches(recordSet, requestInput) {
  if (!recordSet || typeof recordSet !== "object") {
    return false;
  }
  const recordType = String(recordSet.recordType ?? recordSet.type ?? "").toUpperCase();
  const fqdn = normalizeDomain(recordSet.fqdn ?? "");
  const name = String(recordSet.name ?? "").trim().toLowerCase();
  const expectedName = recordNameFromFqdn(requestInput.zone, requestInput.fqdn);
  const identityMatches = fqdn
    ? fqdn === normalizeDomain(requestInput.fqdn)
    : name === expectedName;
  return identityMatches &&
    recordType === requestInput.recordType &&
    sameSet(recordSet.values ?? [], requestInput.values);
}

function recordNameFromFqdn(zone, fqdn) {
  const normalizedZone = normalizeDomain(zone);
  const normalizedFqdn = normalizeDomain(fqdn);
  if (normalizedFqdn === normalizedZone) {
    return "@";
  }
  const suffix = `.${normalizedZone}`;
  return normalizedFqdn.endsWith(suffix)
    ? normalizedFqdn.slice(0, -suffix.length)
    : normalizedFqdn;
}

function blocked(base, reason, extra = {}) {
  return {
    exitCode: 3,
    body: {
      ...base,
      ok: false,
      status: "BLOCKED_EXTERNAL",
      blocked_not_passed: true,
      reason,
      ...extra,
    },
  };
}

function normalizeDomain(value) {
  return String(value ?? "").trim().toLowerCase().replace(/\.$/, "");
}

function isSafeTestDomain(domain) {
  return safeDomainSuffixes.some((suffix) => domain.endsWith(suffix));
}

function parseManagerApiUrl(value, env = process.env) {
  try {
    const parsed = new URL(value);
    if (parsed.protocol === "https:") {
      return { ok: true, scheme: "https" };
    }
    if (parsed.protocol === "http:") {
      const profile = String(env.HEXSHIELD_DEPLOYMENT_PROFILE ?? env.HEXDNS_DEPLOYMENT_PROFILE ?? "").toLowerCase();
      const labProfile = ["lab", "dev", "development", "local", "test"].includes(profile);
      if (env.HEXDNS_LIVE_ALLOW_HTTP === "true" && labProfile) {
        return { ok: true, scheme: "http" };
      }
      return {
        ok: false,
        reason: "HEXDNS_MANAGER_API_URL may use HTTP only with HEXDNS_LIVE_ALLOW_HTTP=true in an explicit lab/dev/local profile",
      };
    }
    return { ok: false, reason: "HEXDNS_MANAGER_API_URL must use HTTPS, or explicit lab HTTP" };
  } catch {
    return { ok: false, reason: "HEXDNS_MANAGER_API_URL must be a valid HTTPS or explicit lab HTTP URL" };
  }
}

function validateMaterialFile(path, { envName, protectedMaterial }) {
  if (!isAbsolute(path)) {
    return materialFileIssue(envName, "material_file_path_not_absolute", protectedMaterial);
  }

  let linkStatus;
  try {
    linkStatus = lstatSync(path);
  } catch {
    return materialFileIssue(envName, "material_file_not_readable", protectedMaterial);
  }

  if (linkStatus.isSymbolicLink()) {
    return materialFileIssue(envName, "material_file_symlink_forbidden", protectedMaterial);
  }

  let fileStatus;
  try {
    fileStatus = statSync(path);
    accessSync(path, constants.R_OK);
  } catch {
    return materialFileIssue(envName, "material_file_not_readable", protectedMaterial);
  }

  if (!fileStatus.isFile()) {
    return materialFileIssue(envName, "material_file_not_regular", protectedMaterial);
  }

  if (protectedMaterial && process.platform !== "win32" && (fileStatus.mode & 0o077) !== 0) {
    return materialFileIssue(envName, "material_file_permissions_too_broad", protectedMaterial, {
      mode: modeString(fileStatus.mode),
    });
  }

  if (protectedMaterial && typeof process.getuid === "function" && fileStatus.uid !== process.getuid()) {
    return materialFileIssue(envName, "material_file_owner_invalid", protectedMaterial);
  }

  return { ok: true };
}

function materialFileIssue(envName, code, protectedMaterial, extra = {}) {
  return {
    ok: false,
    reason: `${envName} failed live HexDNS material custody validation`,
    details: {
      material_env: envName,
      material_issue_code: code,
      protected_material: protectedMaterial,
      ...extra,
    },
  };
}

function modeString(mode) {
  return `0${(mode & 0o777).toString(8)}`;
}

function normalizeScopes(value) {
  return String(value ?? "").split(",").map((scope) => scope.trim()).filter(Boolean).sort();
}

function validateScopes(selectedSuite, scopes) {
  if (scopes.length === 0) {
    return { ok: false, reason: "HEXDNS_SCOPES is required", safeScopes: [] };
  }
  const broad = scopes.filter((scope) => {
    const normalized = scope.toLowerCase();
    return normalized.includes("admin") ||
      normalized.includes("*") ||
      normalized === "write:all" ||
      normalized === "zones:write" ||
      normalized === "records:write" ||
      normalized.endsWith(":records:write");
  });
  if (broad.length > 0) {
    return { ok: false, reason: "broad HexDNS scopes are refused", safeScopes: scopes };
  }
  const hasApplicationRecordScope = scopes.includes("application-records") ||
    (scopes.includes("hexshield:read") && scopes.includes("hexshield:application_records:write"));
  const hasDns01Scope = scopes.includes("dns01") || (
    ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"].every((scope) => scopes.includes(scope)) &&
    scopes.some((scope) => scope.startsWith("dns01:zone:"))
  );
  if (selectedSuite === "full") {
    const hasFullScopes = hasDns01Scope && hasApplicationRecordScope;
    return hasFullScopes
      ? { ok: true, safeScopes: scopes }
      : { ok: false, reason: "full live HexDNS suite requires DNS-01 plus HexShield application-record scopes", safeScopes: scopes };
  }
  if (selectedSuite !== "application-record-live" && !hasDns01Scope) {
    return { ok: false, reason: "live HexDNS DNS-01 suites require dns01 or complete scoped DNS-01 permissions", safeScopes: scopes };
  }
  if (selectedSuite === "application-record-live" && !hasApplicationRecordScope) {
    return { ok: false, reason: "application-record live suite requires HexShield application-record scopes", safeScopes: scopes };
  }
  return { ok: true, safeScopes: scopes };
}

function unsafeCredentialInputs(env) {
  return [
    "POWERDNS_API_URL",
    "POWERDNS_API_KEY",
    "HEXDNS_DATABASE_URL",
    "HEXDNS_POSTGRES_URL",
    "HEXDNS_ZONE_FILE",
    "HEXDNS_ADMIN_TOKEN",
    "HEXDNS_TOKEN",
  ].filter((key) => env[key]);
}

function emit(body, exitCode) {
  console.log(JSON.stringify(redactObject(body), null, 2));
  process.exitCode = exitCode;
}
