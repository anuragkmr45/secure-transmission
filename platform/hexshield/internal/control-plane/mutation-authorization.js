import { requestHash } from "./db.js";
import { normalizeAuthorizationContext } from "../identity/bff-session.js";

export function authorizeApplicationMutation({
  actor = "api",
  authorization = null,
  action,
  application,
  generation,
  contentDigest,
  approval = null,
  now = new Date(),
} = {}) {
  if (authorization) {
    const scope = normalizeAuthorizationContext(authorization);
    const scopeResult = authorizeApplicationScope(scope, application);
    if (!scopeResult.ok) {
      return scopeResult;
    }
  }

  if (!requiresApproval(application)) {
    return { ok: true, approval_context: null };
  }

  const resource = `application:${application.id ?? application.domain}:generation:${generation}`;
  return validateApproval(approval, {
    actor,
    action,
    resource,
    generation,
    contentDigest,
    authorizedApprovers: authorization ? normalizeAuthorizationContext(authorization).approval_subjects : [],
    now,
  });
}

export function applicationMutationDigest({ action, application, generation, request }) {
  return requestHash({
    action,
    application: {
      id: application.id ?? null,
      domain: application.domain,
      environment: application.environment,
      site: application.site,
      gateway_cluster: application.gateway_cluster ?? null,
      current_generation: generation,
    },
    request,
  });
}

export async function recordApplicationMutationDenied(pool, {
  actor = "api",
  correlationId = null,
  application = null,
  action,
  resource,
  generation,
  contentDigest,
  authorizationResult,
} = {}) {
  const client = typeof pool.query === "function" ? pool : await pool.connect();
  try {
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.mutation_denied', $1, $2, $3, $4)`,
      [
        actor,
        correlationId,
        application?.id ?? null,
        {
          outcome: "denied",
          action,
          resource,
          generation,
          code: authorizationResult?.code ?? "mutation_not_authorized",
          reason: authorizationResult?.reason ?? "MUTATION_NOT_AUTHORIZED",
          content_digest: contentDigest,
        },
      ],
    );
  } catch (error) {
    const failure = new Error("application mutation denial audit persistence failed");
    failure.code = "application_mutation_denial_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = error;
    throw failure;
  } finally {
    if (client !== pool) {
      client.release?.();
    }
  }
}

function authorizeApplicationScope(scope, application) {
  const hasApplicationIdentity = application.id || application.domain;
  const applicationAllowed = scopeAllows(scope.applications, application.id) ||
    scopeAllows(scope.application_domains, application.domain);
  if (hasApplicationIdentity && !applicationAllowed) {
    return { ok: false, code: "application_scope_denied", reason: "APPLICATION_SCOPE_DENIED" };
  }
  if (application.environment && !scopeAllows(scope.environments, application.environment)) {
    return { ok: false, code: "environment_scope_denied", reason: "ENVIRONMENT_SCOPE_DENIED" };
  }
  if (application.site && !scopeAllows(scope.sites, application.site)) {
    return { ok: false, code: "site_scope_denied", reason: "SITE_SCOPE_DENIED" };
  }
  return { ok: true };
}

function validateApproval(approval, { actor, action, resource, generation, contentDigest, authorizedApprovers, now }) {
  if (!approval || typeof approval !== "object" || Array.isArray(approval)) {
    return { ok: false, code: "approval_required", reason: "APPROVAL_REQUIRED" };
  }
  const approvedBy = safeString(approval.approved_by);
  const approvedAt = parseApprovalTimestamp(approval.approved_at);
  const expiresAt = parseApprovalTimestamp(approval.expires_at);
  const approvalReferencePresent = hasApprovalReference(approval);
  if (!approvedBy || !approvedAt || !expiresAt || !approvalReferencePresent) {
    return { ok: false, code: "approval_metadata_invalid", reason: "APPROVAL_METADATA_INVALID" };
  }
  if (approvedBy === safeString(actor)) {
    return { ok: false, code: "approval_self_approval_forbidden", reason: "APPROVAL_SELF_APPROVAL_FORBIDDEN" };
  }
  if (authorizedApprovers.length > 0 && !scopeAllows(authorizedApprovers, approvedBy)) {
    return { ok: false, code: "approval_approver_not_authorized", reason: "APPROVAL_APPROVER_NOT_AUTHORIZED" };
  }
  if (approvedAt.getTime() > now.getTime() || expiresAt.getTime() <= approvedAt.getTime() || expiresAt.getTime() <= now.getTime()) {
    return { ok: false, code: "approval_not_current", reason: "APPROVAL_NOT_CURRENT" };
  }
  if (safeString(approval.action) !== action || safeString(approval.resource) !== resource) {
    return { ok: false, code: "approval_scope_mismatch", reason: "APPROVAL_SCOPE_MISMATCH" };
  }
  if (Number(approval.generation) !== Number(generation)) {
    return { ok: false, code: "approval_generation_mismatch", reason: "APPROVAL_GENERATION_MISMATCH" };
  }
  if (safeString(approval.content_digest) !== contentDigest) {
    return { ok: false, code: "approval_content_digest_mismatch", reason: "APPROVAL_CONTENT_DIGEST_MISMATCH" };
  }
  return {
    ok: true,
    approval_context: {
      approved_by: approvedBy,
      approved_at: approvedAt.toISOString(),
      expires_at: expiresAt.toISOString(),
      approval_reference_present: true,
      action,
      resource,
      generation,
      content_digest: contentDigest,
    },
  };
}

function requiresApproval(application) {
  const environment = safeString(application.environment);
  return environment === "prod" || environment === "stage" || environment === "production";
}

function scopeAllows(scope, value) {
  if (!Array.isArray(scope) || scope.length === 0) {
    return false;
  }
  if (scope.includes("*")) {
    return true;
  }
  if (!value) {
    return false;
  }
  return scope.includes(safeString(value));
}

function safeString(value) {
  return String(value ?? "").trim().toLowerCase();
}

function parseApprovalTimestamp(value) {
  if (typeof value !== "string") {
    return null;
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) {
    return null;
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function hasApprovalReference(approval) {
  const reference = String(approval?.approval_reference ?? approval?.signature_or_approval_reference ?? "").trim();
  return reference.length > 0 && reference !== "PENDING_HUMAN_APPROVAL";
}
