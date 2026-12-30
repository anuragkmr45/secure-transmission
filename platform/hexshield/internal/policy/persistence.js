import { createHash } from "node:crypto";

export async function persistPolicyBundleState(pool, policyRuntime, { source = "fixture" } = {}) {
  const active = policyRuntime?.store?.state().active;
  if (!active) {
    return { persisted: false, reason: "NO_ACTIVE_POLICY_BUNDLE" };
  }
  const client = typeof pool.connect === "function" ? await pool.connect() : pool;
  try {
    await client.query("BEGIN");
    await client.query("LOCK TABLE policy_bundle_versions IN SHARE ROW EXCLUSIVE MODE");
    const acceptedResult = await client.query(
      `SELECT bundle_version, key_id, digest, expires_at
       FROM policy_bundle_versions
       WHERE status = 'ACCEPTED'`,
    );
    const persisted = highestAcceptedBundle(acceptedResult.rows ?? []);
    if (persisted && active.generation < persisted.generation) {
      throw policyPersistenceError("POLICY_BUNDLE_ROLLBACK");
    }
    if (persisted && active.generation === persisted.generation) {
      if (active.digest !== persisted.digest || active.key_id !== persisted.key_id) {
        if (source === "fixture" && persisted.bundle_version === active.version && acceptedBundleIsCurrent(persisted)) {
          await client.query("COMMIT");
          return {
            persisted: true,
            idempotent: true,
            reused_existing: true,
            bundle_version: persisted.bundle_version,
            generation: persisted.generation,
            digest: persisted.digest,
          };
        }
        throw policyPersistenceError("POLICY_VERSION_CONFLICT");
      }
      await client.query("COMMIT");
      return {
        persisted: true,
        idempotent: true,
        bundle_version: active.version,
        generation: active.generation,
        digest: active.digest,
      };
    }
    const inserted = await client.query(
      `INSERT INTO policy_bundle_versions (
         bundle_version, key_id, digest, status, reason, issued_at, expires_at,
         source, contains_live_opa_evidence, accepted_at
       )
       VALUES ($1, $2, $3, 'ACCEPTED', 'ACCEPTED', $4, $5, $6, $7, $8)
       ON CONFLICT (digest) DO NOTHING
       RETURNING digest`,
      [
        active.version,
        active.key_id,
        active.digest,
        active.issued_at,
        active.expires_at,
        source,
        policyRuntime.contains_live_opa_evidence === true,
        active.accepted_at,
      ],
    );
    if (inserted.rowCount === 0) {
      throw policyPersistenceError("POLICY_DIGEST_REPLAY");
    }
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ('policy.bundle_accepted', 'api', $1, $2)`,
      [
        `policy:${active.version}`,
        {
          bundle_version: active.version,
          generation: active.generation,
          key_id: active.key_id,
          digest: active.digest,
          contains_live_opa_evidence: policyRuntime.contains_live_opa_evidence === true,
        },
      ],
    );
    await client.query("COMMIT");
    return {
      persisted: true,
      idempotent: false,
      bundle_version: active.version,
      generation: active.generation,
      digest: active.digest,
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release?.();
  }
}

function acceptedBundleIsCurrent(bundle, now = new Date()) {
  if (!bundle?.expires_at) {
    return true;
  }
  return new Date(bundle.expires_at).getTime() > now.getTime();
}

export async function recordPolicyDecision(pool, { decision, session, request, routeContext = null }) {
  const route = routeContext?.route ?? safeDecisionRoute(request);
  const subjectHash = policySubjectHash(session?.user_id);
  const workloadIdentity = normalizeAuthorizationContext(session?.authorization_context).workload_identity;
  const context = {
    method: request.method,
    route,
    action: routeContext?.action ?? null,
    resource_type: routeContext?.resource_type ?? null,
    resource_id: routeContext?.resource_id ?? null,
    resource: routeContext?.resource ?? null,
    role_count: Array.isArray(session?.roles) ? session.roles.length : 0,
    mfa_level: session?.mfa_level ?? null,
    device_managed: session?.device_managed === true,
    device_revoked: session?.device_revoked === true,
    workload_identity_present: Boolean(workloadIdentity),
    workload_identity_hash: workloadIdentity ? policySubjectHash(workloadIdentity) : null,
  };
  const client = typeof pool.connect === "function" ? await pool.connect() : pool;
  const transactional = typeof pool.connect === "function";
  try {
    if (transactional) {
      await client.query("BEGIN");
    }
    await client.query(
      `INSERT INTO policy_decision_events (
         session_id, user_id, allowed, reason, bundle_version, policy_digest, decision_context
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        session?.id ?? null,
        subjectHash,
        decision.allow === true,
        decision.reason,
        decision.bundle_version ?? null,
        decision.policy_digest ?? null,
        context,
      ],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ('policy.decision_recorded', $1, $2, $3)`,
      [
        subjectHash ? "policy-subject" : "unknown",
        `policy-decision:${decision.bundle_version ?? "none"}`,
        {
          allowed: decision.allow === true,
          reason: decision.reason,
          subject_hash: subjectHash,
          bundle_version: decision.bundle_version ?? null,
          policy_digest: decision.policy_digest ?? null,
          route,
          action: routeContext?.action ?? null,
          resource_type: routeContext?.resource_type ?? null,
          resource_id: routeContext?.resource_id ?? null,
          resource: routeContext?.resource ?? null,
          workload_identity_present: Boolean(workloadIdentity),
          workload_identity_hash: workloadIdentity ? policySubjectHash(workloadIdentity) : null,
        },
      ],
    );
    if (transactional) {
      await client.query("COMMIT");
    }
  } catch (error) {
    if (transactional) {
      await client.query("ROLLBACK").catch(() => {});
    }
    throw policyDecisionPersistenceError(error);
  } finally {
    client.release?.();
  }
}

export async function getPolicyAuditSummary(pool, { limit = 10 } = {}) {
  const bundleResult = await pool.query(
    `SELECT bundle_version, key_id, digest, status, reason, issued_at, expires_at,
            source, contains_live_opa_evidence, accepted_at, created_at
     FROM policy_bundle_versions
     ORDER BY accepted_at DESC NULLS LAST, created_at DESC
     LIMIT 1`,
  );
  const decisionCounts = await pool.query(`
    SELECT
      count(*)::int AS total_decisions,
      count(*) FILTER (WHERE allowed = true)::int AS allowed_decisions,
      count(*) FILTER (WHERE allowed = false)::int AS denied_decisions
    FROM policy_decision_events
  `);
  const recent = await pool.query(
    `SELECT allowed, reason, bundle_version, policy_digest, user_id, created_at
     FROM policy_decision_events
     ORDER BY created_at DESC
     LIMIT $1`,
    [limit],
  );
  return {
    active_bundle: bundleResult.rows[0] ?? null,
    decision_summary: {
      total_decisions: decisionCounts.rows[0]?.total_decisions ?? 0,
      allowed_decisions: decisionCounts.rows[0]?.allowed_decisions ?? 0,
      denied_decisions: decisionCounts.rows[0]?.denied_decisions ?? 0,
    },
    recent_decisions: (recent.rows ?? []).map((row) => ({
      allowed: row.allowed === true,
      reason: row.reason,
      bundle_version: row.bundle_version,
      policy_digest: row.policy_digest,
      user_hash: policySubjectHash(row.user_id),
      created_at: row.created_at,
    })),
    contains_live_opa_evidence: bundleResult.rows[0]?.contains_live_opa_evidence === true,
  };
}

function policySubjectHash(value) {
  const normalized = String(value ?? "").trim();
  if (!normalized) {
    return null;
  }
  if (/^[a-f0-9]{64}$/i.test(normalized)) {
    return normalized.toLowerCase();
  }
  return createHash("sha256").update(normalized).digest("hex");
}

function normalizeAuthorizationContext(input = {}) {
  const value = typeof input === "string" ? safeParseJson(input) : input;
  return {
    workload_identity: safeWorkloadIdentity(value?.workload_identity),
  };
}

function safeParseJson(value) {
  try {
    return JSON.parse(value);
  } catch {
    return {};
  }
}

function safeWorkloadIdentity(value) {
  const text = String(value ?? "").trim();
  if (!text || text.length > 240 || /[\s"'<>\\]/.test(text)) {
    return null;
  }
  if (text.startsWith("spiffe://")) {
    try {
      const url = new URL(text);
      return url.protocol === "spiffe:" && url.hostname && url.pathname.length > 1 ? text : null;
    } catch {
      return null;
    }
  }
  return /^[A-Za-z0-9._:@/-]{1,240}$/.test(text) ? text : null;
}

function highestAcceptedBundle(rows) {
  let highest = null;
  for (const row of rows) {
    const generation = policyGeneration(row.bundle_version);
    if (!generation) {
      throw policyPersistenceError("PERSISTED_POLICY_VERSION_INVALID");
    }
    if (!highest || generation > highest.generation) {
      highest = {
        version: row.bundle_version,
        generation,
        key_id: row.key_id,
        digest: row.digest,
      };
      continue;
    }
    if (generation === highest.generation &&
        (row.digest !== highest.digest || row.key_id !== highest.key_id)) {
      throw policyPersistenceError("PERSISTED_POLICY_VERSION_CONFLICT");
    }
  }
  return highest;
}

function policyGeneration(version) {
  const match = String(version ?? "").match(/(?:^|[-_.])v?([1-9][0-9]*)$/i);
  if (!match) {
    return null;
  }
  const generation = Number(match[1]);
  return Number.isSafeInteger(generation) ? generation : null;
}

function policyPersistenceError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function policyDecisionPersistenceError(cause) {
  const error = new Error("policy decision persistence failed");
  error.code = "policy_decision_persistence_failed";
  error.statusCode = 503;
  error.cause = cause;
  return error;
}

function safeDecisionRoute(request) {
  try {
    const url = new URL(request.url, "http://hexshield.local");
    return `${String(request.method ?? "GET").toUpperCase()} ${url.pathname}`;
  } catch {
    return `${String(request.method ?? "GET").toUpperCase()} /unknown`;
  }
}
