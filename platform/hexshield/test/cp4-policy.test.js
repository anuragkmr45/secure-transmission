import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";

import {
  createPolicyBundleStore,
  createSignedPolicyBundle,
  evaluatePolicy,
  validateSigningKeyRotation,
  validatePolicySchema,
  verifyPolicyBundle,
} from "../internal/policy/opa-bundle.js";
import { persistPolicyBundleState, recordPolicyDecision } from "../internal/policy/persistence.js";

test("signed OPA bundle verifies and authorizes only compliant sessions and devices", () => {
  const keys = generatePolicyKeys();
  const bundle = createSignedPolicyBundle({
    payload: referencePayload(),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  const verified = verifyPolicyBundle({
    bundle,
    trustedKeys: { "policy-key-v1": keys.v1.publicKey },
    now: new Date("2026-07-24T00:05:00.000Z"),
  });
  assert.equal(verified.ok, true);
  assert.equal(verified.key_id, "policy-key-v1");

  const store = createPolicyBundleStore({
    trustedKeys: { "policy-key-v1": keys.v1.publicKey },
    now: () => new Date("2026-07-24T00:05:00.000Z"),
  });
  assert.equal(store.applyBundle(bundle).ok, true);
  assert.equal(store.evaluate({
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    action: "applications.read",
    resource: "application_collection:*",
  }).allow, true);
  assert.equal(store.evaluate({
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    action: "applications.register",
    resource: "application_collection:*",
  }).reason, "ACTION_NOT_ALLOWED");
  assert.equal(store.evaluate({
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    action: "applications.read",
    resource: "application:blocked",
  }).reason, "RESOURCE_NOT_ALLOWED");
  assert.equal(evaluatePolicy({
    default_allow: false,
    required_roles: ["operator"],
  }, {
    roles: ["operator"],
    action: "applications.read",
  }).reason, "ACTION_RULE_REQUIRED");
  assert.equal(evaluatePolicy({
    default_allow: false,
    required_roles: ["operator"],
    allowed_actions: ["applications.read"],
  }, {
    roles: ["operator"],
    action: "applications.read",
    resource: "application_collection:*",
  }).reason, "RESOURCE_RULE_REQUIRED");
  assert.equal(store.evaluate({
    roles: ["admin"],
    effective_roles: ["admin", "operator", "viewer", "security_reviewer", "auditor"],
    mfa_level: "mfa",
    device_managed: true,
    action: "applications.read",
    resource: "application_collection:*",
  }).allow, true);
  assert.equal(store.evaluate({
    roles: ["viewer"],
    mfa_level: "mfa",
    device_managed: true,
  }).reason, "ROLE_MISSING");
  assert.equal(store.evaluate({
    roles: ["operator"],
    mfa_level: "none",
    device_managed: true,
  }).reason, "MFA_REQUIRED");
  assert.equal(store.evaluate({
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: false,
  }).reason, "MANAGED_DEVICE_REQUIRED");
  assert.equal(store.evaluate({
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    device_revoked: true,
  }).reason, "DEVICE_REVOKED");
});

test("signed OPA bundle can require exact workload identity", () => {
  const keys = generatePolicyKeys();
  const workloadIdentity = "spiffe://hexshield.test/ns/platform/sa/operator";
  const bundle = createSignedPolicyBundle({
    payload: referencePayload({
      policy: {
        default_allow: false,
        allowed_actions: ["applications.read"],
        allowed_resources: ["application_collection:*"],
        allowed_workload_identities: [workloadIdentity],
        required_roles: ["operator"],
        mfa_required: true,
        managed_device_required: true,
      },
    }),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  const store = createPolicyBundleStore({
    trustedKeys: { "policy-key-v1": keys.v1.publicKey },
    now: () => new Date("2026-07-24T00:05:00.000Z"),
  });
  assert.equal(store.applyBundle(bundle).ok, true);
  const baseInput = {
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    action: "applications.read",
    resource: "application_collection:*",
  };
  assert.equal(store.evaluate({ ...baseInput, workload_identity: workloadIdentity }).allow, true);
  assert.equal(store.evaluate(baseInput).reason, "WORKLOAD_IDENTITY_REQUIRED");
  assert.equal(store.evaluate({
    ...baseInput,
    workload_identity: "spiffe://hexshield.test/ns/platform/sa/other",
  }).reason, "WORKLOAD_IDENTITY_NOT_ALLOWED");
  assert.equal(validatePolicySchema({
    default_allow: false,
    allowed_workload_identities: ["spiffe://hexshield.test/ns/platform/sa/operator bad"],
  }).reason, "POLICY_ALLOWED_WORKLOAD_IDENTITIES_INVALID");
});

test("invalid signed OPA bundle is rejected while last-known-good remains active", () => {
  const keys = generatePolicyKeys();
  const trustedKeys = { "policy-key-v1": keys.v1.publicKey };
  const now = () => new Date("2026-07-24T00:05:00.000Z");
  const store = createPolicyBundleStore({ trustedKeys, now });
  const goodBundle = createSignedPolicyBundle({
    payload: referencePayload({ version: "policy-v1" }),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  assert.equal(store.applyBundle(goodBundle).ok, true);

  const tampered = {
    ...goodBundle,
    payload: {
      ...goodBundle.payload,
      version: "policy-v2",
      policy: { ...goodBundle.payload.policy, required_roles: ["admin"] },
    },
  };
  const rejected = store.applyBundle(tampered);
  assert.equal(rejected.ok, false);
  assert.equal(rejected.reason, "SIGNATURE_INVALID");
  assert.equal(rejected.active.version, "policy-v1");
  assert.equal(rejected.last_known_good.version, "policy-v1");
  assert.equal(store.evaluate({
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
  }).allow, true);
});

test("stale and expired OPA bundles fail closed", () => {
  const keys = generatePolicyKeys();
  const trustedKeys = { "policy-key-v1": keys.v1.publicKey };
  const staleBundle = createSignedPolicyBundle({
    payload: referencePayload({
      issued_at: "2026-07-24T00:00:00.000Z",
      expires_at: "2026-07-24T03:00:00.000Z",
    }),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  const store = createPolicyBundleStore({
    trustedKeys,
    maxStalenessSeconds: 60,
    now: () => new Date("2026-07-24T00:05:00.000Z"),
  });
  assert.equal(store.applyBundle(staleBundle).reason, "POLICY_BUNDLE_STALE");

  const expired = createSignedPolicyBundle({
    payload: referencePayload({
      issued_at: "2026-07-24T00:00:00.000Z",
      expires_at: "2026-07-24T00:01:00.000Z",
    }),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  assert.equal(verifyPolicyBundle({
    bundle: expired,
    trustedKeys,
    now: new Date("2026-07-24T00:05:00.000Z"),
  }).reason, "POLICY_BUNDLE_EXPIRED");
});

test("OPA signing-key rotation accepts trusted next key and rejects retired active key", () => {
  const keys = generatePolicyKeys();
  const trustedKeys = {
    "policy-key-v1": keys.v1.publicKey,
    "policy-key-v2": keys.v2.publicKey,
  };
  assert.equal(validateSigningKeyRotation({
    trustedKeys,
    activeKeyId: "policy-key-v1",
    nextKeyId: "policy-key-v2",
  }).ok, true);
  assert.equal(validateSigningKeyRotation({
    trustedKeys,
    activeKeyId: "policy-key-v1",
    retiredKeyIds: ["policy-key-v1"],
  }).reason, "TRUSTED_KEY_MARKED_RETIRED");

  const rotatedBundle = createSignedPolicyBundle({
    payload: referencePayload({ version: "policy-v2" }),
    keyId: "policy-key-v2",
    signingKey: keys.v2.privateKey,
  });
  assert.equal(verifyPolicyBundle({
    bundle: rotatedBundle,
    trustedKeys,
    now: new Date("2026-07-24T00:05:00.000Z"),
  }).ok, true);
  assert.equal(verifyPolicyBundle({
    bundle: rotatedBundle,
    trustedKeys: { "policy-key-v1": keys.v1.publicKey },
    now: new Date("2026-07-24T00:05:00.000Z"),
  }).reason, "SIGNING_KEY_UNTRUSTED");
});

test("OPA policy decisions expose safe evidence only", () => {
  const keys = generatePolicyKeys();
  const store = createPolicyBundleStore({
    trustedKeys: { "policy-key-v1": keys.v1.publicKey },
    now: () => new Date("2026-07-24T00:05:00.000Z"),
  });
  const bundle = createSignedPolicyBundle({
    payload: referencePayload(),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  store.applyBundle(bundle);
  const decision = store.evaluate({
    roles: ["operator"],
    mfa_level: "mfa",
    device_managed: true,
    device_quarantined: true,
  });
  assert.equal(decision.allow, false);
  assert.equal(decision.reason, "DEVICE_QUARANTINED");
  assert.match(decision.policy_digest, /^[a-f0-9]{64}$/);
  assert.doesNotMatch(JSON.stringify({ bundle: store.state(), decision }), /PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("policy schema rejects default allow empty rules invalid types and unknown fields", () => {
  assert.equal(validatePolicySchema({}).reason, "POLICY_DEFAULT_ALLOW_REQUIRED");
  assert.equal(validatePolicySchema({
    default_allow: true,
    required_roles: ["operator"],
  }).reason, "POLICY_DEFAULT_ALLOW_FORBIDDEN");
  assert.equal(validatePolicySchema({
    default_allow: false,
  }).reason, "POLICY_AUTHORIZATION_RULE_REQUIRED");
  assert.equal(validatePolicySchema({
    default_allow: false,
    required_roles: [],
  }).reason, "POLICY_REQUIRED_ROLES_INVALID");
  assert.equal(validatePolicySchema({
    default_allow: false,
    required_roles: [{ role: "operator" }],
  }).reason, "POLICY_REQUIRED_ROLES_INVALID");
  assert.equal(validatePolicySchema({
    default_allow: false,
    required_roles: ["operator\nadmin"],
  }).reason, "POLICY_REQUIRED_ROLES_INVALID");
  assert.equal(validatePolicySchema({
    default_allow: false,
    required_roles: ["operator"],
    allowed_actions: [],
  }).reason, "POLICY_ALLOWED_ACTIONS_INVALID");
  assert.equal(validatePolicySchema({
    default_allow: false,
    required_roles: ["operator"],
    allowed_actions: ["applications read"],
  }).reason, "POLICY_ALLOWED_ACTIONS_INVALID");
  assert.equal(validatePolicySchema({
    default_allow: false,
    required_roles: ["operator"],
    allowed_resources: [],
  }).reason, "POLICY_ALLOWED_RESOURCES_INVALID");
  assert.equal(validatePolicySchema({
    default_allow: false,
    required_roles: ["operator"],
    allowed_resources: ["application:<script>"],
  }).reason, "POLICY_ALLOWED_RESOURCES_INVALID");
  assert.equal(validatePolicySchema({
    default_allow: false,
    required_roles: ["operator"],
    unrecognized_rule: true,
  }).reason, "POLICY_SCHEMA_UNSUPPORTED");
  assert.equal(evaluatePolicy({ default_allow: false }, {}).reason, "POLICY_AUTHORIZATION_RULE_REQUIRED");
  assert.equal(evaluatePolicy({
    default_allow: false,
    required_roles: ["operator"],
  }, {
    roles: [{ role: "operator" }, "viewer\noperator"],
  }).reason, "ROLE_MISSING");
});

test("signed policy bundle rejects incomplete authorization rules before activation", () => {
  const keys = generatePolicyKeys();
  const bundle = createSignedPolicyBundle({
    payload: {
      ...referencePayload(),
      policy: { default_allow: false },
    },
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  const result = verifyPolicyBundle({
    bundle,
    trustedKeys: { "policy-key-v1": keys.v1.publicKey },
    now: new Date("2026-07-24T00:05:00.000Z"),
  });
  assert.equal(result.ok, false);
  assert.equal(result.reason, "POLICY_AUTHORIZATION_RULE_REQUIRED");
});

test("policy store rejects replay conflicting generation and rollback", () => {
  const keys = generatePolicyKeys();
  const store = createPolicyBundleStore({
    trustedKeys: { "policy-key-v1": keys.v1.publicKey },
    now: () => new Date("2026-07-24T00:05:00.000Z"),
  });
  const v1 = createSignedPolicyBundle({
    payload: referencePayload({ version: "policy-v1" }),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  const conflictingV1 = createSignedPolicyBundle({
    payload: referencePayload({
      version: "policy-v1",
      policy: {
        default_allow: false,
        required_roles: ["admin"],
      },
    }),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  const v2 = createSignedPolicyBundle({
    payload: referencePayload({ version: "policy-v2" }),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });

  assert.equal(store.applyBundle(v1).ok, true);
  assert.equal(store.applyBundle(v1).reason, "POLICY_BUNDLE_REPLAY");
  assert.equal(store.applyBundle(conflictingV1).reason, "POLICY_VERSION_CONFLICT");
  assert.equal(store.applyBundle(v2).ok, true);
  assert.equal(store.applyBundle(v1).reason, "POLICY_BUNDLE_ROLLBACK");
  assert.equal(store.state().active.version, "policy-v2");
  assert.equal(store.state().high_watermark.generation, 2);
});

test("policy store honors a persisted generation high-water mark", () => {
  const keys = generatePolicyKeys();
  const store = createPolicyBundleStore({
    trustedKeys: { "policy-key-v1": keys.v1.publicKey },
    acceptedState: {
      version: "policy-v2",
      generation: 2,
      digest: "a".repeat(64),
    },
    now: () => new Date("2026-07-24T00:05:00.000Z"),
  });
  const v1 = createSignedPolicyBundle({
    payload: referencePayload({ version: "policy-v1" }),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  assert.equal(store.applyBundle(v1).reason, "POLICY_BUNDLE_ROLLBACK");
});

test("policy persistence rejects durable rollback and permits exact-current recovery", async () => {
  const keys = generatePolicyKeys();
  const runtime = policyRuntimeForVersion(keys, "policy-v2");
  const active = runtime.store.state().active;

  const rollbackPool = createPolicyPersistencePool([{
    bundle_version: "policy-v3",
    key_id: "policy-key-v1",
    digest: "b".repeat(64),
  }]);
  await assert.rejects(
    () => persistPolicyBundleState(rollbackPool, runtime),
    { code: "POLICY_BUNDLE_ROLLBACK" },
  );
  assert.ok(rollbackPool.commands.includes("ROLLBACK"));

  const recoveryPool = createPolicyPersistencePool([{
    bundle_version: "policy-v2",
    key_id: "policy-key-v1",
    digest: active.digest,
  }]);
  const recovered = await persistPolicyBundleState(recoveryPool, runtime);
  assert.equal(recovered.persisted, true);
  assert.equal(recovered.idempotent, true);
  assert.equal(recovered.generation, 2);
  assert.equal(recoveryPool.insertCount, 0);
});

test("policy generation migration enforces a database anti-rollback guard", () => {
  const migration = readFileSync(
    new URL("../migrations/007_policy_generation_guard.sql", import.meta.url),
    "utf8",
  );
  assert.match(migration, /policy_generation bigint/);
  assert.match(migration, /POLICY_BUNDLE_ROLLBACK/);
  assert.match(migration, /POLICY_VERSION_CONFLICT/);
  assert.match(migration, /POLICY_ACCEPTED_BUNDLE_IMMUTABLE/);
  assert.match(migration, /CREATE TRIGGER policy_bundle_generation_guard/);
});

test("policy decision persistence rolls back decision row when audit write fails", async () => {
  const request = {
    method: "GET",
    url: "/api/v1/applications?access_token=secret-access-token",
  };
  const routeContext = {
    method: "GET",
    route: "GET /api/v1/applications",
    action: "applications.read",
    resource_type: "application_collection",
    resource_id: null,
    resource: "application_collection:*",
  };
  const decision = {
    allow: false,
    reason: "ROLE_MISSING",
    bundle_version: "policy-v1",
    policy_digest: "a".repeat(64),
  };
  const session = {
    id: "11111111-1111-4111-8111-111111111111",
    user_id: "viewer@example.test",
    roles: ["viewer"],
    mfa_level: "mfa",
    device_managed: true,
    device_revoked: false,
    authorization_context: {
      workload_identity: "spiffe://hexshield.test/ns/platform/sa/viewer",
    },
  };

  const failingPool = createTransactionalPolicyDecisionPool({ failAudit: true });
  await assert.rejects(
    () => recordPolicyDecision(failingPool, { decision, session, request, routeContext }),
    { code: "policy_decision_persistence_failed" },
  );
  assert.deepEqual(failingPool.commands, ["BEGIN", "ROLLBACK"]);
  assert.equal(failingPool.policyDecisions.length, 0);
  assert.equal(failingPool.auditEvents.length, 0);
  assert.equal(failingPool.released, true);
  assert.doesNotMatch(JSON.stringify(failingPool), /secret-access-token|access_token|Authorization|Bearer|cookie/i);

  const successPool = createTransactionalPolicyDecisionPool();
  await recordPolicyDecision(successPool, { decision, session, request, routeContext });
  assert.deepEqual(successPool.commands, ["BEGIN", "COMMIT"]);
  assert.equal(successPool.policyDecisions.length, 1);
  assert.equal(successPool.auditEvents.length, 1);
  assert.equal(successPool.policyDecisions[0].decision_context.route, "GET /api/v1/applications");
  assert.equal(successPool.policyDecisions[0].decision_context.workload_identity_present, true);
  assert.match(successPool.policyDecisions[0].decision_context.workload_identity_hash, /^[a-f0-9]{64}$/);
  assert.match(successPool.policyDecisions[0].user_id, /^[a-f0-9]{64}$/);
  assert.equal(successPool.auditEvents[0].details.route, "GET /api/v1/applications");
  assert.match(successPool.auditEvents[0].details.subject_hash, /^[a-f0-9]{64}$/);
  assert.equal(successPool.auditEvents[0].details.workload_identity_present, true);
  assert.match(successPool.auditEvents[0].details.workload_identity_hash, /^[a-f0-9]{64}$/);
  assert.equal(successPool.auditEvents[0].actor, "policy-subject");
  assert.equal(successPool.released, true);
  assert.doesNotMatch(JSON.stringify(successPool), /viewer@example\.test|spiffe:\/\/hexshield\.test|secret-access-token|access_token|Authorization|Bearer|cookie/i);
});

function generatePolicyKeys() {
  return {
    v1: generateKeyPairSync("ed25519"),
    v2: generateKeyPairSync("ed25519"),
  };
}

function referencePayload(overrides = {}) {
  return {
    bundle_type: "OPA_SIGNED_BUNDLE",
    version: overrides.version ?? "policy-v1",
    issued_at: overrides.issued_at ?? "2026-07-24T00:00:00.000Z",
    expires_at: overrides.expires_at ?? "2026-07-24T01:00:00.000Z",
    policy: overrides.policy ?? {
      default_allow: false,
      allowed_actions: ["applications.read"],
      allowed_resources: ["application_collection:*"],
      required_roles: ["operator"],
      mfa_required: true,
      managed_device_required: true,
    },
  };
}

function policyRuntimeForVersion(keys, version) {
  const store = createPolicyBundleStore({
    trustedKeys: { "policy-key-v1": keys.v1.publicKey },
    now: () => new Date("2026-07-24T00:05:00.000Z"),
  });
  const bundle = createSignedPolicyBundle({
    payload: referencePayload({ version }),
    keyId: "policy-key-v1",
    signingKey: keys.v1.privateKey,
  });
  assert.equal(store.applyBundle(bundle).ok, true);
  return {
    store,
    contains_live_opa_evidence: false,
  };
}

function createPolicyPersistencePool(acceptedRows) {
  const state = {
    commands: [],
    insertCount: 0,
    async query(sql) {
      const normalized = String(sql).trim();
      if (["BEGIN", "COMMIT", "ROLLBACK"].includes(normalized)) {
        state.commands.push(normalized);
        return { rowCount: 0, rows: [] };
      }
      if (normalized.startsWith("LOCK TABLE")) {
        return { rowCount: 0, rows: [] };
      }
      if (normalized.includes("FROM policy_bundle_versions")) {
        return { rowCount: acceptedRows.length, rows: acceptedRows };
      }
      if (normalized.includes("INSERT INTO policy_bundle_versions")) {
        state.insertCount += 1;
        return { rowCount: 1, rows: [{ digest: "inserted" }] };
      }
      if (normalized.includes("INSERT INTO audit_events")) {
        return { rowCount: 1, rows: [] };
      }
      throw new Error(`unexpected policy persistence query: ${normalized}`);
    },
  };
  return state;
}

function createTransactionalPolicyDecisionPool({ failAudit = false } = {}) {
  const state = {
    commands: [],
    policyDecisions: [],
    auditEvents: [],
    released: false,
  };
  let stagedDecisions = [];
  let stagedAudits = [];
  const client = {
    async query(sql, params = []) {
      const normalized = String(sql).trim();
      if (normalized === "BEGIN") {
        state.commands.push("BEGIN");
        stagedDecisions = [];
        stagedAudits = [];
        return { rowCount: 0, rows: [] };
      }
      if (normalized === "COMMIT") {
        state.commands.push("COMMIT");
        state.policyDecisions.push(...stagedDecisions);
        state.auditEvents.push(...stagedAudits);
        stagedDecisions = [];
        stagedAudits = [];
        return { rowCount: 0, rows: [] };
      }
      if (normalized === "ROLLBACK") {
        state.commands.push("ROLLBACK");
        stagedDecisions = [];
        stagedAudits = [];
        return { rowCount: 0, rows: [] };
      }
      if (normalized.includes("INSERT INTO policy_decision_events")) {
        stagedDecisions.push({
          session_id: params[0],
          user_id: params[1],
          allowed: params[2],
          reason: params[3],
          bundle_version: params[4],
          policy_digest: params[5],
          decision_context: params[6],
        });
        return { rowCount: 1, rows: [] };
      }
      if (normalized.includes("INSERT INTO audit_events")) {
        if (failAudit) {
          throw new Error("fixture audit insert failed");
        }
        stagedAudits.push({
          action: "policy.decision_recorded",
          actor: params[0],
          correlation_id: params[1],
          details: params[2],
        });
        return { rowCount: 1, rows: [] };
      }
      throw new Error(`unexpected transactional policy decision query: ${normalized}`);
    },
    release() {
      state.released = true;
    },
  };
  state.connect = async () => client;
  return state;
}
