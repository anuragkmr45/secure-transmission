import { createHash, sign, verify } from "node:crypto";

const POLICY_FIELDS = new Set([
  "allowed_actions",
  "allowed_resources",
  "allowed_workload_identities",
  "default_allow",
  "managed_device_required",
  "mfa_required",
  "required_roles",
]);

export function createSignedPolicyBundle({ payload, keyId, signingKey, privateKey }) {
  const envelope = { key_id: keyId, payload };
  const signatureInput = Buffer.from(canonicalJson(envelope));
  return {
    ...envelope,
    signature: sign(null, signatureInput, signingKey ?? privateKey).toString("base64url"),
    signature_alg: "Ed25519",
    digest: digestPayload(payload),
  };
}

export function verifyPolicyBundle({ bundle, trustedKeys, now = new Date(), maxStalenessSeconds = 3600 }) {
  const normalized = normalizeBundle(bundle);
  if (!normalized.ok) {
    return normalized;
  }
  const publicKey = trustedKeys?.[normalized.bundle.key_id];
  if (!publicKey) {
    return { ok: false, reason: "SIGNING_KEY_UNTRUSTED" };
  }
  const signatureInput = Buffer.from(canonicalJson({
    key_id: normalized.bundle.key_id,
    payload: normalized.bundle.payload,
  }));
  const signatureOk = verify(null, signatureInput, publicKey, Buffer.from(normalized.bundle.signature, "base64url"));
  if (!signatureOk) {
    return { ok: false, reason: "SIGNATURE_INVALID" };
  }
  const freshness = evaluateBundleFreshness(normalized.bundle.payload, { now, maxStalenessSeconds });
  if (!freshness.ok) {
    return freshness;
  }
  const policyValidation = validatePolicySchema(normalized.bundle.payload.policy);
  if (!policyValidation.ok) {
    return policyValidation;
  }
  return {
    ok: true,
    bundle: normalized.bundle,
    policy: normalized.bundle.payload.policy,
    key_id: normalized.bundle.key_id,
    digest: digestPayload(normalized.bundle.payload),
    generation: normalized.generation,
  };
}

export function createPolicyBundleStore({
  trustedKeys = {},
  maxStalenessSeconds = 3600,
  now = () => new Date(),
  acceptedState = null,
} = {}) {
  let active = null;
  let lastKnownGood = null;
  let highWatermark = normalizeAcceptedState(acceptedState);
  const acceptedDigests = new Set(highWatermark?.digest ? [highWatermark.digest] : []);
  const history = [];
  return {
    applyBundle(bundle) {
      const result = verifyPolicyBundle({ bundle, trustedKeys, now: now(), maxStalenessSeconds });
      const replayResult = result.ok ? evaluateReplay(result, highWatermark, acceptedDigests) : null;
      const accepted = result.ok && replayResult.ok;
      history.push({
        accepted,
        reason: result.reason ?? replayResult?.reason ?? "ACCEPTED",
        key_id: bundle?.key_id ?? null,
        digest: result.digest ?? bundle?.digest ?? null,
        version: bundle?.payload?.version ?? null,
        generation: result.generation ?? null,
        observed_at: now().toISOString(),
      });
      if (!result.ok) {
        return { ...result, active: publicBundleState(active), last_known_good: publicBundleState(lastKnownGood) };
      }
      if (!replayResult.ok) {
        return { ...replayResult, active: publicBundleState(active), last_known_good: publicBundleState(lastKnownGood) };
      }
      active = {
        bundle: result.bundle,
        digest: result.digest,
        generation: result.generation,
        accepted_at: now().toISOString(),
      };
      lastKnownGood = active;
      highWatermark = {
        version: result.bundle.payload.version,
        generation: result.generation,
        digest: result.digest,
      };
      acceptedDigests.add(result.digest);
      return { ok: true, active: publicBundleState(active), last_known_good: publicBundleState(lastKnownGood) };
    },
    evaluate(input) {
      if (!active) {
        return deny("POLICY_BUNDLE_REQUIRED", active, lastKnownGood);
      }
      const freshness = evaluateBundleFreshness(active.bundle.payload, { now: now(), maxStalenessSeconds });
      if (!freshness.ok) {
        return deny(freshness.reason, active, lastKnownGood);
      }
      return evaluatePolicy(active.bundle.payload.policy, input, active, lastKnownGood);
    },
    state() {
      return {
        active: publicBundleState(active),
        last_known_good: publicBundleState(lastKnownGood),
        high_watermark: highWatermark ? { ...highWatermark } : null,
        history: [...history],
      };
    },
  };
}

export function evaluatePolicy(policy = {}, input = {}, active = null, lastKnownGood = null) {
  const validation = validatePolicySchema(policy);
  if (!validation.ok) {
    return deny(validation.reason, active, lastKnownGood);
  }
  const roles = new Set(normalizeList(input.effective_roles ?? input.roles));
  for (const role of normalizeList(policy.required_roles)) {
    if (!roles.has(role)) {
      return deny("ROLE_MISSING", active, lastKnownGood);
    }
  }
  if (policy.mfa_required === true && !["mfa", "step_up"].includes(input.mfa_level)) {
    return deny("MFA_REQUIRED", active, lastKnownGood);
  }
  if (policy.managed_device_required === true && input.device_managed !== true) {
    return deny("MANAGED_DEVICE_REQUIRED", active, lastKnownGood);
  }
  if (input.device_revoked === true) {
    return deny("DEVICE_REVOKED", active, lastKnownGood);
  }
  if (input.device_quarantined === true) {
    return deny("DEVICE_QUARANTINED", active, lastKnownGood);
  }
  if (policy.allowed_workload_identities !== undefined) {
    const allowedWorkloads = new Set(normalizeList(policy.allowed_workload_identities));
    const workloadIdentity = safeWorkloadIdentity(input.workload_identity);
    if (!workloadIdentity) {
      return deny("WORKLOAD_IDENTITY_REQUIRED", active, lastKnownGood);
    }
    if (!allowedWorkloads.has(workloadIdentity)) {
      return deny("WORKLOAD_IDENTITY_NOT_ALLOWED", active, lastKnownGood);
    }
  }
  if (input.action) {
    const allowedActions = new Set(normalizeList(policy.allowed_actions));
    if (allowedActions.size === 0) {
      return deny("ACTION_RULE_REQUIRED", active, lastKnownGood);
    }
    if (!allowedActions.has(input.action)) {
      return deny("ACTION_NOT_ALLOWED", active, lastKnownGood);
    }
  }
  if (input.resource) {
    const allowedResources = normalizeList(policy.allowed_resources);
    if (allowedResources.length === 0) {
      return deny("RESOURCE_RULE_REQUIRED", active, lastKnownGood);
    }
    if (!allowedResources.some((pattern) => resourcePatternMatches(pattern, input.resource))) {
      return deny("RESOURCE_NOT_ALLOWED", active, lastKnownGood);
    }
  }
  return {
    allow: true,
    reason: "OPA_BUNDLE_AUTHORIZED",
    policy_digest: active?.digest ?? null,
    bundle_version: active?.bundle.payload.version ?? null,
    last_known_good_digest: lastKnownGood?.digest ?? null,
  };
}

export function validatePolicySchema(policy) {
  if (!isPlainObject(policy)) {
    return { ok: false, reason: "POLICY_REQUIRED" };
  }
  const unknownFields = Object.keys(policy).filter((field) => !POLICY_FIELDS.has(field));
  if (unknownFields.length > 0) {
    return { ok: false, reason: "POLICY_SCHEMA_UNSUPPORTED" };
  }
  if (typeof policy.default_allow !== "boolean") {
    return { ok: false, reason: "POLICY_DEFAULT_ALLOW_REQUIRED" };
  }
  if (policy.default_allow !== false) {
    return { ok: false, reason: "POLICY_DEFAULT_ALLOW_FORBIDDEN" };
  }
  if (policy.required_roles !== undefined && !isNonEmptyStringList(policy.required_roles)) {
    return { ok: false, reason: "POLICY_REQUIRED_ROLES_INVALID" };
  }
  if (policy.allowed_actions !== undefined && !isNonEmptyStringList(policy.allowed_actions)) {
    return { ok: false, reason: "POLICY_ALLOWED_ACTIONS_INVALID" };
  }
  if (policy.allowed_resources !== undefined && !isNonEmptyStringList(policy.allowed_resources)) {
    return { ok: false, reason: "POLICY_ALLOWED_RESOURCES_INVALID" };
  }
  if (policy.allowed_workload_identities !== undefined && !isNonEmptyWorkloadIdentityList(policy.allowed_workload_identities)) {
    return { ok: false, reason: "POLICY_ALLOWED_WORKLOAD_IDENTITIES_INVALID" };
  }
  if (policy.mfa_required !== undefined && typeof policy.mfa_required !== "boolean") {
    return { ok: false, reason: "POLICY_MFA_REQUIRED_INVALID" };
  }
  if (policy.managed_device_required !== undefined && typeof policy.managed_device_required !== "boolean") {
    return { ok: false, reason: "POLICY_MANAGED_DEVICE_REQUIRED_INVALID" };
  }
  const hasAuthorizationRule =
    isNonEmptyStringList(policy.required_roles) ||
    isNonEmptyWorkloadIdentityList(policy.allowed_workload_identities) ||
    policy.mfa_required === true ||
    policy.managed_device_required === true;
  if (!hasAuthorizationRule) {
    return { ok: false, reason: "POLICY_AUTHORIZATION_RULE_REQUIRED" };
  }
  return { ok: true };
}

export function validateSigningKeyRotation({ trustedKeys = {}, activeKeyId, nextKeyId, retiredKeyIds = [] } = {}) {
  if (!activeKeyId || !trustedKeys[activeKeyId]) {
    return { ok: false, reason: "ACTIVE_SIGNING_KEY_REQUIRED" };
  }
  if (nextKeyId && !trustedKeys[nextKeyId]) {
    return { ok: false, reason: "NEXT_SIGNING_KEY_UNTRUSTED" };
  }
  if (retiredKeyIds.includes(activeKeyId) || (nextKeyId && retiredKeyIds.includes(nextKeyId))) {
    return { ok: false, reason: "TRUSTED_KEY_MARKED_RETIRED" };
  }
  return {
    ok: true,
    active_key_id: activeKeyId,
    next_key_id: nextKeyId ?? null,
    retired_key_ids: [...retiredKeyIds],
  };
}

function normalizeBundle(bundle) {
  if (!bundle || typeof bundle !== "object") {
    return { ok: false, reason: "BUNDLE_REQUIRED" };
  }
  if (bundle.signature_alg !== "Ed25519") {
    return { ok: false, reason: "SIGNATURE_ALGORITHM_UNSUPPORTED" };
  }
  if (!bundle.key_id || !bundle.signature || !bundle.payload) {
    return { ok: false, reason: "BUNDLE_ENVELOPE_INCOMPLETE" };
  }
  if (!bundle.payload.policy || typeof bundle.payload.policy !== "object") {
    return { ok: false, reason: "POLICY_REQUIRED" };
  }
  const generation = policyGeneration(bundle.payload.version);
  if (!generation) {
    return { ok: false, reason: "POLICY_VERSION_INVALID" };
  }
  return { ok: true, bundle, generation };
}

function evaluateBundleFreshness(payload, { now, maxStalenessSeconds }) {
  const issuedAt = payload.issued_at ? new Date(payload.issued_at) : null;
  const expiresAt = payload.expires_at ? new Date(payload.expires_at) : null;
  if (!issuedAt || Number.isNaN(issuedAt.getTime())) {
    return { ok: false, reason: "BUNDLE_ISSUED_AT_REQUIRED" };
  }
  if (!expiresAt || Number.isNaN(expiresAt.getTime())) {
    return { ok: false, reason: "BUNDLE_EXPIRES_AT_REQUIRED" };
  }
  if (issuedAt > now) {
    return { ok: false, reason: "BUNDLE_NOT_YET_VALID" };
  }
  if (expiresAt <= now) {
    return { ok: false, reason: "POLICY_BUNDLE_EXPIRED" };
  }
  if ((now.getTime() - issuedAt.getTime()) / 1000 > maxStalenessSeconds) {
    return { ok: false, reason: "POLICY_BUNDLE_STALE" };
  }
  return { ok: true };
}

function deny(reason, active, lastKnownGood) {
  return {
    allow: false,
    reason,
    policy_digest: active?.digest ?? null,
    bundle_version: active?.bundle.payload.version ?? null,
    last_known_good_digest: lastKnownGood?.digest ?? null,
  };
}

function resourcePatternMatches(pattern, resource) {
  const normalizedPattern = String(pattern);
  const normalizedResource = String(resource);
  if (normalizedPattern === "*" || normalizedPattern === normalizedResource) {
    return true;
  }
  if (normalizedPattern.endsWith("*")) {
    return normalizedResource.startsWith(normalizedPattern.slice(0, -1));
  }
  return false;
}

function publicBundleState(state) {
  if (!state) {
    return null;
  }
  return {
    digest: state.digest,
    version: state.bundle.payload.version,
    generation: state.generation,
    key_id: state.bundle.key_id,
    accepted_at: state.accepted_at,
    issued_at: state.bundle.payload.issued_at,
    expires_at: state.bundle.payload.expires_at,
  };
}

function evaluateReplay(result, highWatermark, acceptedDigests) {
  if (!highWatermark) {
    return { ok: true };
  }
  if (result.generation < highWatermark.generation) {
    return { ok: false, reason: "POLICY_BUNDLE_ROLLBACK" };
  }
  if (result.generation === highWatermark.generation) {
    return {
      ok: false,
      reason: result.digest === highWatermark.digest
        ? "POLICY_BUNDLE_REPLAY"
        : "POLICY_VERSION_CONFLICT",
    };
  }
  if (acceptedDigests.has(result.digest)) {
    return { ok: false, reason: "POLICY_DIGEST_REPLAY" };
  }
  return { ok: true };
}

function normalizeAcceptedState(value) {
  if (!value) {
    return null;
  }
  const generation = Number.isSafeInteger(value.generation)
    ? value.generation
    : policyGeneration(value.version);
  if (!generation || typeof value.digest !== "string" || !value.digest) {
    throw new TypeError("acceptedState requires a positive generation and digest");
  }
  return {
    version: String(value.version ?? `policy-v${generation}`),
    generation,
    digest: value.digest,
  };
}

function policyGeneration(version) {
  const match = String(version ?? "").match(/(?:^|[-_.])v?([1-9][0-9]*)$/i);
  if (!match) {
    return null;
  }
  const generation = Number(match[1]);
  return Number.isSafeInteger(generation) ? generation : null;
}

function digestPayload(payload) {
  return createHash("sha256").update(canonicalJson(payload)).digest("hex");
}

function isNonEmptyStringList(value) {
  return Array.isArray(value) &&
    value.length > 0 &&
    value.every((item) => safePolicyString(item));
}

function isNonEmptyWorkloadIdentityList(value) {
  return Array.isArray(value) &&
    value.length > 0 &&
    value.every((item) => safeWorkloadIdentity(item));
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

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function normalizeList(value = []) {
  if (!Array.isArray(value)) {
    return [];
  }
  return [...new Set(value.map((item) => safePolicyString(item)).filter(Boolean))].sort();
}

function safePolicyString(value) {
  if (typeof value !== "string") {
    return null;
  }
  const text = value.trim();
  if (!text || text.length > 240 || /[\s"'<>\\]/.test(text)) {
    return null;
  }
  return /^[A-Za-z0-9._:@/*-]+$/.test(text) ? text : null;
}

function canonicalJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}
