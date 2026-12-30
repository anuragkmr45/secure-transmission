import { createHash } from "node:crypto";

export function createIssuedResponseState({ issuedResponses = [], issuedResponseSequence = 0 } = {}) {
  return {
    issued_responses: issuedResponses.map((entry) => structuredClone(entry)),
    issued_response_sequence: Number.isInteger(issuedResponseSequence) ? issuedResponseSequence : 0,
  };
}

export function nextIssuedResponseNonce(state, prefix) {
  state.issued_response_sequence = Number(state.issued_response_sequence ?? 0) + 1;
  return `${prefix}:n${state.issued_response_sequence}`;
}

export function recordIssuedResponse({
  state,
  plane,
  resourceKind,
  nodeId,
  typeUrl,
  version,
  nonce,
  generation,
  resourceNames = [],
  resources = [],
  response = null,
  snapshot = null,
  secretResponsesByName = null,
  maxEntries = 80,
}) {
  const entry = {
    plane,
    resource_kind: resourceKind,
    node_id: nodeId,
    type_url: typeUrl,
    version,
    nonce,
    generation,
    resource_names: normalizeResourceNames(resourceNames),
    resource_digest: digestResources(resources),
    status: "SERVED",
    issued_at: new Date().toISOString(),
    acknowledged_at: null,
    response: response ? structuredClone(response) : null,
    snapshot: snapshot ? structuredClone(snapshot) : null,
    secret_responses_by_name: secretResponsesByName ? structuredClone(secretResponsesByName) : null,
  };
  state.issued_responses ??= [];
  state.issued_responses.push(entry);
  while (state.issued_responses.length > maxEntries) {
    state.issued_responses.shift();
  }
  return entry;
}

export function validateIssuedResponseAcknowledgement({
  state,
  plane,
  resourceKind,
  nodeId,
  typeUrl,
  versionInfo,
  responseNonce,
  resourceNames = [],
  generation = null,
  expectedDigest = null,
  mode = "ack",
}) {
  const prefix = `${plane}_${mode}`;
  if (!responseNonce) {
    return { ok: false, reason: `${prefix}_metadata_missing` };
  }

  const issued = state.issued_responses ?? [];
  const nonceMatches = issued.filter((entry) => entry.plane === plane && entry.nonce === responseNonce);
  const candidates = nonceMatches.filter((entry) => entry.resource_kind === resourceKind);
  if (candidates.length === 0) {
    return { ok: false, reason: `${prefix}_not_issued` };
  }

  const resourceNamesNormalized = normalizeResourceNames(resourceNames);
  const entry = candidates.find((candidate) => (
    candidate.node_id === nodeId
    && candidate.type_url === typeUrl
    && (mode === "nack" || !versionInfo || candidate.version === versionInfo)
    && resourceNamesCompatible(candidate.resource_names, resourceNamesNormalized)
  ));
  if (!entry) {
    return { ok: false, reason: `${prefix}_binding_mismatch` };
  }
  if (entry.status !== "SERVED") {
    return { ok: false, reason: `${prefix}_replay_rejected` };
  }
  if (generation !== null && generation !== undefined && Number(generation) !== Number(entry.generation)) {
    return { ok: false, reason: `${prefix}_generation_mismatch` };
  }
  const actualDigest = digestResources(entry.response?.resources ?? []);
  if (actualDigest !== entry.resource_digest) {
    return { ok: false, reason: `${prefix}_ledger_digest_mismatch` };
  }
  if (expectedDigest && expectedDigest !== entry.resource_digest) {
    return { ok: false, reason: `${prefix}_resource_digest_mismatch` };
  }
  return { ok: true, entry };
}

export function markIssuedResponseAcknowledged(entry, status) {
  entry.status = status;
  entry.acknowledged_at = new Date().toISOString();
}

export function digestResources(resources) {
  return `sha256:${createHash("sha256").update(canonicalJson(resources)).digest("hex")}`;
}

export function normalizeResourceNames(resourceNames = []) {
  if (!Array.isArray(resourceNames)) {
    return [];
  }
  return [...new Set(resourceNames.map((name) => String(name ?? "").trim()).filter(Boolean))].sort();
}

function canonicalJson(value) {
  return JSON.stringify(canonicalize(value));
}

function canonicalize(value) {
  if (Buffer.isBuffer(value)) {
    return { __buffer_sha256: createHash("sha256").update(value).digest("hex"), byte_length: value.length };
  }
  if (ArrayBuffer.isView(value)) {
    const bytes = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
    return { __buffer_sha256: createHash("sha256").update(bytes).digest("hex"), byte_length: bytes.length };
  }
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value).sort().map((key) => [key, canonicalize(value[key])]),
    );
  }
  return value;
}

function sameArray(left, right) {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function resourceNamesCompatible(issuedResourceNames, acknowledgedResourceNames) {
  return acknowledgedResourceNames.length === 0 || sameArray(issuedResourceNames, acknowledgedResourceNames);
}
