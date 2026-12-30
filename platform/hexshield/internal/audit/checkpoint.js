import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { redactObject } from "../logging/redaction.js";

export const AUDIT_EVENT_CHECKPOINT_SCHEMA_VERSION = 1;
export const DEFAULT_MAX_AUDIT_EXPORT_EVENTS = 5000;

const AUDIT_EXPORT_SOURCES = Object.freeze([
  "audit_events",
  "bff_session_events",
]);

export class AuditCheckpointError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = "AuditCheckpointError";
    this.code = code;
    this.details = redactObject(details);
  }
}

export function loadAuditEventExport(filePath) {
  try {
    return JSON.parse(readFileSync(filePath, "utf8"));
  } catch (error) {
    throw new AuditCheckpointError(
      "audit_export_read_failed",
      "audit event export could not be read",
      { path: filePath, error: error.message },
    );
  }
}

export function loadAuditEventCheckpoint(filePath) {
  try {
    return JSON.parse(readFileSync(filePath, "utf8"));
  } catch (error) {
    throw new AuditCheckpointError(
      "audit_checkpoint_read_failed",
      "audit event checkpoint could not be read",
      { path: filePath, error: error.message },
    );
  }
}

export function createAuditEventCheckpoint({
  exportDocument,
  generatedAt = new Date(),
  previousDigest = null,
  maxEvents = DEFAULT_MAX_AUDIT_EXPORT_EVENTS,
} = {}) {
  const normalized = normalizeAuditEventExport(exportDocument, { maxEvents });
  const generatedAtIso = normalizeDate(generatedAt, "generatedAt").toISOString();
  const eventDigests = normalized.events.map((event, index) => digest({
    index,
    source: event.source,
    row: event.row,
  }));
  return redactObject({
    schema_version: AUDIT_EVENT_CHECKPOINT_SCHEMA_VERSION,
    checkpoint_type: "hexshield.audit_events.v1",
    generated_at: generatedAtIso,
    previous_digest: previousDigest ?? null,
    event_count: normalized.events.length,
    source_counts: normalized.source_counts,
    first_created_at: normalized.first_created_at,
    last_created_at: normalized.last_created_at,
    chain_digest: digest({
      schema_version: AUDIT_EVENT_CHECKPOINT_SCHEMA_VERSION,
      checkpoint_type: "hexshield.audit_events.v1",
      previous_digest: previousDigest ?? null,
      event_digests: eventDigests,
    }),
    event_digest_count: eventDigests.length,
    redacted: true,
    raw_event_details_included: false,
  });
}

export function verifyAuditEventCheckpoint({
  exportDocument,
  checkpoint,
  maxEvents = DEFAULT_MAX_AUDIT_EXPORT_EVENTS,
} = {}) {
  try {
    const expected = createAuditEventCheckpoint({
      exportDocument,
      generatedAt: checkpoint?.generated_at ?? new Date(0),
      previousDigest: checkpoint?.previous_digest ?? null,
      maxEvents,
    });
    const mismatches = [];
    for (const field of [
      "schema_version",
      "checkpoint_type",
      "previous_digest",
      "event_count",
      "first_created_at",
      "last_created_at",
      "chain_digest",
      "event_digest_count",
    ]) {
      if (checkpoint?.[field] !== expected[field]) {
        mismatches.push(field);
      }
    }
    if (JSON.stringify(checkpoint?.source_counts ?? {}) !== JSON.stringify(expected.source_counts)) {
      mismatches.push("source_counts");
    }
    return redactObject({
      ok: mismatches.length === 0,
      reason: mismatches.length === 0 ? null : "AUDIT_CHECKPOINT_MISMATCH",
      mismatch_fields: mismatches,
      expected,
      actual: safeCheckpointSummary(checkpoint),
    });
  } catch (error) {
    return redactObject({
      ok: false,
      reason: error.code ?? "AUDIT_CHECKPOINT_INVALID",
      mismatch_fields: [],
      expected: null,
      actual: safeCheckpointSummary(checkpoint),
    });
  }
}

export function normalizeAuditEventExport(
  exportDocument,
  { maxEvents = DEFAULT_MAX_AUDIT_EXPORT_EVENTS } = {},
) {
  if (!Number.isInteger(maxEvents) || maxEvents <= 0) {
    throw new AuditCheckpointError(
      "audit_export_max_events_invalid",
      "audit export maxEvents must be a positive integer",
      { maxEvents },
    );
  }
  const events = [];
  for (const source of AUDIT_EXPORT_SOURCES) {
    const rows = rowsForSource(exportDocument, source);
    for (const row of rows) {
      events.push(normalizeAuditEventRow(source, row));
    }
  }
  if (events.length > maxEvents) {
    throw new AuditCheckpointError(
      "audit_export_event_limit_exceeded",
      "audit export exceeds the bounded checkpoint event limit",
      { event_count: events.length, maxEvents },
    );
  }
  assertMonotonicEventOrder(events);
  return {
    events,
    source_counts: AUDIT_EXPORT_SOURCES.reduce((counts, source) => {
      counts[source] = events.filter((event) => event.source === source).length;
      return counts;
    }, {}),
    first_created_at: events[0]?.created_at ?? null,
    last_created_at: events.at(-1)?.created_at ?? null,
  };
}

function rowsForSource(exportDocument, source) {
  if (Array.isArray(exportDocument)) {
    return source === "audit_events" ? exportDocument : [];
  }
  const rows = exportDocument?.[source];
  if (rows === undefined) {
    return [];
  }
  if (!Array.isArray(rows)) {
    throw new AuditCheckpointError(
      "audit_export_source_invalid",
      "audit export source must be an array",
      { source },
    );
  }
  return rows;
}

function normalizeAuditEventRow(source, row) {
  if (!row || typeof row !== "object" || Array.isArray(row)) {
    throw new AuditCheckpointError(
      "audit_export_event_invalid",
      "audit export event must be an object",
      { source },
    );
  }
  const createdAt = normalizeDate(row.created_at, `${source}.created_at`).toISOString();
  const eventName = source === "audit_events" ? row.action : row.event_type;
  if (typeof eventName !== "string" || eventName.trim().length === 0) {
    throw new AuditCheckpointError(
      "audit_export_event_type_invalid",
      "audit export event is missing an action or event_type",
      { source },
    );
  }
  const rowEnvelope = {
    id: stringOrNull(row.id),
    source,
    action: source === "audit_events" ? eventName : null,
    event_type: source === "bff_session_events" ? eventName : null,
    actor: stringOrDefault(row.actor, "system"),
    correlation_id: stringOrNull(row.correlation_id),
    application_id: stringOrNull(row.application_id),
    session_id: stringOrNull(row.session_id),
    created_at: createdAt,
    details_digest: digest(row.details ?? {}),
  };
  return {
    source,
    created_at: createdAt,
    row: rowEnvelope,
  };
}

function assertMonotonicEventOrder(events) {
  for (let index = 1; index < events.length; index += 1) {
    const previous = Date.parse(events[index - 1].created_at);
    const current = Date.parse(events[index].created_at);
    if (current < previous) {
      throw new AuditCheckpointError(
        "audit_export_order_invalid",
        "audit export events must be ordered by created_at ascending",
        { index },
      );
    }
  }
}

function safeCheckpointSummary(checkpoint) {
  return redactObject({
    schema_version: checkpoint?.schema_version ?? null,
    checkpoint_type: checkpoint?.checkpoint_type ?? null,
    generated_at: checkpoint?.generated_at ?? null,
    previous_digest: checkpoint?.previous_digest ?? null,
    event_count: checkpoint?.event_count ?? null,
    source_counts: checkpoint?.source_counts ?? null,
    first_created_at: checkpoint?.first_created_at ?? null,
    last_created_at: checkpoint?.last_created_at ?? null,
    chain_digest: checkpoint?.chain_digest ?? null,
    event_digest_count: checkpoint?.event_digest_count ?? null,
    redacted: checkpoint?.redacted === true,
    raw_event_details_included: checkpoint?.raw_event_details_included === true,
  });
}

function stringOrNull(value) {
  return typeof value === "string" && value.trim().length > 0 ? value : null;
}

function stringOrDefault(value, fallback) {
  return typeof value === "string" && value.trim().length > 0 ? value : fallback;
}

function normalizeDate(value, field) {
  const parsed = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    throw new AuditCheckpointError(
      "audit_export_date_invalid",
      "audit export contains an invalid timestamp",
      { field },
    );
  }
  return parsed;
}

function canonicalJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function digest(value) {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}
