import { DEFAULT_MAX_AUDIT_EXPORT_EVENTS } from "./checkpoint.js";
import { REDACTED, redactObject, redactSensitive } from "../logging/redaction.js";

export const DEFAULT_AUDIT_EXPORT_LIMIT = 1000;
export const DEFAULT_AUDIT_EXPORT_RETENTION_DAYS = 90;
export const AUDIT_EXPORT_SCHEMA_VERSION = 1;
const MAX_AUDIT_EXPORT_METADATA_LENGTH = 240;
const MAX_AUDIT_EXPORT_DETAIL_STRING_LENGTH = 2000;
const MAX_AUDIT_EXPORT_DETAIL_DEPTH = 6;
const MAX_AUDIT_EXPORT_OBJECT_KEYS = 80;
const MAX_AUDIT_EXPORT_ARRAY_ENTRIES = 50;
const TRUNCATED = "[TRUNCATED]";

export class AuditExportRequestError extends Error {
  constructor(message, { statusCode = 400, code = "audit_export_invalid" } = {}) {
    super(message);
    this.name = "AuditExportRequestError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export async function buildRuntimeAuditExport(pool, {
  searchParams = new URLSearchParams(),
  env = process.env,
  now = new Date(),
} = {}) {
  const query = normalizeAuditExportQuery({ searchParams, env, now });
  const rowLimit = query.limit + 1;
  const [auditRows, sessionRows] = await Promise.all([
    queryAuditEvents(pool, query, rowLimit),
    querySessionEvents(pool, query, rowLimit),
  ]);
  const selected = [...auditRows, ...sessionRows]
    .sort(compareAuditRows)
    .slice(0, rowLimit);
  if (selected.length > query.limit) {
    throw new AuditExportRequestError("audit export query exceeds the event limit", {
      statusCode: 413,
      code: "audit_export_event_limit_exceeded",
    });
  }

  const audit_events = selected
    .filter((row) => row.source === "audit_events")
    .map(({ source: _source, ...row }) => row);
  const bff_session_events = selected
    .filter((row) => row.source === "bff_session_events")
    .map(({ source: _source, ...row }) => row);

  return {
    schema_version: AUDIT_EXPORT_SCHEMA_VERSION,
    export_type: "hexshield.audit_events.export.v1",
    generated_at: query.generated_at,
    filters: {
      since: query.since,
      until: query.until,
      limit: query.limit,
      retention_days: query.retention_days,
    },
    event_count: selected.length,
    source_counts: {
      audit_events: audit_events.length,
      bff_session_events: bff_session_events.length,
    },
    raw_event_details_included: false,
    redacted: true,
    audit_events,
    bff_session_events,
  };
}

export function normalizeAuditExportQuery({
  searchParams = new URLSearchParams(),
  env = process.env,
  now = new Date(),
} = {}) {
  const nowDate = normalizeDate(now, "now");
  const generated_at = nowDate.toISOString();
  const retention_days = boundedInteger(env.HEXSHIELD_AUDIT_EXPORT_RETENTION_DAYS, DEFAULT_AUDIT_EXPORT_RETENTION_DAYS, 1, 3660);
  const maxLimit = boundedInteger(env.HEXSHIELD_AUDIT_EXPORT_MAX_EVENTS, DEFAULT_MAX_AUDIT_EXPORT_EVENTS, 1, DEFAULT_MAX_AUDIT_EXPORT_EVENTS);
  const limit = parseLimit(searchParams.get("limit"), Math.min(DEFAULT_AUDIT_EXPORT_LIMIT, maxLimit), maxLimit);
  const retentionFloor = new Date(nowDate.getTime() - retention_days * 24 * 60 * 60 * 1000);
  const since = searchParams.has("since")
    ? normalizeDate(searchParams.get("since"), "since")
    : retentionFloor;
  const until = searchParams.has("until")
    ? normalizeDate(searchParams.get("until"), "until")
    : nowDate;

  if (since < retentionFloor) {
    throw new AuditExportRequestError("audit export since is outside the configured retention window", {
      code: "audit_export_since_outside_retention",
    });
  }
  if (until > nowDate) {
    throw new AuditExportRequestError("audit export until cannot be in the future", {
      code: "audit_export_until_in_future",
    });
  }
  if (since > until) {
    throw new AuditExportRequestError("audit export since must be before until", {
      code: "audit_export_time_range_invalid",
    });
  }

  return {
    generated_at,
    since: since.toISOString(),
    until: until.toISOString(),
    limit,
    retention_days,
  };
}

async function queryAuditEvents(pool, query, rowLimit) {
  const result = await pool.query(`
    SELECT
      id::text AS id,
      action,
      actor,
      correlation_id,
      application_id::text AS application_id,
      details,
      created_at
    FROM audit_events
    WHERE created_at >= $1::timestamptz
      AND created_at <= $2::timestamptz
    ORDER BY created_at ASC, id ASC
    LIMIT $3
  `, [query.since, query.until, rowLimit]);
  return result.rows.map((row) => ({
    source: "audit_events",
    id: safeAuditMetadata(row.id, { fallback: "unknown" }),
    action: safeAuditMetadata(row.action),
    actor: safeAuditMetadata(row.actor),
    correlation_id: safeAuditMetadata(row.correlation_id),
    application_id: safeAuditMetadata(row.application_id),
    details: redactDetails(row.details),
    created_at: normalizeDate(row.created_at, "created_at").toISOString(),
  }));
}

async function querySessionEvents(pool, query, rowLimit) {
  const result = await pool.query(`
    SELECT
      id::text AS id,
      session_id::text AS session_id,
      event_type,
      actor,
      details,
      created_at
    FROM bff_session_events
    WHERE created_at >= $1::timestamptz
      AND created_at <= $2::timestamptz
    ORDER BY created_at ASC, id ASC
    LIMIT $3
  `, [query.since, query.until, rowLimit]);
  return result.rows.map((row) => ({
    source: "bff_session_events",
    id: safeAuditMetadata(row.id, { fallback: "unknown" }),
    session_id: safeAuditMetadata(row.session_id),
    event_type: safeAuditMetadata(row.event_type),
    actor: safeAuditMetadata(row.actor),
    details: redactDetails(row.details),
    created_at: normalizeDate(row.created_at, "created_at").toISOString(),
  }));
}

function parseLimit(value, fallback, maximum) {
  if (value === null) {
    return fallback;
  }
  if (!/^[1-9][0-9]*$/.test(value)) {
    throw new AuditExportRequestError("audit export limit must be a positive integer", {
      code: "audit_export_limit_invalid",
    });
  }
  const limit = Number(value);
  if (limit > maximum) {
    throw new AuditExportRequestError("audit export limit exceeds the configured maximum", {
      code: "audit_export_limit_exceeded",
    });
  }
  return limit;
}

function boundedInteger(value, fallback, minimum, maximum) {
  const number = Number(value ?? fallback);
  return Number.isInteger(number) && number >= minimum && number <= maximum ? number : fallback;
}

function normalizeDate(value, field) {
  const date = value instanceof Date ? value : new Date(String(value));
  if (!Number.isFinite(date.getTime())) {
    throw new AuditExportRequestError(`audit export ${field} must be an ISO timestamp`, {
      code: `audit_export_${field}_invalid`,
    });
  }
  return date;
}

function compareAuditRows(left, right) {
  const timeComparison = left.created_at.localeCompare(right.created_at);
  if (timeComparison !== 0) {
    return timeComparison;
  }
  const sourceComparison = left.source.localeCompare(right.source);
  return sourceComparison !== 0 ? sourceComparison : left.id.localeCompare(right.id);
}

function redactDetails(value) {
  return sanitizeExportValue(redactIdentityDetails(redactObject(parseJsonObject(value))));
}

function parseJsonObject(value) {
  if (value === null || value === undefined) {
    return {};
  }
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function redactIdentityDetails(value) {
  if (Array.isArray(value)) {
    return value.map((entry) => redactIdentityDetails(entry));
  }
  if (!value || typeof value !== "object") {
    return value;
  }
  return Object.fromEntries(Object.entries(value).map(([key, entry]) => {
    if (/^(user_id|oidc_subject|oidc_sid|actor)$/i.test(key)) {
      return [key, "[REDACTED]"];
    }
    return [key, redactIdentityDetails(entry)];
  }));
}

function safeAuditMetadata(value, { fallback = null, maxLength = MAX_AUDIT_EXPORT_METADATA_LENGTH } = {}) {
  if (value === null || value === undefined) {
    return fallback;
  }
  const safe = normalizeAuditText(value, maxLength);
  return safe === "" ? fallback : safe;
}

function sanitizeExportValue(value, depth = 0) {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    return normalizeAuditText(value, MAX_AUDIT_EXPORT_DETAIL_STRING_LENGTH);
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (depth >= MAX_AUDIT_EXPORT_DETAIL_DEPTH) {
    return TRUNCATED;
  }
  if (Array.isArray(value)) {
    const items = value
      .slice(0, MAX_AUDIT_EXPORT_ARRAY_ENTRIES)
      .map((entry) => sanitizeExportValue(entry, depth + 1));
    return value.length > MAX_AUDIT_EXPORT_ARRAY_ENTRIES ? [...items, TRUNCATED] : items;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value).slice(0, MAX_AUDIT_EXPORT_OBJECT_KEYS).map(([key, entry]) => [
      normalizeAuditKey(key),
      sanitizeExportValue(entry, depth + 1),
    ]);
    if (Object.keys(value).length > MAX_AUDIT_EXPORT_OBJECT_KEYS) {
      entries.push([TRUNCATED, true]);
    }
    return Object.fromEntries(entries);
  }
  return normalizeAuditText(value, MAX_AUDIT_EXPORT_DETAIL_STRING_LENGTH);
}

function normalizeAuditKey(value) {
  const key = normalizeAuditText(value, MAX_AUDIT_EXPORT_METADATA_LENGTH);
  return key === "" ? "field" : key;
}

function normalizeAuditText(value, maxLength) {
  const redacted = redactSensitive(String(value));
  if (redacted.includes(REDACTED)) {
    return REDACTED;
  }
  const normalized = redacted
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (normalized.length <= maxLength) {
    return normalized;
  }
  return `${normalized.slice(0, Math.max(0, maxLength - TRUNCATED.length))}${TRUNCATED}`;
}
