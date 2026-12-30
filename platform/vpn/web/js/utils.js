const DATE_TIME_FORMAT = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

const DATE_FORMAT = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });
const NUMBER_FORMAT = new Intl.NumberFormat(undefined);

export function pick(record, ...keys) {
  if (!record || typeof record !== "object") return undefined;
  for (const key of keys) {
    const value = record[key];
    if (value !== undefined && value !== null && value !== "") return value;
  }
  return undefined;
}

export function displayText(value, fallback = "-") {
  if (value === undefined || value === null || value === "") return fallback;
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (Array.isArray(value)) return value.length ? value.map((item) => displayText(item, "")).join(", ") : fallback;
  if (typeof value === "object") return fallback;
  return String(value);
}

export function humanize(value) {
  const source = displayText(value, "");
  if (!source) return "";
  return source
    .replace(/[-_]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function formatDateTime(value, fallback = "-") {
  if (!value) return fallback;
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return fallback;
  return DATE_TIME_FORMAT.format(date);
}

export function formatDate(value, fallback = "-") {
  if (!value) return fallback;
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return fallback;
  return DATE_FORMAT.format(date);
}

export function formatNumber(value, fallback = "0") {
  const numeric = Number(value);
  return Number.isFinite(numeric) ? NUMBER_FORMAT.format(numeric) : fallback;
}

export function formatBytes(value, fallback = "-") {
  const bytes = Number(value);
  if (!Number.isFinite(bytes) || bytes < 0) return fallback;
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let amount = bytes;
  let unit = -1;
  do {
    amount /= 1024;
    unit += 1;
  } while (amount >= 1024 && unit < units.length - 1);
  const digits = amount >= 10 ? 0 : 1;
  return `${amount.toFixed(digits)} ${units[unit]}`;
}

export function initials(value) {
  const parts = displayText(value, "Administrator")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  return parts.slice(0, 2).map((part) => part[0]?.toUpperCase()).join("") || "AD";
}

export function splitList(value) {
  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof value !== "string") return [];
  return value
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function recordId(record, resource = "record") {
  return displayText(
    pick(
      record,
      "id",
      `${resource.replace(/-/g, "_").replace(/s$/, "")}_id`,
      "application_id",
      "device_id",
      "user_id",
      "identity_id",
      "policy_id",
      "change_id",
      "event_id",
      "artifact_id",
    ),
    "",
  );
}

export function normalizeSession(payload) {
  const candidate = payload?.user ?? payload?.identity ?? payload?.principal ?? payload?.data?.user;
  const user = candidate && typeof candidate === "object" ? candidate : payload ?? {};
  const name = pick(user, "display_name", "displayName", "name", "username", "user_id") ?? "Administrator";
  const username = pick(user, "username", "user_name", "user_id") ?? name;
  // Authentication responses keep the public identity under `identity` while
  // the authoritative session roles live at the response root. Prefer those
  // roles so the portal does not silently label every signed-in user as a
  // generic administrator.
  const roles = pick(payload, "roles") ?? pick(user, "roles", "role", "groups");
  const role = Array.isArray(roles) ? roles[0] : roles;
  return {
    id: pick(user, "id", "user_id") ?? username,
    name: displayText(name, "Administrator"),
    username: displayText(username, "administrator"),
    role: humanize(role || "Administrator"),
  };
}

const SUCCESS_STATES = new Set([
  "active",
  "approved",
  "allow",
  "allowed",
  "compliant",
  "complete",
  "completed",
  "enabled",
  "healthy",
  "online",
  "passed",
  "published",
  "ready",
  "success",
]);

const WARNING_STATES = new Set([
  "draft",
  "degraded",
  "draining",
  "due",
  "expiring",
  "pending",
  "review",
  "security review",
  "network review",
  "warning",
]);

const DANGER_STATES = new Set([
  "blocked",
  "critical",
  "denied",
  "deny",
  "disabled",
  "error",
  "expired",
  "failed",
  "noncompliant",
  "offline",
  "quarantined",
  "revoked",
  "suspended",
  "unavailable",
]);

export function statusTone(value) {
  const normalized = displayText(value, "").toLowerCase().replace(/[_-]+/g, " ").trim();
  if (SUCCESS_STATES.has(normalized)) return "success";
  if (WARNING_STATES.has(normalized) || normalized.includes("pending") || normalized.includes("review")) return "warning";
  if (DANGER_STATES.has(normalized) || normalized.includes("fail") || normalized.includes("revoke")) return "danger";
  if (normalized.includes("info") || normalized.includes("progress")) return "info";
  return "neutral";
}

export function includesSearch(record, term) {
  const needle = String(term ?? "").trim().toLocaleLowerCase();
  if (!needle) return true;
  const values = [];
  const visit = (value, depth = 0) => {
    if (depth > 2 || value === null || value === undefined) return;
    if (["string", "number", "boolean"].includes(typeof value)) {
      values.push(String(value));
    } else if (Array.isArray(value)) {
      value.slice(0, 30).forEach((item) => visit(item, depth + 1));
    } else if (typeof value === "object") {
      Object.values(value).slice(0, 40).forEach((item) => visit(item, depth + 1));
    }
  };
  visit(record);
  return values.some((value) => value.toLocaleLowerCase().includes(needle));
}

export function isFqdn(value) {
  const candidate = String(value ?? "").trim().toLowerCase();
  if (candidate.length < 3 || candidate.length > 253 || !candidate.includes(".")) return false;
  return candidate.split(".").every((label) => (
    label.length >= 1
    && label.length <= 63
    && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  ));
}

export function isIpv4(value) {
  const parts = String(value ?? "").trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

export function isIpv6(value) {
  const candidate = String(value ?? "").trim();
  if (!candidate.includes(":") || /[^0-9a-f:.]/i.test(candidate)) return false;
  try {
    const parsed = new URL(`http://[${candidate}]/`);
    return parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]");
  } catch {
    return false;
  }
}

export function isIpAddress(value) {
  return isIpv4(value) || isIpv6(value);
}

export function parseRoute(hash, allowedRoutes, fallback = "dashboard") {
  const candidate = String(hash ?? "")
    .replace(/^#\/?/, "")
    .split(/[/?]/)[0]
    .trim()
    .toLowerCase();
  return allowedRoutes.includes(candidate) ? candidate : fallback;
}

export function safeJson(value) {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return "Unable to serialize this record.";
  }
}

export function countFrom(payload, ...keys) {
  for (const key of keys) {
    const value = payload?.[key];
    if (Number.isFinite(Number(value))) return Number(value);
  }
  return 0;
}
