export const REDACTED = "[REDACTED]";

const PRIVATE_KEY_BLOCK = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
const AUTHORIZATION_HEADER = /\b(authorization\s*[:=]\s*)("[^"]+"|'[^']+'|[^\s,;]+(?:\s+[^\s,;]+)?)/gi;
const BEARER_TOKEN = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g;
const JWT_TOKEN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const URL_CREDENTIALS = /\b([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+):([^/\s@]+)@/gi;
const ENTROPY_SECRET_KEY_SOURCE = "seed|random[_-]?seed|seed[_-]?file|raw[_-]?entropy|entropy[_-]?bytes|qrng[_-]?bytes|random[_-]?bytes|qrng[_-]?token|qrng[_-]?api[_-]?key|vendor[_-]?health[_-]?token|hwrng[_-]?dump|rng[_-]?dump|key[_-]?material";
const SENSITIVE_QUERY_PARAM = new RegExp(`([?&](?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|token|secret|password|challenge[_-]?value|expected[_-]?value|acme[_-]?txt[_-]?value|${ENTROPY_SECRET_KEY_SOURCE}|value)=)([^&#\\s]+)`, "gi");
const SENSITIVE_ASSIGNMENT = new RegExp(`(\\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|token|secret|password|passwd|pwd|private[_-]?key|client[_-]?key|challenge[_-]?(?:value|token)|expected[_-]?value|acme[_-]?txt[_-]?value|txt[_-]?value|${ENTROPY_SECRET_KEY_SOURCE}|value)\\b\\s*[:=]\\s*)("[^"]*"|'[^']*'|[^\\s,;}]+)`, "gi");

export function redactSensitive(value, options = {}) {
  if (value === null || value === undefined) {
    return value;
  }

  return redactKnownSensitiveValues(String(value), options)
    .replace(PRIVATE_KEY_BLOCK, REDACTED)
    .replace(AUTHORIZATION_HEADER, (_match, prefix, rawValue) => {
      const normalizedScheme = authorizationScheme(rawValue);
      return `${prefix}${normalizedScheme}${REDACTED}`;
    })
    .replace(BEARER_TOKEN, `Bearer ${REDACTED}`)
    .replace(JWT_TOKEN, REDACTED)
    .replace(URL_CREDENTIALS, `$1${REDACTED}@`)
    .replace(SENSITIVE_QUERY_PARAM, `$1${REDACTED}`)
    .replace(SENSITIVE_ASSIGNMENT, (_match, prefix, rawValue) => {
      if (rawValue.startsWith('"')) {
        return `${prefix}"${REDACTED}"`;
      }

      if (rawValue.startsWith("'")) {
        return `${prefix}'${REDACTED}'`;
      }

      return `${prefix}${REDACTED}`;
    });
}

export function redactObject(value, options = {}) {
  return redactObjectInternal(value, options, new WeakSet());
}

export function redactError(error, options = {}) {
  if (!(error instanceof Error)) {
    return redactObject(error, options);
  }

  const output = {
    name: error.name,
    message: redactSensitive(error.message, options),
  };

  if (error.code !== undefined) {
    output.code = redactSensitive(error.code, options);
  }

  if (error.issues !== undefined) {
    output.issues = redactObject(error.issues, options);
  }

  if (options.includeStack === true && error.stack) {
    output.stack = redactSensitive(error.stack, options);
  }

  return output;
}

export function isSensitiveKey(key) {
  return SENSITIVE_KEY_PATTERN.test(String(key));
}

export function safePublicErrorCode(value, fallback = "unexpected") {
  const fallbackCode = normalizeSafeErrorCodeFallback(fallback);
  const code = String(value ?? fallbackCode).trim();
  if (!/^[a-zA-Z0-9._:-]{1,120}$/.test(code) || SENSITIVE_TEXT_PATTERN.test(code)) {
    return fallbackCode;
  }
  return code;
}

function redactObjectInternal(value, options, seen) {
  if (Array.isArray(value)) {
    return value.map((item) => redactObjectInternal(item, options, seen));
  }

  if (value instanceof Error) {
    return redactError(value, options);
  }

  if (!value || typeof value !== "object") {
    return typeof value === "string" ? redactSensitive(value, options) : value;
  }

  if (seen.has(value)) {
    return "[Circular]";
  }

  seen.add(value);

  const redacted = Object.fromEntries(
    Object.entries(value).map(([key, entry]) => [
      key,
      isSensitiveKey(key) ? REDACTED : redactObjectInternal(entry, options, seen),
    ]),
  );
  seen.delete(value);

  return redacted;
}

function redactKnownSensitiveValues(text, options) {
  const knownValues = options.knownSensitiveValues ?? options.additionalSecrets ?? [];
  let output = text;

  for (const knownValue of knownValues) {
    if (knownValue === null || knownValue === undefined) {
      continue;
    }

    const secret = String(knownValue);
    if (secret.length < 4) {
      continue;
    }

    output = output.replace(new RegExp(escapeRegExp(secret), "g"), REDACTED);
  }

  return output;
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function authorizationScheme(rawValue) {
  const value = String(rawValue).replace(/^["']|["']$/g, "");
  const match = value.match(/^(bearer|basic|token|api[-_ ]?key)\b/i);
  return match ? `${match[1]} ` : "";
}

const SENSITIVE_KEY_PATTERN = new RegExp(`(^|[_.-])(authorization|auth|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|token|secret|password|passwd|pwd|private[_-]?key|client[_-]?key|challenge[_-]?(value|token)|expected[_-]?value|acme[_-]?txt[_-]?value|txt[_-]?value|${ENTROPY_SECRET_KEY_SOURCE}|value)$`, "i");
const SENSITIVE_TEXT_PATTERN = /(authorization|bearer|client[_ -]?secret|password|private[_ -]?key|raw[_ -]?dns01|secret|token|cookie)/i;

function normalizeSafeErrorCodeFallback(value) {
  const fallback = String(value ?? "unexpected").trim();
  return /^[a-zA-Z0-9._:-]{1,120}$/.test(fallback) && !SENSITIVE_TEXT_PATTERN.test(fallback) ? fallback : "unexpected";
}
