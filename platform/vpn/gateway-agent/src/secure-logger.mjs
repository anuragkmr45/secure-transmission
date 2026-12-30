const SENSITIVE_KEY_PATTERN = /(?:password|assertion|authorization|bearer|cookie|secret|token|credential)/iu;
const COMPACT_JWT_PATTERN = /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/gu;
const TUNNEL_ASSERTION_V2_PATTERN = /stv2\.[A-Za-z0-9_-]{32,}/gu;
const SERVICE_TOKEN_PATTERN = /st_service_[A-Za-z0-9_-]{20,}/gu;
const BEARER_PATTERN = /Bearer\s+[^\s,;"']+/giu;

function redactString(value) {
  return value
    .replace(COMPACT_JWT_PATTERN, '[REDACTED]')
    .replace(TUNNEL_ASSERTION_V2_PATTERN, '[REDACTED]')
    .replace(SERVICE_TOKEN_PATTERN, '[REDACTED]')
    .replace(BEARER_PATTERN, 'Bearer [REDACTED]');
}

export function redactForLog(value, key = '', seen = new WeakSet()) {
  if (SENSITIVE_KEY_PATTERN.test(key)) return '[REDACTED]';
  if (typeof value === 'string') return redactString(value);
  if (value === null || typeof value === 'number' || typeof value === 'boolean') return value;
  if (typeof value === 'bigint') return value.toString();
  if (value instanceof Error) {
    return {
      name: value.name,
      code: typeof value.code === 'string' ? value.code : 'UNCLASSIFIED_ERROR',
    };
  }
  if (Array.isArray(value)) return value.slice(0, 100).map((item) => redactForLog(item, key, seen));
  if (typeof value === 'object') {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    const result = {};
    for (const [childKey, childValue] of Object.entries(value).slice(0, 100)) {
      result[childKey] = redactForLog(childValue, childKey, seen);
    }
    return result;
  }
  return String(value);
}

export class SecureLogger {
  #sink;
  #clock;

  constructor({ sink = (line) => process.stdout.write(`${line}\n`), clock = () => new Date() } = {}) {
    this.#sink = sink;
    this.#clock = clock;
  }

  info(event, fields = {}) {
    this.#write('info', event, fields);
  }

  warn(event, fields = {}) {
    this.#write('warn', event, fields);
  }

  error(event, fields = {}) {
    this.#write('error', event, fields);
  }

  #write(level, event, fields) {
    const safeEvent = typeof event === 'string' && /^[a-z][a-z0-9_.-]{0,79}$/u.test(event)
      ? event
      : 'invalid_log_event';
    this.#sink(JSON.stringify({
      timestamp: this.#clock().toISOString(),
      level,
      event: safeEvent,
      ...redactForLog(fields),
    }));
  }
}
