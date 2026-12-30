import { redactError, redactObject, redactSensitive } from "./redaction.js";

const DEFAULT_LEVEL = "info";

export function createSafeLogger(options = {}) {
  const stream = options.stream ?? process.stderr;
  const clock = options.clock ?? (() => new Date().toISOString());
  const baseFields = options.baseFields ?? {};
  const redactionOptions = options.redaction ?? {};

  return {
    debug: (message, fields = {}) =>
      writeLog(stream, formatLogEntry("debug", message, fields, clock, baseFields, redactionOptions)),
    info: (message, fields = {}) =>
      writeLog(stream, formatLogEntry("info", message, fields, clock, baseFields, redactionOptions)),
    warn: (message, fields = {}) =>
      writeLog(stream, formatLogEntry("warn", message, fields, clock, baseFields, redactionOptions)),
    error: (message, fields = {}) =>
      writeLog(stream, formatLogEntry("error", message, fields, clock, baseFields, redactionOptions)),
  };
}

export function formatLogEntry(level = DEFAULT_LEVEL, message = "", fields = {}, clock = defaultClock, baseFields = {}, redactionOptions = {}) {
  const normalizedFields = normalizeFields(fields, redactionOptions);
  const entry = {
    time: clock(),
    level,
    message: redactSensitive(message, redactionOptions),
    ...redactObject(baseFields, redactionOptions),
    ...normalizedFields,
  };

  return redactObject(entry, redactionOptions);
}

export function serializeLogEntry(entry) {
  return `${JSON.stringify(redactObject(entry))}\n`;
}

function writeLog(stream, entry) {
  stream.write(serializeLogEntry(entry));
}

function normalizeFields(fields, redactionOptions) {
  if (fields instanceof Error) {
    return { error: redactError(fields, redactionOptions) };
  }

  if (fields?.error instanceof Error) {
    return {
      ...redactObject({ ...fields, error: undefined }, redactionOptions),
      error: redactError(fields.error, redactionOptions),
    };
  }

  return redactObject(fields, redactionOptions);
}

function defaultClock() {
  return new Date().toISOString();
}
