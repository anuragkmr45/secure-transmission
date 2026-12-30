import { redactSensitive } from "../logging/redaction.js";
import { BRAND, metricName } from "../brand/identity.js";

const METRIC_NAME_PATTERN = /^[a-zA-Z_:][a-zA-Z0-9_:]*$/;
const LABEL_NAME_PATTERN = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

export class ObservabilityMetricError extends Error {
  constructor({ code = "observability_metric_error", message = "metric rendering failed", details = {} } = {}) {
    super(redactSensitive(message));
    this.name = "ObservabilityMetricError";
    this.code = code;
    this.details = details;
  }

  toJSON() {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
      details: this.details,
    };
  }
}

export function renderPrometheusText(metrics = []) {
  const normalized = metrics.map(normalizeMetric);
  const lines = [];

  for (const metric of normalized) {
    if (metric.help) {
      lines.push(`# HELP ${metric.name} ${escapeHelp(metric.help)}`);
    }

    if (metric.type) {
      lines.push(`# TYPE ${metric.name} ${metric.type}`);
    }

    lines.push(`${metric.name}${renderLabels(metric.labels)} ${metric.number}`);
  }

  return `${lines.join("\n")}\n`;
}

export function buildOfflineBundleMetrics(input = {}) {
  const bundleName = normalizeLabel(input.bundleName ?? BRAND.offlineBundleName);
  const verificationOk = input.verificationOk === undefined
    ? undefined
    : input.verificationOk === true
      ? 1
      : 0;
  const metrics = [
    {
      name: metricName("offline_bundle_artifacts_total"),
      help: `Number of files recorded in the ${BRAND.productName} offline bundle manifest.`,
      type: "gauge",
      labels: { bundle: bundleName },
      number: normalizeCount(input.artifactCount),
    },
    {
      name: metricName("offline_bundle_bytes_total"),
      help: `Total bytes recorded in the ${BRAND.productName} offline bundle manifest.`,
      type: "gauge",
      labels: { bundle: bundleName },
      number: normalizeCount(input.totalBytes),
    },
    {
      name: metricName("offline_bundle_external_network_required"),
      help: "Whether the offline bundle verification path requires external network access.",
      type: "gauge",
      labels: { bundle: bundleName },
      number: 0,
    },
  ];

  if (verificationOk !== undefined) {
    metrics.push({
      name: metricName("offline_bundle_verify_ok"),
      help: "Whether the most recent offline bundle verification passed.",
      type: "gauge",
      labels: { bundle: bundleName },
      number: verificationOk,
    });
  }

  return metrics;
}

function normalizeMetric(metric) {
  if (!metric || typeof metric !== "object") {
    throw new ObservabilityMetricError({
      code: "metric_required",
      message: "metric must be an object",
    });
  }

  const name = String(metric.name ?? "").trim();
  if (!METRIC_NAME_PATTERN.test(name)) {
    throw new ObservabilityMetricError({
      code: "metric_name_invalid",
      message: "metric name must use Prometheus text format characters",
      details: { name },
    });
  }

  const number = Number(metric.number);
  if (!Number.isFinite(number)) {
    throw new ObservabilityMetricError({
      code: "metric_number_invalid",
      message: "metric number must be finite",
      details: { name },
    });
  }

  return {
    name,
    help: metric.help ? redactSensitive(metric.help) : undefined,
    type: metric.type ? normalizeType(metric.type, name) : undefined,
    labels: normalizeLabels(metric.labels),
    number,
  };
}

function normalizeType(type, name) {
  const normalized = String(type).trim();
  if (!["counter", "gauge", "histogram", "summary", "untyped"].includes(normalized)) {
    throw new ObservabilityMetricError({
      code: "metric_type_invalid",
      message: "metric type must be a supported Prometheus type",
      details: { name, type: normalized },
    });
  }

  return normalized;
}

function normalizeLabels(labels = {}) {
  if (!labels || typeof labels !== "object" || Array.isArray(labels)) {
    return {};
  }

  return Object.fromEntries(
    Object.entries(labels).map(([name, entry]) => {
      if (!LABEL_NAME_PATTERN.test(name)) {
        throw new ObservabilityMetricError({
          code: "metric_label_name_invalid",
          message: "metric label name must use Prometheus label characters",
          details: { name },
        });
      }

      return [name, normalizeLabel(entry)];
    }),
  );
}

function normalizeLabel(input) {
  return redactSensitive(String(input ?? "unknown")).replace(/[\r\n]/g, " ").trim() || "unknown";
}

function normalizeCount(input) {
  const number = Number(input ?? 0);
  return Number.isFinite(number) && number >= 0 ? number : 0;
}

function renderLabels(labels) {
  const entries = Object.entries(labels);
  if (entries.length === 0) {
    return "";
  }

  const rendered = entries
    .map(([name, entry]) => `${name}="${escapeLabel(entry)}"`)
    .join(",");
  return `{${rendered}}`;
}

function escapeHelp(input) {
  return redactSensitive(String(input)).replace(/\\/g, "\\\\").replace(/\n/g, "\\n");
}

function escapeLabel(input) {
  return redactSensitive(String(input))
    .replace(/\\/g, "\\\\")
    .replace(/\n/g, "\\n")
    .replace(/"/g, "\\\"");
}
