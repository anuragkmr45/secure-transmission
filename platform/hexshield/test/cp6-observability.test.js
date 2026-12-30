import { readFile } from "node:fs/promises";
import test from "node:test";
import assert from "node:assert/strict";

const composePath = new URL("../deploy/compose/docker-compose.yml", import.meta.url);
const prometheusPath = new URL("../deploy/prometheus/prometheus.yml", import.meta.url);
const alertsPath = new URL("../deploy/prometheus/alerts.yml", import.meta.url);
const alertmanagerPath = new URL("../deploy/alertmanager/alertmanager.yml", import.meta.url);
const grafanaDatasourcePath = new URL("../deploy/grafana/provisioning/datasources/prometheus.yml", import.meta.url);
const grafanaDashboardProviderPath = new URL("../deploy/grafana/provisioning/dashboards/hexshield.yml", import.meta.url);
const grafanaDashboardPath = new URL("../deploy/grafana/dashboards/hexshield-operations.json", import.meta.url);
const otelCollectorPath = new URL("../deploy/otel/collector.yml", import.meta.url);
const packagePath = new URL("../package.json", import.meta.url);
const prometheusSmokePath = new URL("../scripts/cp6/prometheus-runtime-smoke.mjs", import.meta.url);
const grafanaSmokePath = new URL("../scripts/cp6/grafana-alerts-smoke.mjs", import.meta.url);
const alertDeliverySmokePath = new URL("../scripts/cp6/alert-delivery-smoke.mjs", import.meta.url);
const otelSmokePath = new URL("../scripts/cp6/otel-runtime-smoke.mjs", import.meta.url);
const telemetryExportSmokePath = new URL("../scripts/cp6/telemetry-export-smoke.mjs", import.meta.url);

test("CP6 Prometheus service scrapes only the HexShield API metrics endpoint", async () => {
  const compose = await readFile(composePath, "utf8");
  const prometheus = await readFile(prometheusPath, "utf8");
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const smoke = await readFile(prometheusSmokePath, "utf8");
  const serviceBlock = compose.match(/\n  hexshield-prometheus:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.equal(packageJson.scripts["cp6:prometheus-runtime-smoke"], "node scripts/cp6/prometheus-runtime-smoke.mjs");
  assert.match(serviceBlock, /profiles:\s*\["observability"\]/);
  assert.match(serviceBlock, /prom\/prometheus:v2\.55\.1/);
  assert.match(serviceBlock, /127\.0\.0\.1:\$\{HEXSHIELD_CP6_PROMETHEUS_PORT:-19090\}:9090/);
  assert.match(serviceBlock, /depends_on:\s*\n\s*hexshield-api:\s*\n\s*condition: service_healthy/);
  assert.match(serviceBlock, /read_only:\s*true/);
  assert.match(serviceBlock, /cap_drop:\s*\n\s*- ALL/);
  assert.match(serviceBlock, /no-new-privileges:true/);
  assert.match(prometheus, /job_name: hexshield-api/);
  assert.match(prometheus, /metrics_path: \/metrics/);
  assert.match(prometheus, /rule_files:\s*\n\s*- \/etc\/prometheus\/alerts\.yml/);
  assert.match(prometheus, /alerting:\s*\n\s*alertmanagers:/);
  assert.match(prometheus, /hexshield-api:8080/);
  assert.doesNotMatch(prometheus, /Authorization|Bearer|client_secret|password|private_key|raw_dns01/i);
  assert.match(smoke, /hexshield_applications_total/);
  assert.match(smoke, /hexshield_metrics_info/);
  assert.match(smoke, /down", "--remove-orphans", "-v"/);
});

test("CP6 Grafana dashboard and alert rules are provisioned without secrets", async () => {
  const compose = await readFile(composePath, "utf8");
  const alerts = await readFile(alertsPath, "utf8");
  const datasource = await readFile(grafanaDatasourcePath, "utf8");
  const provider = await readFile(grafanaDashboardProviderPath, "utf8");
  const dashboard = JSON.parse(await readFile(grafanaDashboardPath, "utf8"));
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const smoke = await readFile(grafanaSmokePath, "utf8");
  const grafanaBlock = compose.match(/\n  hexshield-grafana:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.equal(packageJson.scripts["cp6:grafana-alerts-smoke"], "node scripts/cp6/grafana-alerts-smoke.mjs");
  assert.match(grafanaBlock, /profiles:\s*\["observability"\]/);
  assert.match(grafanaBlock, /grafana\/grafana:11\.3\.1/);
  assert.match(grafanaBlock, /user:\s*"472:472"/);
  assert.match(grafanaBlock, /GF_AUTH_ANONYMOUS_ORG_ROLE:\s*Viewer/);
  assert.match(grafanaBlock, /127\.0\.0\.1:\$\{HEXSHIELD_CP6_GRAFANA_PORT:-13000\}:3000/);
  assert.match(grafanaBlock, /read_only:\s*true/);
  assert.match(grafanaBlock, /cap_drop:\s*\n\s*- ALL/);
  assert.match(grafanaBlock, /no-new-privileges:true/);
  assert.match(alerts, /alert: HexShieldOutboxPending/);
  assert.match(alerts, /alert: HexShieldMetricsMissing/);
  assert.match(alerts, /alert: HexShieldProductionReadyClaim/);
  assert.match(datasource, /uid: hexshield-prometheus/);
  assert.match(datasource, /url: http:\/\/hexshield-prometheus:9090/);
  assert.match(provider, /path: \/var\/lib\/grafana\/dashboards/);
  assert.equal(dashboard.uid, "hexshield-operations");
  assert.equal(dashboard.title, "HexShield Operations");
  assert.match(JSON.stringify(dashboard), /hexshield_metrics_info/);
  assert.match(smoke, /HexShieldOutboxPending/);
  assert.match(smoke, /hexshield-operations/);
  assert.doesNotMatch(`${alerts}\n${datasource}\n${provider}\n${JSON.stringify(dashboard)}\n${smoke}`, /Authorization|Bearer|client_secret|password|private_key|raw_dns01/i);
});

test("CP6 Alertmanager delivery path is local-only and redacted", async () => {
  const compose = await readFile(composePath, "utf8");
  const prometheus = await readFile(prometheusPath, "utf8");
  const alerts = await readFile(alertsPath, "utf8");
  const alertmanager = await readFile(alertmanagerPath, "utf8");
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const smoke = await readFile(alertDeliverySmokePath, "utf8");
  const managerBlock = compose.match(/\n  hexshield-alertmanager:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
  const webhookBlock = compose.match(/\n  hexshield-alert-webhook:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.equal(packageJson.scripts["cp6:alert-delivery-smoke"], "node scripts/cp6/alert-delivery-smoke.mjs");
  assert.match(managerBlock, /profiles:\s*\["observability"\]/);
  assert.match(managerBlock, /prom\/alertmanager:v0\.27\.0/);
  assert.match(managerBlock, /127\.0\.0\.1:\$\{HEXSHIELD_CP6_ALERTMANAGER_PORT:-19093\}:9093/);
  assert.match(managerBlock, /read_only:\s*true/);
  assert.match(managerBlock, /cap_drop:\s*\n\s*- ALL/);
  assert.match(managerBlock, /no-new-privileges:true/);
  assert.match(webhookBlock, /profiles:\s*\["observability"\]/);
  assert.match(webhookBlock, /command:\s*\["node", "services\/alert-webhook\/server\.js"\]/);
  assert.match(webhookBlock, /user:\s*"1000:1000"/);
  assert.doesNotMatch(webhookBlock, /ports:/);
  assert.match(prometheus, /hexshield-alertmanager:9093/);
  assert.match(alerts, /alert: HexShieldAlertDeliverySmoke/);
  assert.match(alerts, /expr: hexshield_metrics_info == 1/);
  assert.match(alertmanager, /receiver: hexshield-local-webhook/);
  assert.match(alertmanager, /http:\/\/hexshield-alert-webhook:8087\/alertmanager\/webhook/);
  assert.match(smoke, /HexShieldAlertDeliverySmoke/);
  assert.match(smoke, /waitForAlertmanagerAlert/);
  assert.match(smoke, /waitForWebhookAlert/);
  assert.match(smoke, /contains_alert_delivery_evidence:\s*true/);
  assert.match(smoke, /down", "--remove-orphans", "-v"/);
  assert.doesNotMatch(`${prometheus}\n${alerts}\n${alertmanager}\n${smoke}`, /Authorization|Bearer|client_secret|password|private_key|raw_dns01/i);
});

test("CP6 OpenTelemetry collector scrapes HexShield metrics without secrets", async () => {
  const compose = await readFile(composePath, "utf8");
  const collector = await readFile(otelCollectorPath, "utf8");
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const smoke = await readFile(otelSmokePath, "utf8");
  const collectorBlock = compose.match(/\n  hexshield-otel-collector:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.equal(packageJson.scripts["cp6:otel-runtime-smoke"], "node scripts/cp6/otel-runtime-smoke.mjs");
  assert.match(collectorBlock, /profiles:\s*\["observability"\]/);
  assert.match(collectorBlock, /otel\/opentelemetry-collector-contrib:0\.115\.1/);
  assert.match(collectorBlock, /127\.0\.0\.1:\$\{HEXSHIELD_CP6_OTEL_HEALTH_PORT:-13133\}:13133/);
  assert.match(collectorBlock, /127\.0\.0\.1:\$\{HEXSHIELD_CP6_OTEL_METRICS_PORT:-18888\}:8888/);
  assert.match(collectorBlock, /read_only:\s*true/);
  assert.match(collectorBlock, /cap_drop:\s*\n\s*- ALL/);
  assert.match(collectorBlock, /no-new-privileges:true/);
  assert.match(collector, /receivers:/);
  assert.match(collector, /prometheus:\s*\n\s*config:/);
  assert.match(collector, /metrics_path: \/metrics/);
  assert.match(collector, /hexshield-api:8080/);
  assert.match(collector, /exporters:\s*\n\s*debug:/);
  assert.match(smoke, /otelcol_receiver_accepted_metric_points/);
  assert.match(smoke, /hexshield-otel-collector/);
  assert.doesNotMatch(`${collector}\n${smoke}`, /Authorization|Bearer|client_secret|password|private_key|raw_dns01/i);
});

test("CP6 OpenTelemetry collector accepts local trace and log exports without secrets", async () => {
  const compose = await readFile(composePath, "utf8");
  const collector = await readFile(otelCollectorPath, "utf8");
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const smoke = await readFile(telemetryExportSmokePath, "utf8");
  const collectorBlock = compose.match(/\n  hexshield-otel-collector:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.equal(packageJson.scripts["cp6:telemetry-export-smoke"], "node scripts/cp6/telemetry-export-smoke.mjs");
  assert.match(collectorBlock, /127\.0\.0\.1:\$\{HEXSHIELD_CP6_OTEL_OTLP_PORT:-14318\}:4318/);
  assert.match(collectorBlock, /127\.0\.0\.1:\$\{HEXSHIELD_CP6_OTEL_METRICS_PORT:-18888\}:8888/);
  assert.match(collectorBlock, /read_only:\s*true/);
  assert.match(collectorBlock, /cap_drop:\s*\n\s*- ALL/);
  assert.match(collectorBlock, /no-new-privileges:true/);
  assert.match(collector, /otlp:\s*\n\s*protocols:\s*\n\s*http:/);
  assert.match(collector, /endpoint: 0\.0\.0\.0:4318/);
  assert.match(collector, /traces:\s*\n\s*receivers:\s*\n\s*- otlp/);
  assert.match(collector, /logs:\s*\n\s*receivers:\s*\n\s*- otlp/);
  assert.match(smoke, /\/v1\/traces/);
  assert.match(smoke, /\/v1\/logs/);
  assert.match(smoke, /otelcol_receiver_accepted_spans/);
  assert.match(smoke, /otelcol_receiver_accepted_log_records/);
  assert.match(smoke, /TEST_FIXTURE_ONLY/);
  assert.match(smoke, /contains_trace_export_evidence:\s*true/);
  assert.match(smoke, /contains_log_export_evidence:\s*true/);
  assert.match(smoke, /down", "--remove-orphans", "-v"/);
  assert.doesNotMatch(`${collector}\n${smoke}`, /Authorization|Bearer|client_secret|password|private_key|raw_dns01/i);
});
