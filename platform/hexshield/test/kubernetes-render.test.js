import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";

import { validateConfigText } from "../internal/config/loader.js";
import {
  KubernetesRenderError,
  renderKubernetesCertManagerDesign,
} from "../internal/render/kubernetes.js";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const validConfigPath = new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url).pathname;
const validProdConfig = readFileSync(validConfigPath, "utf8");

test("Kubernetes renderer emits cert-manager, trust-manager, webhook, and NetworkPolicy resources", () => {
  const result = renderKubernetesCertManagerDesign({
    hexShieldConfig: validHexShieldDocument(),
    namespace: "hexshield-system",
    issuerName: "hexshield-step-ca",
    certificateName: "signage-api",
    fqdn: "signage-api.prod.infra.local",
    dnsZone: "prod.infra.local",
  });

  assert.equal(result.target, "kubernetes");
  assert.equal(result.format, "yaml");
  assert.equal(result.diagnostics.usesHexDnsManagerApiOnly, true);
  assert.equal(result.diagnostics.tokenSecretRefOnly, true);
  assert.equal(result.diagnostics.rawDns01ValueRendered, false);
  assert.equal(result.diagnostics.liveWebhookImplemented, false);
  assert.match(result.configText, /kind: Deployment/);
  assert.match(result.configText, /kind: Service/);
  assert.match(result.configText, /kind: ClusterIssuer/);
  assert.match(result.configText, /kind: Certificate/);
  assert.match(result.configText, /kind: Bundle/);
  assert.match(result.configText, /kind: NetworkPolicy/);
  assert.match(result.configText, /apiVersion: cert-manager\.io\/v1/);
  assert.match(result.configText, /apiVersion: trust\.cert-manager\.io\/v1alpha1/);
  assert.match(result.configText, /managerApiBasePath: "\/api\/v1\/integrations\/acme-dns01"/);
  assert.match(result.configText, /solverName: "hexdns"/);
  assert.match(result.configText, /zone: "prod\.infra\.local"/);
  assert.match(result.configText, /ttlSeconds: 60/);
  assert.match(result.configText, /propagationTimeoutSeconds: 120/);
  assert.match(result.configText, /tokenSecretRef:/);
  assert.match(result.configText, /secretName: hexdns-dns01-token/);
  assertNoSensitiveOutput(result.configText);
});

test("Kubernetes renderer rejects non-HTTPS HexDNS Manager API URL", () => {
  assert.throws(
    () => renderKubernetesCertManagerDesign({
      hexShieldConfig: validHexShieldDocument({
        managerApiUrl: "http://hexdns-manager.ops.prod.infra.local",
      }),
      namespace: "hexshield-system",
      issuerName: "hexshield-step-ca",
      certificateName: "signage-api",
      fqdn: "signage-api.prod.infra.local",
      dnsZone: "prod.infra.local",
    }),
    (error) => {
      assert.ok(error instanceof KubernetesRenderError);
      assert.equal(error.code, "kubernetes_https_required");
      assertNoSensitiveOutput(JSON.stringify(error.toJSON()));
      return true;
    },
  );
});

test("Kubernetes renderer rejects FQDNs outside the configured HexDNS zone", () => {
  assert.throws(
    () => renderKubernetesCertManagerDesign({
      hexShieldConfig: validHexShieldDocument(),
      namespace: "hexshield-system",
      issuerName: "hexshield-step-ca",
      certificateName: "signage-api",
      fqdn: "signage-api.other.local",
      dnsZone: "prod.infra.local",
    }),
    (error) => {
      assert.ok(error instanceof KubernetesRenderError);
      assert.equal(error.code, "kubernetes_fqdn_outside_zone");
      return true;
    },
  );
});

test("Kubernetes render CLI produces redacted JSON bundle for platform engineers", () => {
  const output = execFileSync(process.execPath, [
    cli,
    "render",
    "kubernetes",
    "--config",
    validConfigPath,
    "--namespace",
    "hexshield-system",
    "--issuer-name",
    "hexshield-step-ca",
    "--certificate-name",
    "signage-api",
    "--fqdn",
    "signage-api.prod.infra.local",
    "--dns-zone",
    "prod.infra.local",
    "--json",
  ], { encoding: "utf8" });

  const body = JSON.parse(output);
  assert.equal(body.ok, true);
  assert.equal(body.command, "render kubernetes");
  assert.equal(body.target, "kubernetes");
  assert.equal(body.diagnostics.usesHexDnsManagerApiOnly, true);
  assert.match(body.config, /kind: ClusterIssuer/);
  assert.match(body.config, /kind: NetworkPolicy/);
  assert.match(body.config, /managerApiUrl: "https:\/\/hexdns-manager\.ops\.prod\.infra\.local"/);
  assertNoSensitiveOutput(output);
});

test("Kubernetes render CLI returns actionable safe errors", () => {
  const result = spawnSync(process.execPath, [
    cli,
    "render",
    "kubernetes",
    "--config",
    validConfigPath,
    "--namespace",
    "hexshield-system",
    "--issuer-name",
    "hexshield-step-ca",
    "--certificate-name",
    "signage-api",
    "--fqdn",
    "signage-api.other.local",
    "--dns-zone",
    "prod.infra.local",
    "--json",
  ], { encoding: "utf8" });

  assert.equal(result.status, 1);
  const body = JSON.parse(result.stderr);
  assert.equal(body.ok, false);
  assert.equal(body.error.code, "kubernetes_fqdn_outside_zone");
  assertNoSensitiveOutput(`${result.stdout}\n${result.stderr}`);
});

test("Helm skeleton records Manager API-only DNS01 design without broad DNS permissions", () => {
  const chart = readFileSync(new URL("../deploy/helm/hexshield/Chart.yaml", import.meta.url), "utf8");
  const values = readFileSync(new URL("../deploy/helm/hexshield/values.yaml", import.meta.url), "utf8");
  const template = readFileSync(
    new URL("../deploy/helm/hexshield/templates/hexdns-dns01-webhook.yaml", import.meta.url),
    "utf8",
  );
  const combined = `${chart}\n${values}\n${template}`;

  assert.match(chart, /hexshield\.io\/slice: S13/);
  assert.match(values, /managerApiBasePath: \/api\/v1\/integrations\/acme-dns01/);
  assert.match(template, /kind: NetworkPolicy/);
  assert.match(template, /kind: ClusterIssuer/);
  assert.match(template, /tokenSecretRef:/);
  assert.doesNotMatch(combined, /records:write|zones:write|dns:apply|0\.0\.0\.0\/0/);
  assertNoSensitiveOutput(combined);
});

function validHexShieldDocument(overrides = {}) {
  const validation = validateConfigText(validProdConfig);
  assert.equal(validation.valid, true);
  if (overrides.managerApiUrl) {
    validation.config.dns.manager_api_url = overrides.managerApiUrl;
  }

  return validation.config;
}

function assertNoSensitiveOutput(output) {
  const rawDns01Marker = "raw-" + "acme-dns01-value";
  assert.doesNotMatch(output, /BEGIN [A-Z ]*PRIVATE KEY/);
  assert.doesNotMatch(output, /Authorization:\s*Bearer\s+\S+/i);
  assert.doesNotMatch(output, /Bearer\s+eyJ[A-Za-z0-9_-]+/);
  assert.doesNotMatch(output, new RegExp(rawDns01Marker, "i"));
  assert.doesNotMatch(output, /records:write|zones:write|dns:apply/);
}
