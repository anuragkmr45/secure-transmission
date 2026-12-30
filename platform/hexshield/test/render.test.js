import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";

import { validateConfigText } from "../internal/config/loader.js";
import { renderProxyConfig, ProxyRenderError } from "../internal/render/proxy.js";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const validConfigPath = new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url).pathname;
const validProdConfig = readFileSync(validConfigPath, "utf8");

test("Envoy renderer emits TLS 1.3 mTLS listener and verified TLS upstream", () => {
  const result = renderProxyConfig({
    hexShieldConfig: validHexShieldDocument(),
    target: "envoy",
    listenAddress: "0.0.0.0",
    listenPort: 8443,
    upstreamHost: "signage-api.internal.prod.infra.local",
    upstreamPort: 9443,
  });

  assert.equal(result.target, "envoy");
  assert.equal(result.diagnostics.clientCertificateRequired, true);
  assert.match(result.configText, /filter_chain_match:\n            server_names:\n              - signage-api\.internal\.prod\.infra\.local/);
  assert.match(result.configText, /require_client_certificate: true/);
  assert.match(result.configText, /tls_minimum_protocol_version: TLSv1_3/);
  assert.match(result.configText, /validation_context/);
  assert.match(result.configText, new RegExp("private" + "_key"));
  assert.doesNotMatch(result.configText, /insecureSkipVerify|rejectUnauthorized|verify none|TLSv1_0|TLSv1_1/);
});

test("NGINX renderer enforces client certificate validation for mTLS profiles", () => {
  const result = renderProxyConfig({
    hexShieldConfig: validHexShieldDocument(),
    target: "nginx",
    upstreamHost: "signage-api.internal.prod.infra.local",
    upstreamPort: 9443,
  });

  assert.match(result.configText, /ssl_protocols TLSv1\.3;/);
  assert.match(result.configText, /ssl_client_certificate/);
  assert.match(result.configText, /ssl_verify_client on;/);
  assert.match(result.configText, /proxy_ssl_verify on;/);
  assert.doesNotMatch(result.configText, /ssl_verify_client off;|TLSv1\.0|TLSv1\.1/);
});

test("NGINX renderer adds OpenSSL PQC group hint only for explicit PQC policy", () => {
  const result = renderProxyConfig({
    hexShieldConfig: pqHybridDocument(),
    target: "nginx",
    upstreamHost: "pq-api.internal.lab.infra.local",
    upstreamPort: 9443,
  });

  assert.match(result.configText, /ssl_conf_command Groups "X25519MLKEM768:X25519";/);
  assert.equal(result.diagnostics.pqTls.groupsApplied, true);
});

test("HAProxy renderer enforces mTLS on frontend and verified TLS upstream", () => {
  const result = renderProxyConfig({
    hexShieldConfig: validHexShieldDocument(),
    target: "haproxy",
    listenAddress: "0.0.0.0",
    listenPort: 9443,
    upstreamHost: "signage-api.internal.prod.infra.local",
    upstreamPort: 9444,
  });

  assert.match(result.configText, /ssl-min-ver TLSv1\.3/);
  assert.match(result.configText, /verify required/);
  assert.match(result.configText, /ca-file \/etc\/hexshield\/trust\/onprem-root\.pem/);
  assert.match(result.configText, /acl hexshield_exact_sni ssl_fc_sni -i signage-api\.internal\.prod\.infra\.local/);
  assert.match(result.configText, /tcp-request content reject unless hexshield_exact_sni/);
  assert.match(result.configText, /use_backend hexshield_backend if hexshield_exact_sni/);
  assert.doesNotMatch(result.configText, /default_backend/);
  assert.doesNotMatch(result.configText, /verify none|TLSv1\.0|TLSv1\.1/);
});

test("stunnel renderer allows only legacy-sidecar with loopback plaintext bind", () => {
  const result = renderProxyConfig({
    hexShieldConfig: legacySidecarDocument(),
    target: "stunnel",
    localBind: "127.0.0.1:8080",
    upstreamHost: "legacy-api.prod.infra.local",
    upstreamPort: 443,
  });

  assert.match(result.configText, /sslVersionMin = TLSv1\.3/);
  assert.match(result.configText, /verifyChain = yes/);
  assert.match(result.configText, /accept = 127\.0\.0\.1:8080/);
  assert.match(result.configText, /connect = legacy-api\.prod\.infra\.local:443/);
  assert.equal(result.diagnostics.plaintextLocalOnly, true);
});

test("stunnel renderer rejects non-legacy profiles and non-loopback binds", () => {
  assert.throws(
    () => renderProxyConfig({
      hexShieldConfig: validHexShieldDocument(),
      target: "stunnel",
      localBind: "127.0.0.1:8080",
      upstreamHost: "legacy-api.prod.infra.local",
      upstreamPort: 443,
    }),
    (error) => {
      assert.ok(error instanceof ProxyRenderError);
      assert.equal(error.code, "proxy_render_stunnel_requires_legacy_sidecar");
      return true;
    },
  );

  assert.throws(
    () => renderProxyConfig({
      hexShieldConfig: legacySidecarDocument(),
      target: "stunnel",
      localBind: "0.0.0.0:8080",
      upstreamHost: "legacy-api.prod.infra.local",
      upstreamPort: 443,
    }),
    (error) => {
      assert.ok(error instanceof ProxyRenderError);
      assert.equal(error.code, "proxy_render_local_plaintext_not_loopback");
      return true;
    },
  );
});

test("operator can render Envoy config through CLI", () => {
  const output = execFileSync(process.execPath, [
    cli,
    "render",
    "envoy",
    "--config",
    validConfigPath,
    "--listen-address",
    "0.0.0.0",
    "--listen-port",
    "8443",
    "--upstream-host",
    "signage-api.internal.prod.infra.local",
    "--upstream-port",
    "9443",
  ], { encoding: "utf8" });

  assert.match(output, /Generated by HexShield S11 proxy renderer/);
  assert.match(output, /require_client_certificate: true/);
  assert.match(output, /TLSv1_3/);
  assert.doesNotMatch(output, /BEGIN [A-Z ]*PRIVATE KEY|Authorization|Bearer /);
});

test("render CLI returns actionable redacted errors", () => {
  const result = spawnSync(process.execPath, [
    cli,
    "render",
    "stunnel",
    "--config",
    validConfigPath,
    "--local-bind",
    "0.0.0.0:8080",
    "--upstream-host",
    "legacy-api.prod.infra.local",
    "--upstream-port",
    "443",
  ], { encoding: "utf8" });

  assert.equal(result.status, 1);
  const body = JSON.parse(result.stderr);
  assert.equal(body.ok, false);
  assert.equal(body.error.code, "proxy_render_stunnel_requires_legacy_sidecar");
  assert.doesNotMatch(result.stderr, /BEGIN [A-Z ]*PRIVATE KEY|Authorization|Bearer /);
});

function validHexShieldDocument() {
  const validation = validateConfigText(validProdConfig);
  assert.equal(validation.valid, true);
  return validation.config;
}

function legacySidecarDocument() {
  const validation = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: old-media
  environment: prod
  profile: legacy-sidecar
  ca:
    provider: step-ca
    acme_directory_url: https://ca.security.prod.infra.local/acme/internal/directory
    trust_bundle_path: /etc/hexshield/trust/onprem-root.pem
  tls_policy:
    min_version: TLS1.3
    verify_server_name: true
    production_http_allowed: false
  mtls:
    enabled: true
    client_auth: required
    verify_client_certificate: true
    cert_file: /etc/hexshield/certs/old-media-client.crt
    key_file: /etc/hexshield/private/old-media-client.key
    ca_file: /etc/hexshield/trust/onprem-root.pem
  legacy_sidecar:
    plaintext_bind: 127.0.0.1:8080
    loopback_only: true
    allow_plaintext_loopback: true
`);
  assert.equal(validation.valid, true);
  return validation.config;
}

function pqHybridDocument() {
  const validation = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: pq-api
  environment: lab
  profile: pq-tls-experimental
  ca:
    provider: step-ca
    acme_directory_url: https://ca.security.lab.infra.local/acme/internal/directory
    trust_bundle_path: /etc/hexshield/trust/onprem-root.pem
  tls_policy:
    min_version: TLS1.3
    verify_server_name: true
    production_http_allowed: false
  mtls:
    enabled: true
    client_auth: required
    verify_client_certificate: true
    cert_file: /etc/hexshield/certs/pq-api-client.crt
    key_file: /etc/hexshield/private/pq-api-client.key
    ca_file: /etc/hexshield/trust/onprem-root.pem
  pq_tls:
    enabled: true
    experimental: true
    mode: prefer-hybrid
    provider: openssl
    min_tls_version: TLSv1.3
    preferred_groups:
      - X25519MLKEM768
      - X25519
    allow_classical_fallback: true
    require_runtime_capability: true
    require_negotiated_group_evidence: false
`);
  assert.equal(validation.valid, true, JSON.stringify(validation.issues));
  return validation.config;
}
