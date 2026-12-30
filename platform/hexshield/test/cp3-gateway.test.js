import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { BACKEND_IDENTITY_POLICIES, BackendIdentityPolicyError, buildBackendIdentityCsrRequest, buildEnvoySubjectAltNameMatcher, validateBackendCertificateIdentity } from "../internal/control-plane/backend-identity.js";
import { buildGatewaySnapshot, createXdsState, processDiscoveryRequest, sanitizeState, updateBackendIdentity } from "../services/xds/server.js";
import { SDS_CLIENT_IDENTITY, SDS_SECRET_NAME, SDS_TRUST_BUNDLE_SECRET_NAME, buildGatewayServerSecretAny, buildGatewayServerSecretResponse, buildTrustBundleSecretAny, createSdsState, processSecretDiscoveryRequest, pushInvalidSdsSecret, rotateSdsSecret, rotateTrustBundleSecret } from "../services/sds/server.js";

const execFileAsync = promisify(execFile);

const configPath = new URL("../deploy/envoy/gateway-a.yaml", import.meta.url);
const composePath = new URL("../deploy/compose/docker-compose.yml", import.meta.url);
const hexdnsLiveLabComposePath = new URL("../deploy/compose/docker-compose.hexdns-live-lab.yml", import.meta.url);
const hexdnsExternalGatewayLabComposePath = new URL("../deploy/compose/docker-compose.hexdns-external-gateway-lab.yml", import.meta.url);
const hexdnsHostSecretsLabComposePath = new URL("../deploy/compose/docker-compose.hexdns-host-secrets-lab.yml", import.meta.url);
const hexdnsDns01HostSecretLabComposePath = new URL("../deploy/compose/docker-compose.hexdns-dns01-host-secret-lab.yml", import.meta.url);
const gatewayLanLabComposePath = new URL("../deploy/compose/docker-compose.gateway-lan-lab.yml", import.meta.url);
const packagePath = new URL("../package.json", import.meta.url);
const prepareBackendMtlsPath = new URL("../scripts/cp3/prepare-backend-mtls.mjs", import.meta.url);
const xdsSmokePath = new URL("../scripts/cp3/xds-smoke.mjs", import.meta.url);
const h2AuthoritySmokePath = new URL("../scripts/cp3/h2-authority-smoke.mjs", import.meta.url);
const outageSmokePath = new URL("../scripts/cp3/outage-smoke.mjs", import.meta.url);
const nonrootKeyCustodySmokePath = new URL("../scripts/cp3/nonroot-key-custody-smoke.mjs", import.meta.url);
const manualDnsSmokePath = new URL("../scripts/cp3/manual-dns-smoke.mjs", import.meta.url);
const dashboardAccessibilitySmokePath = new URL("../scripts/cp3/dashboard-accessibility-smoke.mjs", import.meta.url);
const dashboardWorkflowSmokePath = new URL("../scripts/cp3/dashboard-workflow-smoke.mjs", import.meta.url);
const backendIdentityRuntimeSmokePath = new URL("../scripts/cp3/backend-identity-runtime-smoke.mjs", import.meta.url);
const backendCertificateRuntimeSmokePath = new URL("../scripts/cp3/backend-certificate-runtime-smoke.mjs", import.meta.url);
const envoyEmbeddedNulSanSmokePath = new URL("../scripts/cp3/envoy-embedded-nul-san-smoke.mjs", import.meta.url);
const backendSpiffeRuntimeSmokePath = new URL("../scripts/cp3/backend-spiffe-runtime-smoke.mjs", import.meta.url);
const qaPublicInterfaceSmokePath = new URL("../scripts/cp3/qa-public-interface-smoke.mjs", import.meta.url);
const probeServerPath = new URL("../services/probe/server.js", import.meta.url);
const probeSmokePath = new URL("../scripts/cp3/probe-smoke.mjs", import.meta.url);

function referenceApplication({
  domain = "app.hexshield.test",
  backendIdentityPolicy = BACKEND_IDENTITY_POLICIES.DNS_SAN,
  backendIdentity = "backend.hexshield.test",
  backendTlsSni = "backend.hexshield.test",
} = {}) {
  return {
    domain,
    gatewaySecretName: `${domain}/gateway-server`,
    backend: {
      clusterName: "test_backend",
      host: "172.31.1.82",
      port: 8082,
      protocol: "https",
      transportMode: "MTLS",
      tls_sni: backendTlsSni,
      identity: backendIdentity,
      identityPolicy: backendIdentityPolicy,
    },
  };
}

function referenceGatewaySnapshot({
  version,
  applicationDomain,
  backendIdentityPolicy,
  backendIdentity,
  backendTlsSni,
} = {}) {
  return buildGatewaySnapshot({
    version,
    applications: [referenceApplication({
      domain: applicationDomain ?? "app.hexshield.test",
      backendIdentityPolicy,
      backendIdentity,
      backendTlsSni,
    })],
  });
}

function referenceXdsState(options = {}) {
  return createXdsState({
    ...options,
    applications: options.applications ?? [referenceApplication()],
  });
}

test("CP3 gateway bootstrap uses node-scoped REST xDS", async () => {
  const config = await readFile(configPath, "utf8");

  assert.match(config, /id: gateway-a/);
  assert.match(config, /api_type: REST/);
  assert.match(config, /cluster_names:\s*\n\s+- xds_cluster/);
  assert.match(config, /address: hexshield-xds/);
  assert.doesNotMatch(config, /name: app_https_listener/);
  assert.doesNotMatch(config, /address: hexshield-test-backend/);
});

test("CP3 REST xDS uses mTLS with gateway client identity", async () => {
  const config = await readFile(configPath, "utf8");
  const compose = await readFile(composePath, "utf8");
  const prepare = await readFile(prepareBackendMtlsPath, "utf8");
  const xdsBlock = compose.match(/\n  hexshield-xds:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.match(config, /name: xds_cluster/);
  assert.match(config, /sni: xds\.hexshield\.test/);
  assert.match(config, /gateway-client\.crt/);
  assert.match(config, /gateway-client\.key/);
  assert.match(config, /\/var\/lib\/hexshield\/pki\/trust\/root_ca\.crt/);
  assert.match(config, /exact: xds\.hexshield\.test/);
  assert.match(xdsBlock, /HEXSHIELD_XDS_SERVER_CERT:\s*\/var\/lib\/hexshield\/pki\/live\/xds\.hexshield\.test\/xds-server\.crt/);
  assert.match(xdsBlock, /HEXSHIELD_XDS_SERVER_KEY:\s*\/var\/lib\/hexshield\/pki\/live\/xds\.hexshield\.test\/xds-server\.key/);
  assert.match(xdsBlock, /HEXSHIELD_XDS_CA:\s*\/var\/lib\/hexshield\/pki\/trust\/root_ca\.crt/);
  assert.match(xdsBlock, /HEXSHIELD_XDS_CLIENT_IDENTITY:\s*gateway-a\.hexshield\.test/);
  assert.doesNotMatch(xdsBlock, /control-plane-client\.key/);
  assert.match(prepare, /xds\.hexshield\.test/);
  assert.match(prepare, /xds-server/);
});

test("CP3 gateway bootstrap uses mTLS gRPC SDS for certificate delivery", async () => {
  const config = await readFile(configPath, "utf8");

  assert.match(config, /name: sds_cluster/);
  assert.match(config, /address: hexshield-sds/);
  assert.match(config, /port_value: 8085/);
  assert.match(config, /http2_protocol_options: \{\}/);
  assert.match(config, /type\.googleapis\.com\/envoy\.extensions\.transport_sockets\.tls\.v3\.UpstreamTlsContext/);
  assert.match(config, /sni: sds\.hexshield\.test/);
  assert.match(config, /TLSv1_3/);
  assert.match(config, /gateway-client\.crt/);
  assert.match(config, /gateway-client\.key/);
  assert.match(config, /\/var\/lib\/hexshield\/pki\/trust\/root_ca\.crt/);
  assert.match(config, /exact: sds\.hexshield\.test/);

  const compose = await readFile(composePath, "utf8");
  const sdsBlock = compose.match(/\n  hexshield-sds:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
  assert.match(sdsBlock, /HEXSHIELD_SDS_CLIENT_IDENTITY:\s*gateway-a\.hexshield\.test/);
  assert.doesNotMatch(sdsBlock, /HEXSHIELD_SDS_GATEWAY_MATERIAL_MANIFEST/);
  assert.match(sdsBlock, /hexshield-pki-live:\/var\/lib\/hexshield\/pki\/live:ro/);
});

test("CP3 Envoy admin listener is loopback-only and not host-published", async () => {
  const config = await readFile(configPath, "utf8");
  const compose = await readFile(composePath, "utf8");
  const gatewayBlock = compose.match(/\n  envoy-gateway-a:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.match(config, /admin:\s*\n\s*address:\s*\n\s*socket_address:\s*\n\s*address: 127\.0\.0\.1\s*\n\s*port_value: 9901/);
  assert.match(gatewayBlock, /"127\.0\.0\.1:\$\{HEXSHIELD_GATEWAY_PORT:-19443\}:9443"/);
  assert.doesNotMatch(gatewayBlock, /9901/);
});

test("gateway LAN publishing is explicit lab overlay configuration", async () => {
  const compose = await readFile(composePath, "utf8");
  const overlay = await readFile(gatewayLanLabComposePath, "utf8");
  const gatewayBlock = compose.match(/\n  envoy-gateway-a:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.match(gatewayBlock, /"127\.0\.0\.1:\$\{HEXSHIELD_GATEWAY_PORT:-19443\}:9443"/);
  assert.match(overlay, /ports:\s*!override/);
  assert.match(overlay, /\$\{HEXSHIELD_GATEWAY_BIND_ADDRESS:\?set HEXSHIELD_GATEWAY_BIND_ADDRESS\}:\$\{HEXSHIELD_GATEWAY_HTTPS_PORT:-443\}:9443/);
  assert.doesNotMatch(compose, /HEXSHIELD_GATEWAY_BIND_ADDRESS/);
});

test("CP3 gateway profile runs Envoy as non-root with owner-only runtime keys", async () => {
  const compose = await readFile(composePath, "utf8");
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const smoke = await readFile(nonrootKeyCustodySmokePath, "utf8");
  const gatewayBlock = compose.match(/\n  envoy-gateway-a:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
  const backendBlock = compose.match(/\n  hexshield-test-backend:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
  const xdsBlock = compose.match(/\n  hexshield-xds:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
  const sdsBlock = compose.match(/\n  hexshield-sds:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
  const probeBlock = compose.match(/\n  hexshield-probe:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
  const workerBlock = compose.match(/\n  hexshield-worker:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.equal(packageJson.scripts["cp3:nonroot-key-custody-smoke"], "node scripts/cp3/nonroot-key-custody-smoke.mjs");
  assert.match(gatewayBlock, /user:\s*"101:101"/);
  assert.match(gatewayBlock, /ENVOY_UID:\s*"101"/);
  assert.doesNotMatch(gatewayBlock, /ENVOY_UID:\s*"0"/);
  assert.doesNotMatch(compose, /hexshield-pki-artifacts:\/var\/lib\/hexshield\/pki/);
  assert.match(gatewayBlock, /hexshield-pki-live:\/var\/lib\/hexshield\/pki\/live:ro/);
  assert.match(gatewayBlock, /hexshield-pki-app:\/var\/lib\/hexshield\/pki\/live\/app\.hexshield\.test:ro/);
  assert.match(gatewayBlock, /hexshield-pki-gateway-client:\/var\/lib\/hexshield\/pki\/live\/gateway-a\.hexshield\.test:ro/);
  assert.match(backendBlock, /hexshield-pki-backend:\/var\/lib\/hexshield\/pki\/live\/backend\.hexshield\.test:ro/);
  assert.match(xdsBlock, /hexshield-pki-xds:\/var\/lib\/hexshield\/pki\/live\/xds\.hexshield\.test:ro/);
  assert.match(sdsBlock, /hexshield-pki-live:\/var\/lib\/hexshield\/pki\/live:ro/);
  assert.match(sdsBlock, /hexshield-pki-app:\/var\/lib\/hexshield\/pki\/live\/app\.hexshield\.test:ro/);
  assert.match(sdsBlock, /hexshield-pki-sds:\/var\/lib\/hexshield\/pki\/live\/sds\.hexshield\.test:ro/);
  assert.match(probeBlock, /hexshield-pki-control:\/var\/lib\/hexshield\/pki\/live\/control-plane\.hexshield\.test:ro/);
  assert.doesNotMatch(backendBlock, /hexshield-pki-live:\/var\/lib\/hexshield\/pki\/live:ro/);
  assert.doesNotMatch(xdsBlock, /hexshield-pki-live:\/var\/lib\/hexshield\/pki\/live:ro/);
  assert.doesNotMatch(probeBlock, /hexshield-pki-live:\/var\/lib\/hexshield\/pki\/live:ro/);
  assert.doesNotMatch(gatewayBlock, /hexshield-pki-requests:|hexshield-pki-accounts:|hexshield-step-ca:\/step-ca:ro/);
  assert.doesNotMatch(backendBlock, /hexshield-pki-requests:|hexshield-pki-accounts:|hexshield-step-ca:\/step-ca:ro/);
  assert.doesNotMatch(xdsBlock, /hexshield-pki-requests:|hexshield-pki-accounts:|hexshield-step-ca:\/step-ca:ro/);
  assert.doesNotMatch(sdsBlock, /hexshield-pki-requests:|hexshield-pki-accounts:|hexshield-step-ca:\/step-ca:ro/);
  assert.doesNotMatch(probeBlock, /hexshield-pki-requests:|hexshield-pki-accounts:|hexshield-step-ca:\/step-ca:ro/);
  assert.match(workerBlock, /HEXSHIELD_PKI_RUNTIME_OWNER_UID:\s*"101"/);
  assert.match(workerBlock, /HEXSHIELD_PKI_RUNTIME_OWNER_GID:\s*"101"/);
  assert.match(smoke, /runtime_keys_owner_only/);
  assert.match(smoke, /runtime_trust_bundle_readable/);
  assert.match(smoke, /dynamic_live_pki_mounts_scoped/);
  assert.match(smoke, /foreign_private_keys_blocked/);
  assert.match(smoke, /request_and_account_mounts_absent_from_runtime/);
  assert.match(smoke, /broad_pki_artifact_mount_absent/);
  assert.match(smoke, /runtime_mounts_scoped/);
  assert.match(smoke, /mode === "600"/);
  assert.match(smoke, /envoyUid === 101/);
});

test("HexDNS live-lab overlay enables automatic certificate and runtime reconciliation", async () => {
  const overlay = await readFile(hexdnsLiveLabComposePath, "utf8");
  const workerBlock = overlay.match(/\n  hexshield-worker:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nvolumes:)/)?.[1] ?? "";

  assert.match(workerBlock, /HEXSHIELD_CP2_ISSUANCE_ENABLED:\s*\$\{HEXSHIELD_CP2_ISSUANCE_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXSHIELD_CP5_RENEWALS_ENABLED:\s*\$\{HEXSHIELD_CP5_RENEWALS_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXSHIELD_CP5_RENEWAL_SDS_DEPLOYMENT_ENABLED:\s*\$\{HEXSHIELD_CP5_RENEWAL_SDS_DEPLOYMENT_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXDNS_APPLICATION_RECORDS_ENABLED:\s*\$\{HEXDNS_APPLICATION_RECORDS_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXSHIELD_GATEWAY_RUNTIME_DELIVERY_ENABLED:\s*"true"/);
  assert.match(workerBlock, /HEXSHIELD_PROBE_RUN_ENABLED:\s*\$\{HEXSHIELD_PROBE_RUN_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXSHIELD_PROBE_RUN_ALLOW_HTTP:\s*"true"/);
  assert.match(workerBlock, /HEXSHIELD_PROBE_RUN_URL:\s*http:\/\/hexshield-probe:8084\/run-once/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_MANAGER_URL:/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP:\s*\$\{HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP:-false\}/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP:\s*\$\{HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP:-false\}/);
  assert.match(workerBlock, /HEXSHIELD_XDS_GATEWAY_DEPLOYMENT_URL:\s*https:\/\/hexshield-xds:8083\/gateway-deployment/);
  assert.match(workerBlock, /HEXSHIELD_SDS_GATEWAY_DEPLOYMENT_URL:\s*https:\/\/hexshield-sds:8087\/gateway-deployment/);
  assert.match(workerBlock, /- hexshield-control/);
});

test("HexDNS external-gateway lab overlay enables runtime delivery without external material volume", async () => {
  const overlay = await readFile(hexdnsExternalGatewayLabComposePath, "utf8");
  const backendBlock = overlay.match(/\n  hexshield-test-backend:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\n*$)/)?.[1] ?? "";
  const xdsBlock = overlay.match(/\n  hexshield-xds:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\n*$)/)?.[1] ?? "";
  const sdsBlock = overlay.match(/\n  hexshield-sds:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\n*$)/)?.[1] ?? "";
  const gatewayBlock = overlay.match(/\n  envoy-gateway-a:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\n*$)/)?.[1] ?? "";
  const workerBlock = overlay.match(/\n  hexshield-worker:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\n  hexshield-step-ca:)/)?.[1] ?? "";
  const stepCaBlock = overlay.match(/\n  hexshield-step-ca:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\n*$)/)?.[1] ?? "";

  assert.match(backendBlock, /profiles:\s*!override\s*\["reference-backend"\]/);
  assert.match(xdsBlock, /depends_on:\s*!override/);
  assert.match(sdsBlock, /depends_on:\s*!override/);
  assert.match(gatewayBlock, /depends_on:\s*!override/);
  assert.doesNotMatch(`${xdsBlock}\n${sdsBlock}\n${gatewayBlock}`, /hexshield-test-backend/);
  assert.match(workerBlock, /HEXSHIELD_CP2_ISSUANCE_ENABLED:\s*\$\{HEXSHIELD_CP2_ISSUANCE_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXSHIELD_CP5_RENEWALS_ENABLED:\s*\$\{HEXSHIELD_CP5_RENEWALS_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXSHIELD_CP5_RENEWAL_SDS_DEPLOYMENT_ENABLED:\s*\$\{HEXSHIELD_CP5_RENEWAL_SDS_DEPLOYMENT_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXSHIELD_GATEWAY_RUNTIME_DELIVERY_ENABLED:\s*"true"/);
  assert.match(workerBlock, /HEXSHIELD_PROBE_RUN_ENABLED:\s*\$\{HEXSHIELD_PROBE_RUN_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXSHIELD_XDS_GATEWAY_DEPLOYMENT_URL:\s*https:\/\/hexshield-xds:8083\/gateway-deployment/);
  assert.match(workerBlock, /HEXSHIELD_SDS_GATEWAY_DEPLOYMENT_URL:\s*https:\/\/hexshield-sds:8087\/gateway-deployment/);
  assert.match(stepCaBlock, /dns:\s*!override/);
  assert.match(stepCaBlock, /\$\{HEXSHIELD_HEXDNS_AUTHORITATIVE_DNS:\?set HEXSHIELD_HEXDNS_AUTHORITATIVE_DNS\}/);
  assert.doesNotMatch(overlay, /hexdns-live-lab-material|HEXSHIELD_HEXDNS_LAB_MATERIAL_VOLUME|\/run\/hexdns-lab|external:\s*true|name:\s*\$\{HEXSHIELD_HEXDNS_LAB_NETWORK/);
  assert.doesNotMatch(workerBlock, /\/Users\/|Authorization|Bearer|hexdns_tok_/);
});

test("HexDNS host-secret overlay maps scoped tokens to container secret paths", async () => {
  const overlay = await readFile(hexdnsHostSecretsLabComposePath, "utf8");
  const apiBlock = overlay.match(/\n  hexshield-api:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nsecrets:)/)?.[1] ?? "";
  const workerBlock = overlay.match(/\n  hexshield-worker:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nsecrets:)/)?.[1] ?? "";

  assert.match(apiBlock, /HEXDNS_APPLICATION_RECORDS_ENABLED:\s*\$\{HEXDNS_APPLICATION_RECORDS_ENABLED:-true\}/);
  assert.match(apiBlock, /HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL:\s*\$\{HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL:-\$\{HEXSHIELD_HEXDNS_DNS01_MANAGER_URL:\?set HEXSHIELD_HEXDNS_DNS01_MANAGER_URL or HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL\}\}/);
  assert.match(apiBlock, /HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP:\s*\$\{HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP:-false\}/);
  assert.match(apiBlock, /HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE:\s*\/run\/secrets\/hexdns_application_record_token/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_MANAGER_URL:\s*\$\{HEXSHIELD_HEXDNS_DNS01_MANAGER_URL:\?set HEXSHIELD_HEXDNS_DNS01_MANAGER_URL\}/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP:\s*\$\{HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP:-false\}/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_ZONE:\s*\$\{HEXSHIELD_HEXDNS_DNS01_ZONE:\?set HEXSHIELD_HEXDNS_DNS01_ZONE\}/);
  assert.match(workerBlock, /HEXDNS_APPLICATION_RECORDS_ENABLED:\s*\$\{HEXDNS_APPLICATION_RECORDS_ENABLED:-true\}/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL:\s*\$\{HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL:-\$\{HEXSHIELD_HEXDNS_DNS01_MANAGER_URL:\?set HEXSHIELD_HEXDNS_DNS01_MANAGER_URL or HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL\}\}/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP:\s*\$\{HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP:-false\}/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE:\s*\/run\/secrets\/hexdns_dns01_token/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE:\s*\/run\/secrets\/hexdns_application_record_token/);
  assert.match(apiBlock, /source:\s*hexdns_application_record_token[\s\S]*?target:\s*hexdns_application_record_token[\s\S]*?uid:\s*"101"[\s\S]*?gid:\s*"101"[\s\S]*?mode:\s*0400/);
  assert.match(workerBlock, /source:\s*hexdns_dns01_token[\s\S]*?target:\s*hexdns_dns01_token[\s\S]*?uid:\s*"101"[\s\S]*?gid:\s*"101"[\s\S]*?mode:\s*0400/);
  assert.match(workerBlock, /source:\s*hexdns_application_record_token[\s\S]*?target:\s*hexdns_application_record_token[\s\S]*?uid:\s*"101"[\s\S]*?gid:\s*"101"[\s\S]*?mode:\s*0400/);
  assert.match(overlay, /file:\s*\$\{HEXDNS_DNS01_TOKEN_FILE_ON_HOST:\?set HEXDNS_DNS01_TOKEN_FILE_ON_HOST\}/);
  assert.match(overlay, /file:\s*\$\{HEXDNS_APPLICATION_RECORD_TOKEN_FILE_ON_HOST:\?set HEXDNS_APPLICATION_RECORD_TOKEN_FILE_ON_HOST\}/);
  assert.doesNotMatch(overlay, /HEXDNS_APPLICATION_RECORD_TOKEN_FILE_ON_HOST:-\$\{HEXDNS_DNS01_TOKEN_FILE_ON_HOST/);
  assert.doesNotMatch(apiBlock, /\/Users\/|Authorization|Bearer|hexdns_tok_/);
  assert.doesNotMatch(workerBlock, /\/Users\/|Authorization|Bearer|hexdns_tok_/);
});

test("HexDNS DNS-01-only host-secret overlay does not require application-record credentials", async () => {
  const overlay = await readFile(hexdnsDns01HostSecretLabComposePath, "utf8");
  const workerBlock = overlay.match(/\n  hexshield-worker:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nsecrets:)/)?.[1] ?? "";

  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_MANAGER_URL:\s*\$\{HEXSHIELD_HEXDNS_DNS01_MANAGER_URL:\?set HEXSHIELD_HEXDNS_DNS01_MANAGER_URL\}/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP:\s*\$\{HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP:-false\}/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_ZONE:\s*\$\{HEXSHIELD_HEXDNS_DNS01_ZONE:\?set HEXSHIELD_HEXDNS_DNS01_ZONE\}/);
  assert.match(workerBlock, /HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE:\s*\/run\/secrets\/hexdns_dns01_token/);
  assert.match(workerBlock, /source:\s*hexdns_dns01_token[\s\S]*?target:\s*hexdns_dns01_token[\s\S]*?uid:\s*"101"[\s\S]*?gid:\s*"101"[\s\S]*?mode:\s*0400/);
  assert.match(overlay, /file:\s*\$\{HEXDNS_DNS01_TOKEN_FILE_ON_HOST:\?set HEXDNS_DNS01_TOKEN_FILE_ON_HOST\}/);
  assert.doesNotMatch(overlay, /hexdns_application_record_token/);
  assert.doesNotMatch(overlay, /HEXDNS_APPLICATION_RECORD_TOKEN_FILE_ON_HOST/);
  assert.doesNotMatch(workerBlock, /\/Users\/|Authorization|Bearer|hexdns_tok_/);
});

test("Compose passes trusted manual DNS observer settings to API and worker", async () => {
  const compose = await readFile(composePath, "utf8");
  const apiBlock = compose.match(/\n  hexshield-api:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\n  hexshield-api-secondary:)/)?.[1] ?? "";
  const workerBlock = compose.match(/\n  hexshield-worker:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\n  hexshield-worker-secondary:)/)?.[1] ?? "";

  for (const block of [apiBlock, workerBlock]) {
    assert.match(block, /HEXSHIELD_MANUAL_DNS_OBSERVER_MODE:\s*\$\{HEXSHIELD_MANUAL_DNS_OBSERVER_MODE:-fixture\}/);
    assert.match(block, /HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS:\s*\$\{HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS:-\}/);
    assert.match(block, /HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE:\s*\$\{HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE:-\}/);
    assert.match(block, /HEXSHIELD_MANUAL_DNS_OBSERVER_TIMEOUT_MS:\s*\$\{HEXSHIELD_MANUAL_DNS_OBSERVER_TIMEOUT_MS:-5000\}/);
    assert.doesNotMatch(block, /HEXSHIELD_MANUAL_DNS_OBSERVER_MODE:\s*fixture\s*$/m);
  }
});

test("CP3 xDS snapshot pins exact SNI and authority for the reference app", () => {
  const snapshot = referenceGatewaySnapshot();
  const text = JSON.stringify(snapshot);

  assert.equal(snapshot.version, "gateway-a-v1");
  assert.match(text, /"server_names":\["app\.hexshield\.test"\]/);
  assert.match(text, /"alpn_protocols":\["h2","http\/1\.1"\]/);
  assert.match(text, /"codec_type":"AUTO"/);
  assert.match(text, /"http2_protocol_options":\{\}/);
  assert.match(text, /"domains":\["app\.hexshield\.test"\]/);
  assert.doesNotMatch(text, /"domains":\["\*"\]/);
  assert.doesNotMatch(text, /default_filter_chain/);
});

test("CP3 xDS default state does not publish a reference backend", () => {
  const state = createXdsState();
  const snapshot = buildGatewaySnapshot({
    version: state.snapshot_version,
    applications: state.applications,
  });

  assert.equal(state.applications.length, 0);
  assert.deepEqual(snapshot.listeners, []);
  assert.deepEqual(snapshot.routes, []);
  assert.deepEqual(snapshot.clusters, []);
  assert.deepEqual(snapshot.endpoints, []);
  assert.doesNotMatch(JSON.stringify(snapshot), /172\.31\.1\.82|test_backend|app\.hexshield\.test/);
});

test("CP3 xDS snapshot uses the requested application domain for SNI authority and SDS secret", () => {
  const snapshot = referenceGatewaySnapshot({ applicationDomain: "Tenant.HexShield.Test" });
  const text = JSON.stringify(snapshot);

  assert.match(text, /"server_names":\["tenant\.hexshield\.test"\]/);
  assert.match(text, /"domains":\["tenant\.hexshield\.test"\]/);
  assert.match(text, /tenant\.hexshield\.test\/gateway-server/);
  assert.doesNotMatch(text, /"server_names":\["app\.hexshield\.test"\]/);
  assert.doesNotMatch(text, /"domains":\["app\.hexshield\.test"\]/);
});

test("CP3 xDS snapshot serves multiple exact-host HTTP legacy applications through one gateway", () => {
  const snapshot = buildGatewaySnapshot({
    version: "gateway-a-v12",
    applications: [
      {
        domain: "dns.hexmon.internal",
        backend: {
          clusterName: "app_dns_hexmon_internal",
          protocol: "http",
          transportMode: "HTTP_LEGACY",
          host: "192.168.1.101",
          port: 5173,
        },
      },
      {
        domain: "grafana.hexmon.internal",
        backend: {
          clusterName: "app_grafana_hexmon_internal",
          protocol: "http",
          transportMode: "HTTP_LEGACY",
          host: "192.168.1.102",
          port: 3000,
        },
      },
    ],
  });

  assert.equal(snapshot.listeners[0].filter_chains.length, 2);
  assert.deepEqual(snapshot.listeners[0].filter_chains.map((chain) => chain.filter_chain_match.server_names[0]), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.deepEqual(snapshot.routes[0].virtual_hosts.map((host) => host.domains[0]), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.deepEqual(snapshot.clusters.map((cluster) => cluster.name), [
    "app_dns_hexmon_internal",
    "app_grafana_hexmon_internal",
  ]);
  assert.equal(snapshot.clusters[0].transport_socket, undefined);
  assert.equal(snapshot.clusters[1].transport_socket, undefined);
  assert.equal(snapshot.endpoints[0].endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address, "192.168.1.101");
  assert.equal(snapshot.endpoints[0].endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value, 5173);
  assert.equal(snapshot.endpoints[1].endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address, "192.168.1.102");
  assert.equal(snapshot.endpoints[1].endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value, 3000);
  assert.doesNotMatch(JSON.stringify(snapshot), /172\.31\.1\.82/);
});

test("CP3 xDS filters named EDS resources for multi-application Envoy requests", () => {
  const applications = [
    {
      domain: "dns.hexmon.internal",
      backend: {
        clusterName: "app_dns_hexmon_internal",
        protocol: "http",
        transportMode: "HTTP_LEGACY",
        host: "192.168.1.101",
        port: 5173,
      },
    },
    {
      domain: "grafana.hexmon.internal",
      backend: {
        clusterName: "app_grafana_hexmon_internal",
        protocol: "http",
        transportMode: "HTTP_LEGACY",
        host: "192.168.1.102",
        port: 3000,
      },
    },
  ];
  const state = createXdsState({ applications });
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const snapshotProvider = () => buildGatewaySnapshot({
    version: "gateway-a-v12",
    applications,
  });

  const named = processDiscoveryRequest({
    kind: "endpoints",
    body: { node, resource_names: ["app_dns_hexmon_internal"] },
    state,
    snapshotProvider,
  });
  assert.equal(named.statusCode, 200);
  assert.equal(named.body.version_info, "gateway-a-v12");
  assert.deepEqual(named.body.resources.map((resource) => resource.cluster_name), ["app_dns_hexmon_internal"]);
  assert.equal(named.body.resources[0].endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address, "192.168.1.101");

  const ack = processDiscoveryRequest({
    kind: "endpoints",
    body: {
      node,
      resource_names: ["app_dns_hexmon_internal"],
      version_info: named.body.version_info,
      response_nonce: named.body.nonce,
    },
    state,
    snapshotProvider,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.resources.endpoints.last_ack_version, "gateway-a-v12");

  const unknown = processDiscoveryRequest({
    kind: "endpoints",
    body: { node, resource_names: ["missing_backend"] },
    state,
    snapshotProvider,
  });
  assert.equal(unknown.statusCode, 200);
  assert.deepEqual(unknown.body.resources, []);
});

test("CP3 xDS state endpoint sanitizes runtime multi-application snapshot shape", () => {
  const state = createXdsState({
    applicationDomain: "dns.hexmon.internal",
    applications: [
      {
        domain: "dns.hexmon.internal",
        gatewaySecretName: "dns.hexmon.internal/gateway-server",
        backend: {
          clusterName: "app_dns_hexmon_internal",
          protocol: "http",
          transportMode: "HTTP_LEGACY",
          host: "192.168.1.101",
          port: 5173,
        },
      },
      {
        domain: "grafana.hexmon.internal",
        gatewaySecretName: "grafana.hexmon.internal/gateway-server",
        backend: {
          clusterName: "app_grafana_hexmon_internal",
          protocol: "http",
          transportMode: "HTTP_LEGACY",
          host: "192.168.1.102",
          port: 3000,
        },
      },
    ],
  });

  const sanitized = sanitizeState(state);

  assert.equal(sanitized.ok, true);
  assert.deepEqual(sanitized.applications.map((application) => application.domain), [
    "dns.hexmon.internal",
    "grafana.hexmon.internal",
  ]);
  assert.deepEqual(sanitized.applications.map((application) => application.backend), [
    {
      host: "192.168.1.101",
      port: 5173,
      protocol: "http",
      transport_mode: "HTTP_LEGACY",
    },
    {
      host: "192.168.1.102",
      port: 3000,
      protocol: "http",
      transport_mode: "HTTP_LEGACY",
    },
  ]);
  assert.deepEqual(sanitized.applications.map((application) => application.sds.gateway_secret_name), [
    "dns.hexmon.internal/gateway-server",
    "grafana.hexmon.internal/gateway-server",
  ]);
  assert.doesNotMatch(JSON.stringify(sanitized), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("CP3 xDS snapshot rejects unsafe application domain", () => {
  assert.throws(
    () => buildGatewaySnapshot({ applications: [referenceApplication({ domain: "*.hexshield.test" })] }),
    /xDS application domain must be a DNS name/,
  );
});

test("CP3 xDS snapshot rejects ambiguous HTTP parser transitions", () => {
  const listener = referenceGatewaySnapshot().listeners[0];
  const hcm = listener.filter_chains[0].filters.find(
    (filter) => filter.name === "envoy.filters.network.http_connection_manager",
  ).typed_config;

  assert.equal(hcm.stream_error_on_invalid_http_message, true);
  assert.equal(hcm.max_request_headers_kb, 16);
  assert.equal(hcm.strip_matching_host_port, false);
  assert.equal(hcm.strip_any_host_port, false);
  assert.equal(hcm.strip_trailing_host_dot, false);
  assert.equal(hcm.normalize_path, true);
  assert.equal(hcm.merge_slashes, true);
  assert.equal(hcm.path_with_escaped_slashes_action, "REJECT_REQUEST");
  assert.equal(hcm.http_protocol_options.accept_http_10, false);
  assert.equal(hcm.common_http_protocol_options.headers_with_underscores_action, "REJECT_REQUEST");
  assert.equal(hcm.common_http_protocol_options.max_headers_count, 64);
});

test("CP3 xDS snapshot enforces TLS 1.3 and strips untrusted identity headers", () => {
  const snapshot = referenceGatewaySnapshot();
  const text = JSON.stringify(snapshot);
  const route = snapshot.routes[0];

  assert.match(text, /TLSv1_3/);
  assert.match(text, /tls_certificate_sds_secret_configs/);
  assert.match(text, /app\.hexshield\.test\/gateway-server/);
  assert.match(text, /sds_cluster/);
  assert.doesNotMatch(text, /gateway-server\.key/);
  assert.doesNotMatch(text, /gateway-server\.crt/);
  assert.match(text, /x-forwarded-client-cert/);
  assert.match(text, /x-hexshield-user/);
  assert.match(text, /x-hexshield-device/);
  assert.match(text, /x-hexshield-workload/);
  assert.ok(route.request_headers_to_remove.includes("x-hexshield-policy-authorized"));
  assert.deepEqual(route.request_headers_to_add, [{
    header: {
      key: "x-hexshield-policy-authorized",
      value: "true",
    },
    append_action: "OVERWRITE_IF_EXISTS_OR_ADD",
  }]);
});

test("CP3 xDS snapshot routes only to the internal test backend cluster", () => {
  const snapshot = referenceGatewaySnapshot();
  const text = JSON.stringify(snapshot);
  const cluster = snapshot.clusters.find((resource) => resource.name === "test_backend");
  const endpoint = snapshot.endpoints.find((resource) => resource.cluster_name === "test_backend");

  assert.match(text, /"name":"test_backend"/);
  assert.match(text, /"address":"172\.31\.1\.82"/);
  assert.doesNotMatch(text, /"address":"hexshield-test-backend"/);
  assert.doesNotMatch(text, /"address":"backend\.hexshield\.test"/);
  assert.equal(cluster.type, "EDS");
  assert.equal(cluster.eds_cluster_config.service_name, "test_backend");
  assert.equal(cluster.eds_cluster_config.eds_config.api_config_source.api_type, "REST");
  assert.equal(endpoint.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address, "172.31.1.82");
  assert.equal(endpoint.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value, 8082);
  assert.equal(cluster.load_assignment, undefined);
});

test("CP3 xDS snapshot uses DNS clusters for hostname backends instead of EDS", () => {
  const snapshot = buildGatewaySnapshot({
    applications: [
      {
        domain: "dns.hexmon.internal",
        backend: {
          clusterName: "app_dns_hexmon_internal",
          protocol: "http",
          transportMode: "HTTP_LEGACY",
          host: "host.docker.internal",
          port: 5173,
        },
      },
    ],
  });
  const cluster = snapshot.clusters.find((resource) => resource.name === "app_dns_hexmon_internal");

  assert.equal(cluster.type, "LOGICAL_DNS");
  assert.equal(cluster.dns_lookup_family, "V4_ONLY");
  assert.equal(cluster.eds_cluster_config, undefined);
  assert.equal(cluster.load_assignment.cluster_name, "app_dns_hexmon_internal");
  assert.equal(cluster.load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address, "host.docker.internal");
  assert.equal(cluster.load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value, 5173);
  assert.deepEqual(snapshot.endpoints, []);
});

test("CP3 xDS snapshot uses mTLS and DNS SAN validation for the backend leg", () => {
  const text = JSON.stringify(referenceGatewaySnapshot());

  assert.match(text, /type\.googleapis\.com\/envoy\.extensions\.transport_sockets\.tls\.v3\.UpstreamTlsContext/);
  assert.match(text, /"sni":"backend\.hexshield\.test"/);
  assert.match(text, /TLSv1_3/);
  assert.match(text, /gateway-client\.crt/);
  assert.match(text, /gateway-client\.key/);
  assert.match(text, /hexshield\.test\/backend-trust-bundle/);
  assert.match(text, /combined_validation_context/);
  assert.match(text, /validation_context_sds_secret_config/);
  assert.match(text, /match_typed_subject_alt_names/);
  assert.match(text, /backend\.hexshield\.test/);
  assert.match(text, /\/var\/lib\/hexshield\/pki\/trust\/root_ca\.crt/);
});

test("CP3 xDS snapshot strips spoofed identity and policy headers before adding gateway policy evidence", () => {
  const route = referenceGatewaySnapshot().routes[0];
  const text = JSON.stringify(route);

  assert.ok(route.request_headers_to_remove.includes("x-forwarded-client-cert"));
  assert.ok(route.request_headers_to_remove.includes("x-hexshield-policy-authorized"));
  assert.ok(route.request_headers_to_remove.includes("x-hexshield-user"));
  assert.match(text, /"key":"x-hexshield-policy-authorized"/);
  assert.match(text, /"value":"true"/);
  assert.match(text, /OVERWRITE_IF_EXISTS_OR_ADD/);
});

test("CP3 xDS backend identity control advances snapshot version and SAN matcher", () => {
  const state = referenceXdsState();
  const result = updateBackendIdentity({
    state,
    body: {
      backend_identity_policy: "DNS_SAN",
      backend_identity: "wrong-backend.hexshield.test",
    },
  });
  const snapshot = referenceGatewaySnapshot({
    version: state.snapshot_version,
    backendIdentityPolicy: state.backend_identity_policy,
    backendIdentity: state.backend_identity,
  });
  const text = JSON.stringify(snapshot.clusters);

  assert.equal(result.statusCode, 202);
  assert.equal(result.body.version, "gateway-a-v2");
  assert.equal(state.current_generation, 2);
  assert.equal(snapshot.version, "gateway-a-v2");
  assert.match(text, /wrong-backend\.hexshield\.test/);
  assert.match(text, /match_typed_subject_alt_names/);
});

test("CP3 backend identity policy builds DNS SAN and SPIFFE URI SAN CSR requests", () => {
  const dns = buildBackendIdentityCsrRequest({
    policy: BACKEND_IDENTITY_POLICIES.DNS_SAN,
    identity: "Backend.HexShield.Test",
  });
  assert.deepEqual(dns, {
    policy: "DNS_SAN",
    commonName: "backend.hexshield.test",
    subjectAltNames: {
      dnsNames: ["backend.hexshield.test"],
      uriNames: [],
    },
  });

  const spiffe = buildBackendIdentityCsrRequest({
    policy: BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN,
    identity: "spiffe://hexshield.test/ns/default/sa/backend",
    commonName: "backend-workload",
  });
  assert.deepEqual(spiffe, {
    policy: "SPIFFE_URI_SAN",
    commonName: "backend-workload",
    subjectAltNames: {
      dnsNames: [],
      uriNames: ["spiffe://hexshield.test/ns/default/sa/backend"],
    },
  });

  assert.throws(
    () => buildBackendIdentityCsrRequest({ policy: BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN, identity: "backend.hexshield.test" }),
    (error) => error instanceof BackendIdentityPolicyError && error.code === "backend_spiffe_identity_invalid",
  );
});

test("CP3 backend SPIFFE policy builds Envoy URI SAN matchers without disabling DNS SNI", async () => {
  const identity = "spiffe://hexshield.test/ns/default/sa/backend";
  assert.deepEqual(buildEnvoySubjectAltNameMatcher({ policy: BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN, identity }), {
    san_type: "URI",
    matcher: {
      exact: identity,
    },
  });

  const snapshot = referenceGatewaySnapshot({
    backendIdentityPolicy: BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN,
    backendIdentity: identity,
    backendTlsSni: "backend.hexshield.test",
  });
  const text = JSON.stringify(snapshot);
  assert.match(text, /"sni":"backend\.hexshield\.test"/);
  assert.match(text, /validation_context_sds_secret_config/);
  assert.match(text, /spiffe:\/\/hexshield\.test\/ns\/default\/sa\/backend/);
  assert.doesNotMatch(text, /insecureSkipVerify|rejectUnauthorized|sslmode=disable/);

  const secret = await buildTrustBundleSecretAny({
    trustBundlePath: "/var/lib/hexshield/pki/trust/root_ca.crt",
  });
  const secretText = secret.value.toString("utf8");
  assert.doesNotMatch(secretText, /spiffe:\/\/hexshield\.test\/ns\/default\/sa\/backend/);
  assert.doesNotMatch(secretText, /backend\.hexshield\.test/);
});

test("CP3 backend SPIFFE URI SAN validation accepts exact local lab identity and rejects wrong or missing URI SAN", async () => {
  const identity = "spiffe://hexshield.test/ns/default/sa/backend";
  const lab = await createLocalLabCertificate({ subjectAltName: `URI:${identity}` });
  try {
    const result = validateBackendCertificateIdentity({
      certificatePem: lab.certificatePem,
      policy: BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN,
      identity,
    });
    assert.equal(result.ok, true);
    assert.equal(result.identity, identity);
    assert.deepEqual(result.sans.uri, [identity]);

    assert.throws(
      () => validateBackendCertificateIdentity({
        certificatePem: lab.certificatePem,
        policy: BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN,
        identity: "spiffe://hexshield.test/ns/default/sa/other-backend",
      }),
      (error) => error instanceof BackendIdentityPolicyError && error.code === "backend_certificate_spiffe_uri_san_mismatch",
    );
  } finally {
    await lab.cleanup();
  }

  const dnsOnly = await createLocalLabCertificate({ subjectAltName: "DNS:backend.hexshield.test" });
  try {
    assert.throws(
      () => validateBackendCertificateIdentity({
        certificatePem: dnsOnly.certificatePem,
        policy: BACKEND_IDENTITY_POLICIES.SPIFFE_URI_SAN,
        identity,
      }),
      (error) => error instanceof BackendIdentityPolicyError && error.code === "backend_certificate_spiffe_uri_san_mismatch",
    );
  } finally {
    await dnsOnly.cleanup();
  }
});

test("CP3 backend DNS SAN validation rejects wrong SAN, expired-at-validation-time, and untrusted chains", async () => {
  const lab = await createLocalLabCertificate({ subjectAltName: "DNS:backend.hexshield.test" });
  const otherTrust = await createLocalLabCertificate({ subjectAltName: "DNS:other-ca.hexshield.test" });
  try {
    const accepted = validateBackendCertificateIdentity({
      certificatePem: lab.certificatePem,
      trustBundlePem: lab.certificatePem,
      policy: BACKEND_IDENTITY_POLICIES.DNS_SAN,
      identity: "backend.hexshield.test",
    });
    assert.equal(accepted.ok, true);
    assert.equal(accepted.identity, "backend.hexshield.test");
    assert.deepEqual(accepted.sans.dns, ["backend.hexshield.test"]);

    assert.throws(
      () => validateBackendCertificateIdentity({
        certificatePem: lab.certificatePem,
        trustBundlePem: lab.certificatePem,
        policy: BACKEND_IDENTITY_POLICIES.DNS_SAN,
        identity: "wrong-backend.hexshield.test",
      }),
      (error) => error instanceof BackendIdentityPolicyError && error.code === "backend_certificate_dns_san_mismatch",
    );

    assert.throws(
      () => validateBackendCertificateIdentity({
        certificatePem: lab.certificatePem,
        trustBundlePem: lab.certificatePem,
        policy: BACKEND_IDENTITY_POLICIES.DNS_SAN,
        identity: "backend.hexshield.test",
        now: new Date(new Date(accepted.notAfter).getTime() + 1000),
      }),
      (error) => error instanceof BackendIdentityPolicyError
        && error.code === "backend_certificate_validity_failed"
        && error.details.issues.includes("certificate_expired"),
    );

    assert.throws(
      () => validateBackendCertificateIdentity({
        certificatePem: lab.certificatePem,
        trustBundlePem: otherTrust.certificatePem,
        policy: BACKEND_IDENTITY_POLICIES.DNS_SAN,
        identity: "backend.hexshield.test",
      }),
      (error) => error instanceof BackendIdentityPolicyError && error.code === "backend_certificate_untrusted_chain",
    );
  } finally {
    await lab.cleanup();
    await otherTrust.cleanup();
  }
});

test("CP3 xDS service tracks ACK, NACK, unauthorized nodes, and last-known-good", async () => {
  const state = referenceXdsState();
  let failSnapshot = false;
  const snapshotProvider = () => {
      if (failSnapshot) {
        throw new Error("synthetic snapshot failure");
      }
      return referenceGatewaySnapshot();
    };
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = processDiscoveryRequest({ kind: "clusters", body: { node }, state, snapshotProvider });
  assert.equal(first.statusCode, 200);
  assert.equal(first.body.version_info, "gateway-a-v1");

  const ack = processDiscoveryRequest({
    kind: "clusters",
    body: {
      node,
      version_info: first.body.version_info,
      response_nonce: first.body.nonce,
    },
    state,
    snapshotProvider,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.resources.clusters.last_ack_version, "gateway-a-v1");

  const inventedNack = processDiscoveryRequest({
    kind: "clusters",
    body: {
      node,
      version_info: "bad-version",
      response_nonce: "bad-nonce",
      error_detail: { code: 13, message: "synthetic invalid config" },
    },
    state,
    snapshotProvider,
  });
  assert.equal(inventedNack.statusCode, 409);
  assert.equal(inventedNack.body.error, "xds_nack_not_issued");

  const invalidCandidate = processDiscoveryRequest({
    kind: "clusters",
    body: { node },
    state,
    snapshotProvider: () => referenceGatewaySnapshot({ version: "bad-version" }),
  });
  assert.equal(invalidCandidate.statusCode, 200);
  const nack = processDiscoveryRequest({
    kind: "clusters",
    body: {
      node,
      version_info: "gateway-a-v1",
      response_nonce: invalidCandidate.body.nonce,
      error_detail: { code: 13, message: "synthetic invalid config" },
    },
    state,
    snapshotProvider,
  });
  assert.equal(nack.statusCode, 200);
  assert.equal(state.resources.clusters.last_nack_version, "bad-version");
  assert.equal(state.resources.clusters.last_nack_code, 13);
  assert.equal(nack.body.version_info, "gateway-a-v1");

  const unauthorized = processDiscoveryRequest({
    kind: "clusters",
    body: { node: { id: "other-gateway" } },
    state,
    snapshotProvider,
  });
  assert.equal(unauthorized.statusCode, 403);

  failSnapshot = true;
  const lkg = processDiscoveryRequest({ kind: "clusters", body: { node }, state, snapshotProvider });
  assert.equal(lkg.statusCode, 200);
  assert.equal(lkg.body.version_info, "gateway-a-v1");
  assert.equal(state.resources.clusters.last_known_good_served, 2);
});

test("CP3 xDS accepts Envoy ACKs that omit resource names for a nonce-bound named response", () => {
  const state = referenceXdsState();
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = processDiscoveryRequest({
    kind: "routes",
    body: { node, resource_names: ["app_exact_authority"] },
    state,
  });
  assert.equal(first.statusCode, 200);

  const ack = processDiscoveryRequest({
    kind: "routes",
    body: {
      node,
      version_info: first.body.version_info,
      response_nonce: first.body.nonce,
    },
    state,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.resources.routes.last_ack_version, "gateway-a-v1");

  const wrongExplicitName = processDiscoveryRequest({
    kind: "routes",
    body: {
      node,
      resource_names: ["wrong-route"],
      version_info: ack.body.version_info,
      response_nonce: ack.body.nonce,
    },
    state,
  });
  assert.equal(wrongExplicitName.statusCode, 409);
  assert.equal(wrongExplicitName.body.error, "xds_ack_binding_mismatch");
});

test("CP3 xDS accepts Envoy ACKs that supply only the issued response nonce", () => {
  const state = referenceXdsState();
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = processDiscoveryRequest({
    kind: "routes",
    body: { node, resource_names: ["app_exact_authority"] },
    state,
  });
  assert.equal(first.statusCode, 200);

  const ack = processDiscoveryRequest({
    kind: "routes",
    body: {
      node,
      response_nonce: first.body.nonce,
    },
    state,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.resources.routes.last_ack_version, "gateway-a-v1");

  const explicitWrongVersion = processDiscoveryRequest({
    kind: "routes",
    body: {
      node,
      version_info: "wrong-version",
      response_nonce: ack.body.nonce,
    },
    state,
  });
  assert.equal(explicitWrongVersion.statusCode, 409);
  assert.equal(explicitWrongVersion.body.error, "xds_ack_binding_mismatch");
});

test("CP3 xDS treats version-only Envoy REST requests as refreshes, not ACKs", () => {
  const state = referenceXdsState();
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const snapshotProvider = () => referenceGatewaySnapshot({
    version: state.snapshot_version,
    backendIdentityPolicy: state.backend_identity_policy,
    backendIdentity: state.backend_identity,
  });
  const first = processDiscoveryRequest({
    kind: "clusters",
    body: { node, version_info: "gateway-a-v1" },
    state,
    snapshotProvider,
  });
  assert.equal(first.statusCode, 200);
  assert.equal(first.body.version_info, "gateway-a-v1");
  assert.equal(state.resources.clusters.last_ack_version, null);

  updateBackendIdentity({
    state,
    body: {
      backend_identity_policy: BACKEND_IDENTITY_POLICIES.DNS_SAN,
      backend_identity: "wrong-backend.hexshield.test",
    },
  });
  const refresh = processDiscoveryRequest({
    kind: "clusters",
    body: { node, version_info: "gateway-a-v1" },
    state,
    snapshotProvider,
  });
  assert.equal(refresh.statusCode, 200);
  assert.equal(refresh.body.version_info, "gateway-a-v2");
  assert.equal(state.resources.clusters.last_ack_version, null);
  assert.equal(state.resources.clusters.acknowledgement_rejections, 0);
});

test("CP3 xDS lifecycle tracks snapshot history and rejects stale generation or replay metadata", () => {
  const state = referenceXdsState({ currentGeneration: 7 });
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = processDiscoveryRequest({
    kind: "routes",
    body: {
      node,
      hexshield_generation: 7,
      hexshield_request_id: "cp3b-routes-1",
    },
    state,
  });
  assert.equal(first.statusCode, 200);
  assert.equal(state.snapshot_history.length, 1);
  assert.equal(state.snapshot_history[0].version, "gateway-a-v1");
  assert.equal(state.snapshot_history[0].kind, "routes");

  const replay = processDiscoveryRequest({
    kind: "routes",
    body: {
      node,
      hexshield_generation: 7,
      hexshield_request_id: "cp3b-routes-1",
    },
    state,
  });
  assert.equal(replay.statusCode, 409);
  assert.equal(replay.body.error, "xds_replay_rejected");
  assert.equal(state.resources.routes.replay_rejections, 1);

  const stale = processDiscoveryRequest({
    kind: "routes",
    body: {
      node,
      hexshield_generation: 6,
      hexshield_request_id: "cp3b-routes-2",
    },
    state,
  });
  assert.equal(stale.statusCode, 409);
  assert.equal(stale.body.error, "xds_stale_generation_rejected");
  assert.equal(state.resources.routes.stale_generation_rejections, 1);
  assert.equal(state.processed_request_ids.includes("cp3b-routes-2"), false);
});

test("CP3 xDS lifecycle supports restart recovery from persisted last-known-good snapshot", () => {
  const initial = referenceXdsState();
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = processDiscoveryRequest({ kind: "listeners", body: { node }, state: initial });
  assert.equal(first.statusCode, 200);
  const ack = processDiscoveryRequest({
    kind: "listeners",
    body: { node, version_info: first.body.version_info, response_nonce: first.body.nonce },
    state: initial,
  });
  assert.equal(ack.statusCode, 200);

  const recovered = referenceXdsState({
    lastKnownGood: initial.last_known_good,
    snapshotHistory: initial.snapshot_history,
  });
  const lkg = processDiscoveryRequest({
    kind: "listeners",
    body: { node },
    state: recovered,
    snapshotProvider: () => {
      throw new Error("synthetic restart snapshot source unavailable");
    },
  });
  assert.equal(lkg.statusCode, 200);
  assert.equal(lkg.body.version_info, "gateway-a-v1");
  assert.equal(recovered.resources.listeners.last_known_good_served, 1);
  assert.equal(recovered.snapshot_history.at(-1).kind, "listeners");
});

test("CP3 xDS service requires authenticated gateway identity when configured", () => {
  const state = referenceXdsState();
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const expectedClientIdentity = "gateway-a.hexshield.test";

  const missingIdentity = processDiscoveryRequest({
    kind: "listeners",
    body: { node },
    state,
    expectedClientIdentity,
  });
  assert.equal(missingIdentity.statusCode, 403);
  assert.equal(missingIdentity.body.error, "xds_node_authentication_required");

  const wrongIdentity = processDiscoveryRequest({
    kind: "listeners",
    body: { node },
    state,
    expectedClientIdentity,
    authenticatedIdentity: "other-gateway.hexshield.test",
  });
  assert.equal(wrongIdentity.statusCode, 403);

  const authenticated = processDiscoveryRequest({
    kind: "listeners",
    body: { node },
    state,
    expectedClientIdentity,
    authenticatedIdentity: expectedClientIdentity,
  });
  assert.equal(authenticated.statusCode, 200);
  assert.equal(state.resources.listeners.authenticated_requests, 1);
  assert.equal(state.resources.listeners.last_authenticated_identity, expectedClientIdentity);
});

test("CP3 xDS service delivers EDS endpoints with ACK, NACK, and last-known-good state", () => {
  const state = referenceXdsState();
  let failSnapshot = false;
  const snapshotProvider = () => {
    if (failSnapshot) {
      throw new Error("synthetic endpoint snapshot failure");
    }
    return referenceGatewaySnapshot();
  };
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = processDiscoveryRequest({ kind: "endpoints", body: { node }, state, snapshotProvider });
  assert.equal(first.statusCode, 200);
  assert.equal(first.body.type_url, "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment");
  assert.equal(first.body.resources[0].cluster_name, "test_backend");
  assert.equal(first.body.resources[0].endpoints[0].lb_endpoints[0].endpoint.address.socket_address.address, "172.31.1.82");

  const ack = processDiscoveryRequest({
    kind: "endpoints",
    body: {
      node,
      version_info: first.body.version_info,
      response_nonce: first.body.nonce,
    },
    state,
    snapshotProvider,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.resources.endpoints.last_ack_version, "gateway-a-v1");

  const inventedNack = processDiscoveryRequest({
    kind: "endpoints",
    body: {
      node,
      version_info: "bad-endpoints",
      response_nonce: "bad-endpoint-nonce",
      error_detail: { code: 13, message: "synthetic invalid endpoint" },
    },
    state,
    snapshotProvider,
  });
  assert.equal(inventedNack.statusCode, 409);
  assert.equal(inventedNack.body.error, "xds_nack_not_issued");

  const invalidCandidate = processDiscoveryRequest({
    kind: "endpoints",
    body: { node },
    state,
    snapshotProvider: () => referenceGatewaySnapshot({ version: "bad-endpoints" }),
  });
  assert.equal(invalidCandidate.statusCode, 200);
  const nack = processDiscoveryRequest({
    kind: "endpoints",
    body: {
      node,
      version_info: invalidCandidate.body.version_info,
      response_nonce: invalidCandidate.body.nonce,
      error_detail: { code: 13, message: "synthetic invalid endpoint" },
    },
    state,
    snapshotProvider,
  });
  assert.equal(nack.statusCode, 200);
  assert.equal(state.resources.endpoints.last_nack_version, "bad-endpoints");
  assert.equal(state.resources.endpoints.last_nack_code, 13);
  assert.equal(nack.body.version_info, "gateway-a-v1");

  failSnapshot = true;
  const lkg = processDiscoveryRequest({ kind: "endpoints", body: { node }, state, snapshotProvider });
  assert.equal(lkg.statusCode, 200);
  assert.equal(lkg.body.version_info, "gateway-a-v1");
  assert.equal(state.resources.endpoints.last_known_good_served, 2);
});

test("CP3 SDS service builds a filename-reference Secret resource without inline key bytes", async () => {
  const secret = await buildGatewayServerSecretAny({
    certPath: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.crt",
    keyPath: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.key",
  });

  assert.equal(secret.type_url, "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret");
  assert.ok(Buffer.isBuffer(secret.value));
  assert.ok(secret.value.length > 0);
  assert.doesNotMatch(secret.value.toString("utf8"), /BEGIN [A-Z ]*PRIVATE KEY/);
});

test("CP3 SDS service resolves gateway cert/key from the atomic runtime artifact manifest", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-sds-runtime-manifest-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const root = await realpath(directory);
  const { generationId, generationDir, manifestPath, certificatePath, keyPath } = runtimeManifestPaths(root);
  await mkdir(generationDir, { recursive: true, mode: 0o700 });
  await writeFile(manifestPath, JSON.stringify(runtimeArtifactManifest({
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity: "app.hexshield.test",
    artifact_name: "gateway-server",
    generation_id: generationId,
    certificate_path: certificatePath,
    key_path: keyPath,
    certificate_sha256: sha256Hex("test-certificate\n"),
    key_reference_sha256: sha256Hex(`file:${keyPath}`),
    private_key_bytes_recorded: false,
  })));

  const response = await buildGatewayServerSecretResponse({
    manifestPath,
    certPath: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.crt",
    keyPath: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.key",
    allowedRoot: root,
    validateFiles: false,
  });
  const secretBytes = response.resources[0].value.toString("utf8");

  assert.equal(response.version_info, "gateway-a-sds-v1");
  assert.match(secretBytes, /\.generations\/gateway-server-generation-one\/gateway-server\.crt/);
  assert.match(secretBytes, /\.generations\/gateway-server-generation-one\/gateway-server\.key/);
  assert.doesNotMatch(secretBytes, /\/live\/app\.hexshield\.test\/gateway-server\.(?:crt|key)/);
  assert.doesNotMatch(secretBytes, /BEGIN [A-Z ]*PRIVATE KEY/);
});

test("CP3 SDS service prefers discovered current manifest over legacy compatibility paths", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-sds-runtime-manifest-default-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const root = await realpath(directory);
  const { generationId, generationDir, liveDir, manifestPath, certificatePath, keyPath } = runtimeManifestPaths(root);
  await mkdir(generationDir, { recursive: true, mode: 0o700 });
  await mkdir(liveDir, { recursive: true, mode: 0o700 });
  await writeFile(join(liveDir, "gateway-server.crt"), "legacy-certificate\n", { mode: 0o644 });
  await writeFile(join(liveDir, "gateway-server.key"), "legacy-private-key\n", { mode: 0o600 });
  await writeFile(manifestPath, JSON.stringify(runtimeArtifactManifest({
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity: "app.hexshield.test",
    artifact_name: "gateway-server",
    generation_id: generationId,
    certificate_path: certificatePath,
    key_path: keyPath,
    certificate_sha256: sha256Hex("current-certificate\n"),
    key_reference_sha256: sha256Hex(`file:${keyPath}`),
    private_key_bytes_recorded: false,
  })));

  const response = await buildGatewayServerSecretResponse({
    certPath: join(liveDir, "gateway-server.crt"),
    keyPath: join(liveDir, "gateway-server.key"),
    allowedRoot: root,
    validateFiles: false,
  });
  const secretBytes = response.resources[0].value.toString("utf8");

  assert.match(secretBytes, /\.generations\/gateway-server-generation-one\/gateway-server\.crt/);
  assert.match(secretBytes, /\.generations\/gateway-server-generation-one\/gateway-server\.key/);
  assert.doesNotMatch(secretBytes, /\/live\/app\.hexshield\.test\/gateway-server\.(?:crt|key)/);
  assert.doesNotMatch(secretBytes, /legacy-private-key/);
});

test("CP3 SDS service rejects tampered runtime artifact manifests before serving a secret", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-sds-runtime-manifest-tamper-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const root = await realpath(directory);
  const { generationId, generationDir, manifestPath, certificatePath, keyPath } = runtimeManifestPaths(root);
  await mkdir(generationDir, { recursive: true, mode: 0o700 });
  const manifest = runtimeArtifactManifest({
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity: "app.hexshield.test",
    artifact_name: "gateway-server",
    generation_id: generationId,
    certificate_path: certificatePath,
    key_path: keyPath,
    certificate_sha256: sha256Hex("test-certificate\n"),
    key_reference_sha256: sha256Hex(`file:${keyPath}`),
    private_key_bytes_recorded: false,
  });
  await writeFile(manifestPath, JSON.stringify({
    ...manifest,
    key_path: join(generationDir, "attacker.key"),
  }));

  await assert.rejects(
    buildGatewayServerSecretResponse({
      manifestPath,
      allowedRoot: root,
      validateFiles: false,
    }),
    (error) => error.code === "sds_runtime_manifest_digest_mismatch",
  );
});

test("CP3 SDS service rejects runtime artifact manifests for another gateway identity", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-sds-runtime-manifest-identity-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const root = await realpath(directory);
  const { generationId, generationDir, manifestPath, certificatePath, keyPath } = runtimeManifestPaths(root);
  await mkdir(generationDir, { recursive: true, mode: 0o700 });
  await writeFile(manifestPath, JSON.stringify(runtimeArtifactManifest({
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity: "other.hexshield.test",
    artifact_name: "gateway-server",
    generation_id: generationId,
    certificate_path: certificatePath,
    key_path: keyPath,
    certificate_sha256: sha256Hex("test-certificate\n"),
    key_reference_sha256: sha256Hex(`file:${keyPath}`),
    private_key_bytes_recorded: false,
  })));

  await assert.rejects(
    buildGatewayServerSecretResponse({
      manifestPath,
      allowedRoot: root,
      validateFiles: false,
    }),
    (error) => error.code === "sds_runtime_manifest_invalid",
  );
});

test("CP3 SDS service rejects runtime artifact manifests outside the current generation pointer layout", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-sds-runtime-manifest-forged-pointer-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const root = await realpath(directory);
  const forgedDir = join(root, "live", "app.hexshield.test", "forged");
  await mkdir(forgedDir, { recursive: true, mode: 0o700 });
  const { generationId, manifestPath } = runtimeManifestPaths(root);
  const certificatePath = join(forgedDir, "gateway-server.crt");
  const keyPath = join(forgedDir, "gateway-server.key");
  await mkdir(join(root, "live", "app.hexshield.test"), { recursive: true, mode: 0o700 });
  await writeFile(manifestPath, JSON.stringify(runtimeArtifactManifest({
    schema_version: 1,
    kind: "hexshield-runtime-artifact-manifest",
    identity: "app.hexshield.test",
    artifact_name: "gateway-server",
    generation_id: generationId,
    certificate_path: certificatePath,
    key_path: keyPath,
    certificate_sha256: sha256Hex("test-certificate\n"),
    key_reference_sha256: sha256Hex(`file:${keyPath}`),
    private_key_bytes_recorded: false,
  })));

  await assert.rejects(
    buildGatewayServerSecretResponse({
      manifestPath,
      allowedRoot: root,
      validateFiles: false,
    }),
    (error) => error.code === "sds_runtime_manifest_pointer_invalid",
  );
});

test("CP3 SDS service builds a versioned trust-bundle Secret resource without inline CA bytes", async () => {
  const secret = await buildTrustBundleSecretAny({
    trustBundlePath: "/var/lib/hexshield/pki/trust/root_ca.crt",
  });

  assert.equal(secret.type_url, "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret");
  assert.ok(Buffer.isBuffer(secret.value));
  assert.ok(secret.value.length > 0);
  assert.doesNotMatch(secret.value.toString("utf8"), /BEGIN CERTIFICATE/);
  assert.doesNotMatch(secret.value.toString("utf8"), /BEGIN [A-Z ]*PRIVATE KEY/);
  assert.doesNotMatch(secret.value.toString("utf8"), /backend\.hexshield\.test/);
});

test("CP3 SDS service tracks ACK, NACK, unauthorized nodes, and last-known-good", async () => {
  const state = createSdsState();
  let failSecret = false;
  const secretProvider = async () => {
    if (failSecret) {
      throw new Error("synthetic secret failure");
    }
    return {
      version_info: "gateway-a-sds-v1",
      resources: [{ type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret", value: Buffer.from("synthetic") }],
      type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
      nonce: "gateway-a-sds-v1:app.hexshield.test/gateway-server",
    };
  };
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_SECRET_NAME] },
    state,
    secretProvider,
  });
  assert.equal(first.statusCode, 200);
  assert.equal(first.body.version_info, "gateway-a-sds-v1");

  const ack = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
      version_info: first.body.version_info,
      response_nonce: first.body.nonce,
    },
    state,
    secretProvider,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.secrets[SDS_SECRET_NAME].last_ack_version, "gateway-a-sds-v1");

  const streamingAck = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
      version_info: ack.body.version_info,
      response_nonce: ack.body.nonce,
    },
    state,
    secretProvider,
    respondOnAck: false,
  });
  assert.equal(streamingAck.statusCode, 200);
  assert.equal(streamingAck.body, null);

  const inventedNack = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
      version_info: "bad-secret-version",
      response_nonce: "bad-nonce",
      error_detail: { code: 13, message: "synthetic invalid secret" },
    },
    state,
    secretProvider,
  });
  assert.equal(inventedNack.statusCode, 409);
  assert.equal(inventedNack.body.error, "sds_nack_not_issued");

  const invalidCandidate = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_SECRET_NAME] },
    state,
    secretProvider: async () => ({
      version_info: "bad-secret-version",
      resources: [{ type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret", value: Buffer.from("synthetic-invalid") }],
      type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
      nonce: "ignored",
    }),
  });
  assert.equal(invalidCandidate.statusCode, 200);
  const nack = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
      version_info: "gateway-a-sds-v1",
      response_nonce: invalidCandidate.body.nonce,
      error_detail: { code: 13, message: "synthetic invalid secret" },
    },
    state,
    secretProvider,
  });
  assert.equal(nack.statusCode, 200);
  assert.equal(state.secrets[SDS_SECRET_NAME].last_nack_version, "bad-secret-version");
  assert.equal(state.secrets[SDS_SECRET_NAME].last_nack_response_nonce, invalidCandidate.body.nonce);
  assert.equal(state.secrets[SDS_SECRET_NAME].last_nack_rejected_version, "bad-secret-version");
  assert.equal(state.secrets[SDS_SECRET_NAME].last_nack_code, 13);
  assert.equal(nack.body.version_info, "gateway-a-sds-v1");

  const unauthorized = await processSecretDiscoveryRequest({
    body: { node: { id: "other-gateway" }, resource_names: [SDS_SECRET_NAME] },
    state,
    secretProvider,
  });
  assert.equal(unauthorized.statusCode, 403);

  failSecret = true;
  const lkg = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_SECRET_NAME] },
    state,
    secretProvider,
  });
  assert.equal(lkg.statusCode, 200);
  assert.equal(lkg.body.version_info, "gateway-a-sds-v1");
  assert.equal(state.secrets[SDS_SECRET_NAME].last_known_good_served, 2);
});

test("CP3 SDS lifecycle tracks secret history and rejects stale generation or replay metadata", async () => {
  const state = createSdsState({ currentGeneration: 9 });
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
      hexshield_generation: 9,
      hexshield_request_id: "cp3c-sds-1",
    },
    state,
    secretProvider: async () => ({
      version_info: "gateway-a-sds-v1",
      resources: [{ type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret", value: Buffer.from("synthetic") }],
      type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
      nonce: "gateway-a-sds-v1:app.hexshield.test/gateway-server",
    }),
  });
  assert.equal(first.statusCode, 200);
  assert.equal(state.secret_history.length, 1);
  assert.equal(state.secret_history[0].secret_name, SDS_SECRET_NAME);
  assert.equal(state.secret_history[0].version, "gateway-a-sds-v1");

  const replay = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
      hexshield_generation: 9,
      hexshield_request_id: "cp3c-sds-1",
    },
    state,
  });
  assert.equal(replay.statusCode, 409);
  assert.equal(replay.body.error, "sds_replay_rejected");
  assert.equal(state.secrets[SDS_SECRET_NAME].replay_rejections, 1);

  const stale = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_SECRET_NAME],
      hexshield_generation: 8,
      hexshield_request_id: "cp3c-sds-2",
    },
    state,
  });
  assert.equal(stale.statusCode, 409);
  assert.equal(stale.body.error, "sds_stale_generation_rejected");
  assert.equal(state.secrets[SDS_SECRET_NAME].stale_generation_rejections, 1);
  assert.equal(state.processed_request_ids.includes("cp3c-sds-2"), false);
});

test("CP3 SDS service requires authenticated gateway identity when configured", async () => {
  const state = createSdsState();
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const expectedClientIdentity = SDS_CLIENT_IDENTITY;

  const missingIdentity = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_SECRET_NAME] },
    state,
    expectedClientIdentity,
  });
  assert.equal(missingIdentity.statusCode, 403);
  assert.equal(missingIdentity.body.error, "sds_node_authentication_required");

  const wrongIdentity = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_SECRET_NAME] },
    state,
    expectedClientIdentity,
    authenticatedIdentity: "other-gateway.hexshield.test",
  });
  assert.equal(wrongIdentity.statusCode, 403);

  const authenticated = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_SECRET_NAME] },
    state,
    expectedClientIdentity,
    authenticatedIdentity: expectedClientIdentity,
    secretProvider: async () => ({
      version_info: "gateway-a-sds-v1",
      resources: [{ type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret", value: Buffer.from("synthetic") }],
      type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
      nonce: "gateway-a-sds-v1:app.hexshield.test/gateway-server",
    }),
  });
  assert.equal(authenticated.statusCode, 200);
  assert.equal(state.secrets[SDS_SECRET_NAME].authenticated_requests, 1);
  assert.equal(state.secrets[SDS_SECRET_NAME].last_authenticated_identity, expectedClientIdentity);
});

test("CP3 SDS service tracks backend trust-bundle ACK and last-known-good state", async () => {
  const state = createSdsState();
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_TRUST_BUNDLE_SECRET_NAME] },
    state,
    secretProvider: async () => ({
      version_info: "gateway-a-trust-v1",
      resources: [{ type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret", value: Buffer.from("synthetic-trust") }],
      type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
      nonce: "gateway-a-trust-v1:hexshield.test/backend-trust-bundle",
    }),
  });
  assert.equal(first.statusCode, 200);
  assert.equal(first.body.version_info, "gateway-a-trust-v1");
  assert.equal(state.secrets[SDS_TRUST_BUNDLE_SECRET_NAME].last_served_version, "gateway-a-trust-v1");

  const ack = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_TRUST_BUNDLE_SECRET_NAME],
      version_info: first.body.version_info,
      response_nonce: first.body.nonce,
    },
    state,
    secretProvider: async () => first.body,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.secrets[SDS_TRUST_BUNDLE_SECRET_NAME].last_ack_version, "gateway-a-trust-v1");
});

test("CP3 SDS lifecycle supports restart recovery and trust-bundle rotation", async () => {
  const state = createSdsState();
  const node = { id: "gateway-a", cluster: "hexshield-gateway" };
  const first = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_TRUST_BUNDLE_SECRET_NAME] },
    state,
    secretProvider: async () => ({
      version_info: "gateway-a-trust-v1",
      resources: [{ type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret", value: Buffer.from("synthetic-trust") }],
      type_url: "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
      nonce: "gateway-a-trust-v1:hexshield.test/backend-trust-bundle",
    }),
  });
  assert.equal(first.statusCode, 200);
  const ack = await processSecretDiscoveryRequest({
    body: {
      node,
      resource_names: [SDS_TRUST_BUNDLE_SECRET_NAME],
      version_info: first.body.version_info,
      response_nonce: first.body.nonce,
    },
    state,
    secretProvider: async () => first.body,
    respondOnAck: false,
  });
  assert.equal(ack.statusCode, 200);

  const recovered = createSdsState({
    lastKnownGood: state.last_known_good,
    secretHistory: state.secret_history,
  });
  const lkg = await processSecretDiscoveryRequest({
    body: { node, resource_names: [SDS_TRUST_BUNDLE_SECRET_NAME] },
    state: recovered,
    secretProvider: async () => {
      throw new Error("synthetic trust source unavailable after restart");
    },
  });
  assert.equal(lkg.statusCode, 200);
  assert.equal(lkg.body.version_info, "gateway-a-trust-v1");
  assert.equal(recovered.secrets[SDS_TRUST_BUNDLE_SECRET_NAME].last_known_good_served, 1);

  const pushed = [];
  recovered.streams.add({ write: (response) => pushed.push(response) });
  const rotated = await rotateTrustBundleSecret({
    state: recovered,
    trustBundlePath: "/var/lib/hexshield/pki/trust/root_ca-v2.crt",
    validateFiles: false,
  });
  assert.equal(rotated.statusCode, 202);
  assert.equal(rotated.body.version, "gateway-a-trust-v2");
  assert.equal(pushed.at(-1).version_info, "gateway-a-trust-v2");
  assert.equal(recovered.secrets[SDS_TRUST_BUNDLE_SECRET_NAME].current_version, "gateway-a-trust-v2");
  assert.equal(recovered.secrets[SDS_TRUST_BUNDLE_SECRET_NAME].successful_rotations, 1);
  assert.doesNotMatch(pushed.at(-1).resources[0].value.toString("utf8"), /BEGIN CERTIFICATE/);
  assert.doesNotMatch(pushed.at(-1).resources[0].value.toString("utf8"), /BEGIN [A-Z ]*PRIVATE KEY/);
});

test("CP3 SDS rotation pushes valid versions and retains last-known-good on invalid pushes", async () => {
  const state = createSdsState();
  const pushed = [];
  state.streams.add({ write: (response) => pushed.push(response) });

  const rotated = await rotateSdsSecret({
    state,
    certPath: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server-v2.crt",
    keyPath: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server-v2.key",
    validateFiles: false,
  });
  assert.equal(rotated.statusCode, 202);
  assert.equal(rotated.body.version, "gateway-a-sds-v2");
  assert.equal(pushed.at(-1).version_info, "gateway-a-sds-v2");
  assert.equal(state.secrets[SDS_SECRET_NAME].last_known_good_version, null);
  const rotationAck = await processSecretDiscoveryRequest({
    body: {
      node: { id: "gateway-a" },
      resource_names: [SDS_SECRET_NAME],
      version_info: pushed.at(-1).version_info,
      response_nonce: pushed.at(-1).nonce,
    },
    state,
    respondOnAck: false,
  });
  assert.equal(rotationAck.statusCode, 200);
  assert.equal(state.secrets[SDS_SECRET_NAME].last_known_good_version, "gateway-a-sds-v2");
  assert.equal(state.secrets[SDS_SECRET_NAME].successful_rotations, 1);

  const invalid = await pushInvalidSdsSecret({ state });
  assert.equal(invalid.statusCode, 202);
  assert.equal(invalid.body.version, "gateway-a-sds-bad-v1");
  assert.equal(pushed.at(-1).version_info, "gateway-a-sds-bad-v1");
  const invalidNack = await processSecretDiscoveryRequest({
    body: {
      node: { id: "gateway-a" },
      resource_names: [SDS_SECRET_NAME],
      version_info: "gateway-a-sds-v2",
      response_nonce: pushed.at(-1).nonce,
      error_detail: { code: 13, message: "synthetic invalid secret" },
    },
    state,
    respondOnAck: false,
  });
  assert.equal(invalidNack.statusCode, 200);
  assert.equal(state.secrets[SDS_SECRET_NAME].last_nack_version, "gateway-a-sds-bad-v1");
  assert.equal(state.secrets[SDS_SECRET_NAME].last_nack_rejected_version, "gateway-a-sds-bad-v1");
  assert.equal(state.secrets[SDS_SECRET_NAME].last_known_good_version, "gateway-a-sds-v2");
  assert.equal(state.secrets[SDS_SECRET_NAME].invalid_rotation_pushes, 1);
});

test("CP3 outage smoke stops only xDS and SDS control-plane services", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(outageSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp3:outage-smoke"], "node scripts/cp3/outage-smoke.mjs");
  assert.match(script, /"stop",\s*\n\s*"hexshield-xds",\s*\n\s*"hexshield-sds"/);
  assert.match(script, /serial_retained_during_outage/);
  assert.match(script, /xds_unavailable/);
  assert.match(script, /sds_unavailable/);
  assert.match(script, /access_policy_authorized_after/);
  assert.doesNotMatch(script, /"stop",\s*\n\s*"envoy-gateway-a"/);
  assert.doesNotMatch(script, /"stop",\s*\n\s*"hexshield-test-backend"/);
});

test("CP3 xDS smoke verifies HTTPS mTLS state and unauthenticated discovery rejection", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(xdsSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp3:xds-smoke"], "node scripts/cp3/xds-smoke.mjs");
  assert.match(script, /loadControlTls/);
  assert.match(script, /xds\.hexshield\.test/);
  assert.match(script, /https-mtls/);
  assert.match(script, /unauthenticated_discovery_status/);
  assert.match(script, /tls_client_authentication_required/);
  assert.match(script, /last_authenticated_identity === "gateway-a\.hexshield\.test"/);
});

test("CP3 HTTP/2 authority smoke verifies exact :authority isolation", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(h2AuthoritySmokePath, "utf8");

  assert.equal(packageJson.scripts["cp3:h2-authority-smoke"], "node scripts/cp3/h2-authority-smoke.mjs");
  assert.match(script, /node:http2/);
  assert.match(script, /":authority"/);
  assert.match(script, /ALPNProtocols:\s*\["h2"\]/);
  assert.match(script, /HEXSHIELD_CP3_ROOT_CA is required/);
  assert.match(script, /accepted\.negotiated_protocol === "h2"/);
  assert.match(script, /wrong_authority_status/);
  assert.match(script, /raw_ip_authority_status/);
  assert.match(script, /suffix_authority_status/);
  assert.match(script, /backend_mtls_authorized/);
  assert.match(script, /access_policy_authorized/);
  assert.match(script, /identity_headers_sanitized/);
  assert.doesNotMatch(script, /Authorization/);
});

test("CP3 manual DNS smoke verifies public API and dashboard states", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(manualDnsSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp3:manual-dns-smoke"], "node scripts/cp3/manual-dns-smoke.mjs");
  assert.match(script, /\/api\/v1\/applications/);
  assert.match(script, /\/dns\/manual-request/);
  assert.match(script, /\/dns\/manual-observations/);
  assert.match(script, /MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION/);
  assert.match(script, /DNS_MANUAL_ACTION_REQUIRED/);
  assert.match(script, /DNS_OBSERVED/);
  assert.match(script, /backend_target_observed/);
  assert.match(script, /gateway-a\.hexshield\.test/);
  assert.match(script, /backend\.hexshield\.test/);
  assert.match(script, /DNS action required/);
  assert.match(script, /DNS verified/);
});

test("CP3 dashboard accessibility smoke verifies fixture dashboard semantics", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(dashboardAccessibilitySmokePath, "utf8");
  const { stdout } = await execFileAsync("node", [fileURLToPath(dashboardAccessibilitySmokePath)], {
    env: {
      ...process.env,
      HEXSHIELD_DASHBOARD_FIXTURE: "true",
    },
    timeout: 10000,
  });
  const result = JSON.parse(stdout);

  assert.equal(packageJson.scripts["cp3:dashboard-accessibility-smoke"], "node scripts/cp3/dashboard-accessibility-smoke.mjs");
  assert.equal(result.ok, true);
  assert.equal(result.mode, "TEST_FIXTURE_ONLY");
  assert.equal(result.contains_fixture_evidence, true);
  assert.equal(result.qa_full_claimed, false);
  assert.equal(result.checks.primary_nav_label, true);
  assert.equal(result.checks.required_navigation, true);
  assert.equal(result.checks.manual_dns_labels, true);
  assert.equal(result.checks.manual_dns_disclosure, true);
  assert.equal(result.checks.technical_detail_labels, true);
  assert.equal(result.checks.no_duplicate_ids, true);
  assert.match(script, /:focus-visible/);
  assert.match(script, /@media \(max-width: 760px\)/);
  assert.match(script, /TEST_FIXTURE_ONLY/);
});

test("CP3 dashboard workflow smoke verifies fixture failure and recovery states", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(dashboardWorkflowSmokePath, "utf8");
  const { stdout } = await execFileAsync("node", [fileURLToPath(dashboardWorkflowSmokePath)], {
    env: {
      ...process.env,
      HEXSHIELD_DASHBOARD_FIXTURE: "true",
    },
    timeout: 10000,
  });
  const result = JSON.parse(stdout);

  assert.equal(packageJson.scripts["cp3:dashboard-workflow-smoke"], "node scripts/cp3/dashboard-workflow-smoke.mjs");
  assert.equal(result.ok, true);
  assert.equal(result.mode, "TEST_FIXTURE_ONLY");
  assert.equal(result.contains_fixture_evidence, true);
  assert.equal(result.contains_live_hexdns_evidence, false);
  assert.equal(result.qa_full_claimed, false);
  assert.equal(result.checks.onboarding_section, true);
  assert.equal(result.checks.wizard_steps, true);
  assert.equal(result.checks.workflow_states, true);
  assert.equal(result.checks.fixture_failure_coverage, true);
  assert.equal(result.checks.no_secret_markers, true);
  assert.equal(result.checks.no_automated_hexdns_claim, true);
  assert.match(script, /Application details/);
  assert.match(script, /Gateway NACK/);
  assert.match(script, /Backend identity failure/);
  assert.match(script, /OPA failure/);
  assert.match(script, /Session expiry/);
  assert.match(script, /Device revocation/);
  assert.match(script, /TEST_FIXTURE_ONLY/);
});

test("CP3 backend identity runtime smoke rotates expected backend SAN and recovers", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(backendIdentityRuntimeSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp3:backend-identity-runtime-smoke"], "node scripts/cp3/backend-identity-runtime-smoke.mjs");
  assert.match(script, /HEXSHIELD_CP3_ROOT_CA is required/);
  assert.match(script, /wrong-backend\.hexshield\.test/);
  assert.match(script, /\/backend-identity/);
  assert.match(script, /waitForClusterVersion/);
  assert.match(script, /last_served_version === version/);
  assert.match(script, /backend_identity_policy:\s*"DNS_SAN"/);
  assert.match(script, /rejected\.statusCode === 503/);
  assert.match(script, /wrong_rotation_served/);
  assert.match(script, /backend_mtls_authorized_after/);
  assert.match(script, /access_policy_authorized_after/);
  assert.doesNotMatch(script, /Authorization|Bearer|PRIVATE KEY/);
});

test("CP3 backend certificate runtime smoke swaps expired and untrusted certs and restores", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(backendCertificateRuntimeSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp3:backend-certificate-runtime-smoke"], "node scripts/cp3/backend-certificate-runtime-smoke.mjs");
  assert.match(script, /HEXSHIELD_CP3_ROOT_CA is required/);
  assert.match(script, /expired-backend-server\.crt/);
  assert.match(script, /untrusted-backend-server\.crt/);
  assert.match(script, /notBefore:\s*"20200101000000Z"/);
  assert.match(script, /notAfter:\s*"20200102000000Z"/);
  assert.match(script, /expired\.statusCode === 503/);
  assert.match(script, /untrusted\.statusCode === 503/);
  assert.match(script, /restoreOriginalBackendCert/);
  assert.match(script, /backend_mtls_authorized_after_restore/);
  assert.match(script, /access_policy_authorized_after_restore/);
  assert.doesNotMatch(script, /Authorization|Bearer|PRIVATE KEY/);
});

test("CP3 Envoy embedded NUL DNS SAN smoke rejects truncated-name backend identity", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(envoyEmbeddedNulSanSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp3:envoy-embedded-nul-san-smoke"], "node scripts/cp3/envoy-embedded-nul-san-smoke.mjs");
  assert.match(script, /HEXSHIELD_CP3_ROOT_CA is required/);
  assert.match(script, /backend\.hexshield\.test\\\\0\.attacker\.test/);
  assert.match(script, /subjectAltName=DER/);
  assert.match(script, /craftedSanDerHex/);
  assert.match(script, /certificateContainsCraftedSanDer/);
  assert.match(script, /embedded_nul_san_rejected/);
  assert.match(script, /rejected\.statusCode === 503/);
  assert.match(script, /restoreOriginalBackendMaterial/);
  assert.match(script, /backend_identity_policy:\s*"DNS_SAN"/);
  assert.match(script, /backend_mtls_authorized_after_restore/);
  assert.match(script, /access_policy_authorized_after_restore/);
  assert.doesNotMatch(script, /Authorization|Bearer|PRIVATE KEY/);
});

test("CP3 backend SPIFFE runtime smoke accepts exact URI SAN and rejects wrong URI", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(backendSpiffeRuntimeSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp3:backend-spiffe-runtime-smoke"], "node scripts/cp3/backend-spiffe-runtime-smoke.mjs");
  assert.match(script, /HEXSHIELD_CP3_ROOT_CA is required/);
  assert.match(script, /SPIFFE_URI_SAN/);
  assert.match(script, /spiffe:\/\/hexshield\.test\/ns\/default\/sa\/backend/);
  assert.match(script, /spiffe:\/\/hexshield\.test\/ns\/default\/sa\/other-backend/);
  assert.match(script, /wrong_spiffe_status/);
  assert.match(script, /rejected\.statusCode === 503/);
  assert.match(script, /restoreOriginalBackendMaterial/);
  assert.match(script, /spiffe_access_policy_authorized/);
  assert.match(script, /backend_mtls_authorized_after_restore/);
  assert.match(script, /access_policy_authorized_after_restore/);
  assert.doesNotMatch(script, /Authorization|Bearer|PRIVATE KEY/);
});

test("CP3 independent probe records certificate and xDS/SDS version evidence", async () => {
  const compose = await readFile(composePath, "utf8");
  const probe = await readFile(probeServerPath, "utf8");
  const smoke = await readFile(probeSmokePath, "utf8");
  const probeBlock = compose.match(/\n  hexshield-probe:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.match(probeBlock, /HEXSHIELD_PROBE_XDS_STATE_URL:\s*https:\/\/hexshield-xds:8083\/state/);
  assert.match(probeBlock, /HEXSHIELD_PROBE_XDS_SERVERNAME:\s*xds\.hexshield\.test/);
  assert.match(probeBlock, /HEXSHIELD_PROBE_SDS_STATE_URL:\s*https:\/\/hexshield-sds:8087\/state/);
  assert.match(probeBlock, /HEXSHIELD_PROBE_CONTROL_CERT:/);
  assert.match(probeBlock, /HEXSHIELD_PROBE_CONTROL_KEY:/);
  assert.match(probeBlock, /HEXSHIELD_PROBE_AUTH_SECRET_REF:\s*file:/);
  assert.match(probeBlock, /hexshield-xds:\s*\n\s*condition: service_healthy/);
  assert.match(probeBlock, /hexshield-sds:\s*\n\s*condition: service_healthy/);
  assert.match(probe, /certificate_chain_ok/);
  assert.match(probe, /certificate_san_ok/);
  assert.match(probe, /certificate_not_expired/);
  assert.match(probe, /xds_generation_ok/);
  assert.match(probe, /sds_secret_version_ok/);
  assert.match(probe, /gateway_certificate/);
  assert.match(probe, /const tlsSocket = response\.socket/);
  assert.match(probe, /maxCachedSessions:\s*0/);
  assert.doesNotMatch(probe, /response\.socket\.getPeerCertificate/);
  assert.match(probe, /fingerprint256/);
  assert.match(probe, /subject_alt_name/);
  assert.match(probe, /summarizeXdsState/);
  assert.match(probe, /summarizeSdsState/);
  assert.match(probe, /access_policy_authorized/);
  assert.match(smoke, /gateway_certificate/);
  assert.match(smoke, /xds_version/);
  assert.match(smoke, /sds_gateway_secret_version/);
}
);

test("CP3 QA public-interface harness aggregates runtime smokes without claiming QA_FULL", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(qaPublicInterfaceSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp3:qa-public-interface-smoke"], "node scripts/cp3/qa-public-interface-smoke.mjs");
  assert.match(script, /CP3 public-interface QA handoff smoke/);
  assert.match(script, /qa_status:\s*"QA_PENDING"/);
  assert.match(script, /qa_full_claimed:\s*false/);
  assert.match(script, /independent_qa_required:\s*true/);
  assert.match(script, /scripts\/cp3\/compose-smoke\.mjs/);
  assert.match(script, /scripts\/cp3\/h2-authority-smoke\.mjs/);
  assert.match(script, /HTTP\/2/);
  assert.match(script, /requiresRootCa:\s*true/);
  assert.match(script, /xDS HTTPS discovery endpoint/);
  assert.match(script, /scripts\/cp3\/sds-rotation-smoke\.mjs/);
  assert.match(script, /scripts\/cp3\/backend-identity-runtime-smoke\.mjs/);
  assert.match(script, /scripts\/cp3\/backend-certificate-runtime-smoke\.mjs/);
  assert.match(script, /scripts\/cp3\/envoy-embedded-nul-san-smoke\.mjs/);
  assert.match(script, /scripts\/cp3\/backend-spiffe-runtime-smoke\.mjs/);
  assert.match(await readFile(new URL("../scripts/cp3/sds-smoke.mjs", import.meta.url), "utf8"), /trust_bundle_last_ack_version/);
  assert.match(await readFile(new URL("../scripts/cp3/sds-smoke.mjs", import.meta.url), "utf8"), /expected_client_identity/);
  assert.match(await readFile(new URL("../scripts/cp3/sds-smoke.mjs", import.meta.url), "utf8"), /last_authenticated_identity/);
  assert.match(script, /scripts\/cp3\/manual-dns-smoke\.mjs/);
  assert.match(script, /scripts\/cp3\/probe-smoke\.mjs/);
  assert.match(script, /scripts\/cp3\/dashboard-accessibility-smoke\.mjs/);
  assert.match(script, /scripts\/cp3\/dashboard-workflow-smoke\.mjs/);
  assert.match(script, /scripts\/cp3\/outage-smoke\.mjs/);
  assert.ok(script.indexOf("scripts/cp3/compose-smoke.mjs") < script.indexOf("scripts/cp3/h2-authority-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/h2-authority-smoke.mjs") < script.indexOf("scripts/cp3/outage-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/sds-smoke.mjs") < script.indexOf("scripts/cp3/backend-identity-runtime-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/sds-rotation-smoke.mjs") < script.indexOf("scripts/cp3/backend-identity-runtime-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/backend-identity-runtime-smoke.mjs") < script.indexOf("scripts/cp3/backend-certificate-runtime-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/backend-certificate-runtime-smoke.mjs") < script.indexOf("scripts/cp3/outage-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/backend-certificate-runtime-smoke.mjs") < script.indexOf("scripts/cp3/envoy-embedded-nul-san-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/envoy-embedded-nul-san-smoke.mjs") < script.indexOf("scripts/cp3/backend-spiffe-runtime-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/envoy-embedded-nul-san-smoke.mjs") < script.indexOf("scripts/cp3/outage-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/backend-certificate-runtime-smoke.mjs") < script.indexOf("scripts/cp3/backend-spiffe-runtime-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/backend-spiffe-runtime-smoke.mjs") < script.indexOf("scripts/cp3/outage-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/manual-dns-smoke.mjs") < script.indexOf("scripts/cp3/probe-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/probe-smoke.mjs") < script.indexOf("scripts/cp3/dashboard-accessibility-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/dashboard-accessibility-smoke.mjs") < script.indexOf("scripts/cp3/outage-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/dashboard-accessibility-smoke.mjs") < script.indexOf("scripts/cp3/dashboard-workflow-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/dashboard-workflow-smoke.mjs") < script.indexOf("scripts/cp3/outage-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/probe-smoke.mjs") < script.indexOf("scripts/cp3/outage-smoke.mjs"));
  assert.ok(script.indexOf("scripts/cp3/sds-rotation-smoke.mjs") < script.indexOf("scripts/cp3/outage-smoke.mjs"));
  assert.match(script, /redactObject/);
  assert.match(script, /HEXSHIELD_CP3_ROOT_CA/);
});

async function createLocalLabCertificate({ subjectAltName }) {
  const dir = await mkdtemp(join(tmpdir(), "hexshield-cp3d-san-"));
  const keyPath = join(dir, "backend.key");
  const certPath = join(dir, "backend.crt");
  try {
    await execFileAsync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-subj",
      "/CN=hexshield-backend-lab",
      "-days",
      "2",
      "-addext",
      `subjectAltName=${subjectAltName}`,
      "-keyout",
      keyPath,
      "-out",
      certPath,
    ], { timeout: 10000 });
    return {
      certificatePem: await readFile(certPath, "utf8"),
      cleanup: () => rm(dir, { recursive: true, force: true }),
    };
  } catch (error) {
    await rm(dir, { recursive: true, force: true });
    throw error;
  }
}

function runtimeArtifactManifest(body) {
  const fullBody = {
    ...body,
    selection_pointer_authoritative: true,
    compatibility_artifacts_authoritative: false,
  };
  return {
    ...fullBody,
    manifest_digest: sha256Hex(JSON.stringify(fullBody, Object.keys(fullBody).sort())),
  };
}

function runtimeManifestPaths(root, {
  identity = "app.hexshield.test",
  artifactName = "gateway-server",
  generationId = `${artifactName}-generation-one`,
} = {}) {
  const liveDir = join(root, "live", identity);
  const generationDir = join(liveDir, ".generations", generationId);
  return {
    generationId,
    liveDir,
    generationDir,
    manifestPath: join(liveDir, `${artifactName}.current.json`),
    certificatePath: join(generationDir, `${artifactName}.crt`),
    keyPath: join(generationDir, `${artifactName}.key`),
  };
}

function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}
