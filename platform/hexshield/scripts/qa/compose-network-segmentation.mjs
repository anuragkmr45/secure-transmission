#!/usr/bin/env node
import { spawnSync } from "node:child_process";

const composeFile = "deploy/compose/docker-compose.yml";
const expectedNetworksByService = {
  "hexshield-db": ["hexshield-data"],
  "hexshield-api": ["hexshield-control", "hexshield-data"],
  "hexshield-api-secondary": ["hexshield-control", "hexshield-data"],
  "hexshield-step-ca": ["hexshield-pki"],
  "hexshield-hexdns-fixture": ["hexshield-pki"],
  "hexshield-worker": ["hexshield-data", "hexshield-pki"],
  "hexshield-worker-secondary": ["hexshield-data", "hexshield-pki"],
  "hexshield-pki-init": ["hexshield-pki"],
  "hexshield-test-backend": ["hexshield-backend"],
  "hexshield-xds": ["hexshield-control", "hexshield-data"],
  "hexshield-sds": ["hexshield-control", "hexshield-data"],
  "envoy-gateway-a": ["hexshield-backend", "hexshield-control", "hexshield-ingress"],
  "hexshield-probe": ["hexshield-control", "hexshield-ingress"],
  "hexshield-prometheus": ["hexshield-control", "hexshield-observability"],
  "hexshield-alertmanager": ["hexshield-observability"],
  "hexshield-alert-webhook": ["hexshield-observability"],
  "hexshield-grafana": ["hexshield-observability"],
  "hexshield-otel-collector": ["hexshield-control", "hexshield-observability"],
};

const expectedNetworks = {
  "hexshield-control": null,
  "hexshield-data": null,
  "hexshield-pki": "172.31.2.0/24",
  "hexshield-ingress": null,
  "hexshield-backend": "172.31.1.0/24",
  "hexshield-observability": null,
};

const requiredSharedNetworks = [
  ["hexshield-api", "hexshield-db", "hexshield-data"],
  ["hexshield-worker", "hexshield-db", "hexshield-data"],
  ["hexshield-worker", "hexshield-step-ca", "hexshield-pki"],
  ["hexshield-worker", "hexshield-hexdns-fixture", "hexshield-pki"],
  ["envoy-gateway-a", "hexshield-test-backend", "hexshield-backend"],
  ["envoy-gateway-a", "hexshield-xds", "hexshield-control"],
  ["envoy-gateway-a", "hexshield-sds", "hexshield-control"],
  ["hexshield-probe", "envoy-gateway-a", "hexshield-ingress"],
  ["hexshield-probe", "hexshield-api", "hexshield-control"],
  ["hexshield-prometheus", "hexshield-api", "hexshield-control"],
  ["hexshield-grafana", "hexshield-prometheus", "hexshield-observability"],
  ["hexshield-alertmanager", "hexshield-alert-webhook", "hexshield-observability"],
  ["hexshield-otel-collector", "hexshield-api", "hexshield-control"],
];

const forbiddenSharedNetworks = [
  ["hexshield-api", "hexshield-test-backend"],
  ["hexshield-probe", "hexshield-test-backend"],
  ["hexshield-xds", "hexshield-test-backend"],
  ["hexshield-sds", "hexshield-test-backend"],
  ["hexshield-prometheus", "hexshield-test-backend"],
  ["hexshield-grafana", "hexshield-test-backend"],
  ["hexshield-alertmanager", "hexshield-test-backend"],
  ["hexshield-alert-webhook", "hexshield-test-backend"],
  ["hexshield-otel-collector", "hexshield-test-backend"],
  ["hexshield-test-backend", "hexshield-db"],
  ["hexshield-test-backend", "hexshield-step-ca"],
  ["hexshield-test-backend", "hexshield-hexdns-fixture"],
  ["hexshield-probe", "hexshield-db"],
  ["hexshield-grafana", "hexshield-db"],
  ["hexshield-alertmanager", "hexshield-db"],
  ["hexshield-alert-webhook", "hexshield-db"],
  ["hexshield-grafana", "hexshield-api"],
  ["hexshield-alertmanager", "hexshield-api"],
  ["hexshield-alert-webhook", "hexshield-api"],
];

const rendered = spawnSync("docker", ["compose", "-f", composeFile, "--profile", "*", "config", "--format", "json"], {
  encoding: "utf8",
  env: {
    ...process.env,
    HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "compose-network-segmentation-placeholder",
  },
  maxBuffer: 10 * 1024 * 1024,
});

if (rendered.status !== 0) {
  result({
    ok: false,
    classification: "COMPOSE_NETWORK_SEGMENTATION_BLOCKED",
    issues: [{
      check: "compose_render",
      message: "Docker Compose configuration unavailable",
    }],
    exitCode: 2,
  });
}

const compose = JSON.parse(rendered.stdout);
const issues = [];
const services = compose.services ?? {};

for (const [network, subnet] of Object.entries(expectedNetworks)) {
  const actual = compose.networks?.[network];
  if (!actual) {
    issues.push({ check: "network_exists", network, message: "required network missing" });
    continue;
  }
  if (subnet) {
    const actualSubnets = (actual.ipam?.config ?? []).map((entry) => entry.subnet).filter(Boolean);
    if (!actualSubnets.includes(subnet)) {
      issues.push({ check: "network_subnet", network, expected: subnet, actual: actualSubnets });
    }
  }
}

for (const [service, expected] of Object.entries(expectedNetworksByService)) {
  const actual = sortedNetworkNames(services[service]);
  const sortedExpected = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(sortedExpected)) {
    issues.push({ check: "service_networks", service, expected: sortedExpected, actual });
  }
}

assertStaticIp(services, "hexshield-hexdns-fixture", "hexshield-pki", "172.31.2.53", issues);
assertStaticIp(services, "hexshield-test-backend", "hexshield-backend", "172.31.1.82", issues);

for (const [source, target, network] of requiredSharedNetworks) {
  const shared = sharedNetworks(services, source, target);
  if (!shared.includes(network)) {
    issues.push({ check: "required_path", source, target, expected_shared_network: network, actual_shared_networks: shared });
  }
}

for (const [source, target] of forbiddenSharedNetworks) {
  const shared = sharedNetworks(services, source, target);
  if (shared.length > 0) {
    issues.push({ check: "forbidden_path", source, target, actual_shared_networks: shared });
  }
}

const backendMembers = membersForNetwork(services, "hexshield-backend");
if (JSON.stringify(backendMembers) !== JSON.stringify(["envoy-gateway-a", "hexshield-test-backend"])) {
  issues.push({
    check: "backend_network_members",
    expected: ["envoy-gateway-a", "hexshield-test-backend"],
    actual: backendMembers,
  });
}

result({
  ok: issues.length === 0,
  classification: issues.length === 0 ? "COMPOSE_NETWORK_SEGMENTATION_PASSED" : "COMPOSE_NETWORK_SEGMENTATION_FAILED",
  issues,
  exitCode: issues.length === 0 ? 0 : 1,
});

function sortedNetworkNames(service) {
  if (!service?.networks) {
    return [];
  }
  if (Array.isArray(service.networks)) {
    return [...service.networks].sort();
  }
  return Object.keys(service.networks).sort();
}

function assertStaticIp(services, serviceName, networkName, expectedAddress, issues) {
  const network = services[serviceName]?.networks?.[networkName];
  if (network?.ipv4_address !== expectedAddress) {
    issues.push({
      check: "static_ip",
      service: serviceName,
      network: networkName,
      expected: expectedAddress,
      actual: network?.ipv4_address ?? null,
    });
  }
}

function sharedNetworks(services, left, right) {
  const leftNetworks = new Set(sortedNetworkNames(services[left]));
  return sortedNetworkNames(services[right]).filter((network) => leftNetworks.has(network));
}

function membersForNetwork(services, networkName) {
  return Object.keys(services)
    .filter((service) => sortedNetworkNames(services[service]).includes(networkName))
    .sort();
}

function result({ ok, classification, issues, exitCode }) {
  process.stdout.write(`${JSON.stringify({
    schema_version: 1,
    ok,
    classification,
    compose_file: composeFile,
    expected_networks: expectedNetworks,
    service_networks: expectedNetworksByService,
    required_shared_networks: requiredSharedNetworks,
    forbidden_shared_networks: forbiddenSharedNetworks,
    backend_network_members: ["envoy-gateway-a", "hexshield-test-backend"],
    issues,
    safety: {
      started_docker_services: false,
      contacted_external_services: false,
      contains_runtime_envoy_evidence: false,
      contains_human_qa_signoff: false,
      production_gate_eligible: false,
    },
  }, null, 2)}\n`);
  process.exit(exitCode);
}
