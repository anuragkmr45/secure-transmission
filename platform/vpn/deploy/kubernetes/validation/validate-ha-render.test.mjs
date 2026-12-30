import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('./validate-ha-render.ps1', import.meta.url), 'utf8');
const chartHelpers = await readFile(
  new URL('../charts/secure-transmission/templates/_helpers.tpl', import.meta.url),
  'utf8',
);
const valuesSchema = await readFile(
  new URL('../charts/secure-transmission/values.schema.json', import.meta.url),
  'utf8',
);
const parsedValuesSchema = JSON.parse(valuesSchema);
const webDeployment = await readFile(
  new URL('../charts/secure-transmission/templates/web-deployment.yaml', import.meta.url),
  'utf8',
);
const webService = await readFile(
  new URL('../charts/secure-transmission/templates/web-service.yaml', import.meta.url),
  'utf8',
);
const networkPolicies = await readFile(
  new URL('../charts/secure-transmission/templates/networkpolicies.yaml', import.meta.url),
  'utf8',
);

test('HA render verifier checks control-plane replicas and disruption budgets', () => {
  assert.match(source, /secure-transmission-api/);
  assert.match(source, /replicas:\\s\+3/);
  assert.match(source, /minAvailable:\\s\+2/);
  assert.match(source, /secure-transmission-web/);
  assert.match(source, /replicas:\\s\+2/);
  assert.match(source, /minAvailable:\\s\+1/);
  assert.match(source, /topologySpreadConstraints/);
  assert.match(source, /podAntiAffinity/);
});

test('HA render verifier checks gateway and firewall DaemonSet coupling', () => {
  assert.match(source, /secure-transmission-firewall/);
  assert.match(source, /secure-transmission-gateway/);
  assert.match(source, /wait-for-default-drop/);
  assert.match(source, /default-drop\\.ready/);
  assert.match(source, /gateway-ready/);
  assert.match(source, /NET_ADMIN/);
  assert.match(source, /NET_RAW/);
  assert.match(source, /Assert-NoMatch \$gateway '.*\/dev\/net\/tun/u);
});

test('HA render verifier checks four gateway identities and per-node advertisement', () => {
  assert.match(source, /gateway-a,gateway-b,gateway-c,gateway-d/);
  assert.match(source, /gateway-a=10\\.250\\.0\\.0\/24/);
  assert.match(source, /gateway-a=ikev2:\/\/10\\.20\\.50\\.11/);
  assert.match(source, /TUNNEL_GATEWAY_PROTECTED_NETWORKS/);
  assert.match(source, /gateway-a=10\\.80\\.0\\.0\/24/);
  assert.match(source, /TUNNEL_GATEWAY_PROTECTED_DNS_SERVERS/);
  assert.match(source, /gateway-a=10\\.80\\.0\\.53/);
  assert.match(chartHelpers, /gatewayProtectedNetworkBindings/);
  assert.match(chartHelpers, /gatewayProtectedDnsBindings/);
  assert.match(valuesSchema, /"gatewayProtectedNetworks"/);
  assert.match(valuesSchema, /"gatewayProtectedDnsServers"/);
  assert.match(source, /TUNNEL_GATEWAY_MAXIMUM_SESSIONS/);
  assert.match(source, /SECURE_TRANSMISSION_GATEWAY_RUNTIME_MAXIMUM_SESSIONS/);
  assert.match(source, /SECURE_TRANSMISSION_GATEWAY_MAX_CONCURRENT_AUTHORIZATIONS/);
  assert.match(source, /sessions_per_gateway_node/);
  assert.match(source, /max_concurrent_authorizations_per_gateway/);
  assert.match(source, /n_plus_one_surviving_capacity/);
  assert.match(source, /externalTrafficPolicy:\\s\+Local/);
  assert.match(source, /nodePort:\\s\+30500/);
  assert.match(source, /nodePort:\\s\+31450/);
  assert.match(source, /per-node advertisement contract/);
  assert.match(source, /300 sessions after one node loss/);
});

test('chart renders a distinct broker mTLS listener and NodePort', () => {
  assert.match(source, /secure-transmission-broker/);
  assert.match(source, /TUNNEL_BROKER_LISTEN_PORT/);
  assert.match(source, /broker_node_port = 32444/);
  assert.match(source, /broker_container_port = 8447/);
  assert.match(webDeployment, /name: TUNNEL_BROKER_LISTEN_PORT/);
  assert.match(webDeployment, /name: TUNNEL_BROKER_PUBLIC_PORT/);
  assert.match(webDeployment, /name: broker-https/);
  assert.match(webService, /name: secure-transmission-broker/);
  assert.match(webService, /targetPort: broker-https/);
  assert.match(webService, /\.Values\.tunnelBroker\.ingress\.nodePort/);
  assert.match(networkPolicies, /port: \{\{ \.Values\.tunnelBroker\.listenPort \}\}/);
  assert.match(valuesSchema, /"listenPort"/);
  assert.match(valuesSchema, /"publicPort"/);
  assert.match(valuesSchema, /"brokerIngress"/);
});

test('chart renders a third source-preserving enrolled-device access edge', () => {
  assert.match(source, /secure-transmission-access/);
  assert.match(source, /access_node_port = 32445/);
  assert.match(source, /access_container_port = 8443/);
  assert.match(webDeployment, /name: access-https/);
  assert.match(webService, /name: secure-transmission-access/);
  assert.match(webService, /targetPort: access-https/);
  assert.match(webService, /\.Values\.accessIngress\.nodePort/);
  assert.match(networkPolicies, /port: 8443/);
  assert.match(valuesSchema, /"accessIngress"/);
});

test('chart types and requires per-gateway protected network and DNS relay maps', () => {
  const broker = parsedValuesSchema.$defs.tunnelBroker;
  assert.ok(broker.required.includes('gatewayProtectedNetworks'));
  assert.ok(broker.required.includes('gatewayProtectedDnsServers'));
  assert.equal(broker.properties.gatewayProtectedNetworks.type, 'object');
  assert.equal(broker.properties.gatewayProtectedNetworks.minProperties, 1);
  assert.equal(broker.properties.gatewayProtectedDnsServers.type, 'object');
  assert.equal(broker.properties.gatewayProtectedDnsServers.minProperties, 1);
  assert.match(
    broker.properties.gatewayProtectedNetworks.additionalProperties.pattern,
    /\/\(\?:1\[6-9\]\|2\[0-9\]\|30\)\$/u,
  );
  assert.match(
    broker.properties.gatewayProtectedDnsServers.additionalProperties.pattern,
    /\[0-9\]\{1,3\}\$/u,
  );
  assert.match(chartHelpers, /gatewayIds and gatewayProtectedNetworks must have the same gateway keys/u);
  assert.match(chartHelpers, /gatewayIds and gatewayProtectedDnsServers must have the same gateway keys/u);
});

test('chart PROXY-v2 path is opt-in and trusts only the ingress load balancers', () => {
  assert.match(source, /EDGE_PROXY_PROTOCOL_ENABLED/);
  assert.match(source, /EDGE_PROXY_PROTOCOL_TRUSTED_CIDRS/);
  assert.match(source, /edge_proxy_protocol = 'v2'/);
  assert.match(webDeployment, /\.Values\.edgeProxyProtocol\.enabled/);
  assert.match(webDeployment, /join "," \.Values\.networkPolicy\.ingressAllowedCidrs/);
  assert.match(valuesSchema, /"edgeProxyProtocol"/);
  assert.match(valuesSchema, /"version": \{"const": "v2"\}/);
  assert.match(chartHelpers, /edgeProxyProtocol cannot trust all IPv4 sources/);
});

test('chart fails closed below the 300-session N+1 gateway capacity target', () => {
  assert.match(chartHelpers, /minimumGatewayNodes/);
  assert.match(chartHelpers, /sessionsPerGatewayNode/);
  assert.match(chartHelpers, /maxConcurrentAuthorizationsPerGateway/);
  assert.match(chartHelpers, /acceptanceConcurrentSessions/);
  assert.match(
    chartHelpers,
    /mul \(sub \(int \.Values\.capacity\.minimumGatewayNodes\) 1\) \(int \.Values\.capacity\.sessionsPerGatewayNode\)/,
  );
  assert.match(
    chartHelpers,
    /capacity is below the 300-session N\+1 acceptance target after one gateway-node loss/,
  );
  assert.match(valuesSchema, /"acceptanceConcurrentSessions": \{"type": "integer", "minimum": 300\}/);
  assert.match(valuesSchema, /"minimumGatewayNodes": \{"type": "integer", "minimum": 4\}/);
  assert.match(valuesSchema, /"sessionsPerGatewayNode": \{"type": "integer", "minimum": 100\}/);
  assert.match(valuesSchema, /"maxConcurrentAuthorizationsPerGateway": \{"type": "integer", "minimum": 1\}/);
  assert.match(valuesSchema, /"requireNPlusOne": \{"const": true\}/);
  assert.match(
    chartHelpers,
    /capacity\.maxConcurrentAuthorizationsPerGateway must not exceed capacity\.sessionsPerGatewayNode/,
  );
});

test('HA render verifier can use a cached networkless Docker Helm image', () => {
  assert.match(source, /\[switch\]\$UseDockerHelm/);
  assert.match(source, /alpine\/helm:4\.2\.3/);
  assert.match(source, /--network=none/);
  assert.match(source, /\/work:ro/);
});
