import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const read = (path) => readFile(new URL(`../../${path}`, import.meta.url), 'utf8');

test('integrated Compose uses an isolated VIP proxy and same-netns sidecars', async () => {
  const compose = await read('compose.demo-access.yaml');
  assert.match(compose, /migrate:\s+[\s\S]*?NODE_ENV: development[\s\S]*?api-a:/u);
  assert.match(compose, /demo-protected:[\s\S]*internal: true/u);
  assert.match(compose, /demo-tunnel-proxy:[\s\S]*LISTEN_HOST: 10\.80\.0\.10[\s\S]*BACKEND_HOST: 10\.81\.0\.10/u);
  assert.match(compose, /IDLE_TIMEOUT_MS: "120000"[\s\S]*MAX_CONNECTIONS: "128"/u);
  assert.match(compose, /strongswan-gateway:[\s\S]*interface_name: stedge0[\s\S]*interface_name: stapp0/u);
  assert.match(compose, /gateway-agent:[\s\S]*network_mode: service:strongswan-gateway/u);
  assert.match(compose, /firewall-reconciler:[\s\S]*network_mode: service:strongswan-gateway/u);
  assert.match(compose, /target: 9445[\s\S]*published: 9445/u);
  assert.doesNotMatch(compose, /demo-tunnel-proxy:[\s\S]*published:\s*9443/u);
});

test('strongSwan advertises only the protected VIP network through XFRM 42', async () => {
  const [swanctl, dns, entrypoint] = await Promise.all([
    read('deploy/local-strongswan/swanctl.conf'),
    read('deploy/local-strongswan/dnsmasq.conf'),
    read('deploy/local-strongswan/entrypoint.sh'),
  ]);
  assert.match(swanctl, /local_ts = 10\.80\.0\.0\/24/u);
  assert.match(swanctl, /dns = 10\.80\.0\.53/u);
  assert.match(swanctl, /if_id_in = 42/u);
  assert.match(swanctl, /if_id_out = 42/u);
  assert.match(dns, /restricted-app\.campus\.internal\/10\.80\.0\.10/u);
  assert.match(entrypoint, /ip link add stxfrm0 type xfrm if_id 42/u);
  assert.match(entrypoint, /table inet st_demo_gateway/u);
  assert.match(entrypoint, /ip saddr 10\.82\.0\.0\/24 ip daddr 10\.80\.0\.10 tcp dport 9443 snat to 10\.80\.0\.53/u);
  assert.doesNotMatch(entrypoint, /iptables\s+-P\s+FORWARD/u);
});

test('broker and firewall trust material is purpose-separated', async () => {
  const [compose, preparation] = await Promise.all([
    read('compose.demo-access.yaml'),
    read('deploy/local-strongswan/prepare-certificates.sh'),
  ]);
  assert.match(compose, /gateway_agent_client_certificate:/u);
  assert.match(compose, /gateway_agent_token:[\s\S]*demo-gateway-agent-token/u);
  assert.match(compose, /firewall_policy_keyring:[\s\S]*firewall-policy-keyring\.json/u);
  assert.match(compose, /firewall_ack_keyring:[\s\S]*firewall-ack-keyring\.json/u);
  assert.match(preparation, /gateway-agent-client[\s\S]*clientAuth/u);
  assert.match(preparation, /gateway[\s\S]*DNS:restricted-app\.campus\.internal,IP:\$DEMO_IP/u);
  assert.match(preparation, /gateway\.pem" -checkhost restricted-app\.campus\.internal/u);
  assert.match(preparation, /openssl x509 -in "\$work\/gateway-agent-client\.pem" -outform DER/u);
  assert.match(preparation, /firewall-ack-signing-private\.pem/u);
  assert.doesNotMatch(preparation, /SHA-512|sha512|ML-DSA/u);
});

test('operator workflow hard-gates the live claim on kernel XFRM support', async () => {
  const [preflight, runbook] = await Promise.all([
    read('scripts/demo/test-integrated-ike-host.ps1'),
    read('deploy/local-strongswan/INTEGRATED-DEMO.md'),
  ]);
  assert.match(preflight, /type xfrm if_id 4294967294/u);
  assert.match(preflight, /CONFIG_XFRM_INTERFACE/u);
  assert.match(runbook, /test-integrated-ike-host\.ps1/u);
  assert.match(runbook, /hard gate/u);
});

test('host firewall scopes admission ingress to the commissioned LAN', async () => {
  const firewall = await read('scripts/demo/configure-local-strongswan-firewall.ps1');
  assert.match(firewall, /\[ValidateSet\('Apply', 'Remove'\)\]/u);
  assert.match(firewall, /if \(\$Action -eq 'Remove'\)[\s\S]*Remove-NetFirewallRule/u);
  assert.match(firewall, /SecureTransmission\.Local\.Admission\.9445/u);
  assert.match(firewall, /Protocol = 'TCP'[\s\S]*Port = 9445/u);
  assert.match(firewall, /-RemoteAddress \$LanCidr/u);
  assert.match(firewall, /-LocalAddress \$LanAddress/u);
});

test('Windows launcher keeps Stage 1 independent and gates integrated sidecars', async () => {
  const launcher = await read('scripts/demo/demo-windows.ps1');
  assert.match(launcher, /\[switch\]\$IntegratedIke/u);
  const defaultServices = launcher.match(/\$services = @\(([\s\S]*?)\)\s*if \(\$IntegratedIke\)/u)?.[1] ?? '';
  assert.match(defaultServices, /'database'[\s\S]*'api-a'[\s\S]*'api-b'[\s\S]*'web'/u);
  assert.doesNotMatch(defaultServices, /'demo-app'|'demo-gateway'/u);
  assert.match(launcher, /if \(\$IntegratedIke\) \{[\s\S]*'demo-app'[\s\S]*'strongswan-gateway'[\s\S]*'firewall-reconciler'[\s\S]*'gateway-agent'/u);
  assert.match(launcher, /test-integrated-ike-host\.ps1/u);
  assert.match(launcher, /gateway is not commissioned/u);
  assert.match(launcher, /RELEASE_ARTIFACT_SIGNING_FORMAT=legacy/u);
  assert.match(launcher, /RELEASE_ARTIFACT_ML_DSA65_KEY_ID=uncommissioned-release-provider/u);
  assert.match(launcher, /RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON=\["\/bin\/false"\]/u);
  assert.doesNotMatch(launcher, /sha512|st-demo-ml-dsa65|demo-release-ml-dsa65-1/iu);
  assert.match(launcher, /\$existingEnvironment\[\$index\] -like 'RELEASE_ARTIFACT_SIGNING_FORMAT=\*'/u);
  assert.match(launcher, /\$existingEnvironment\.Add\('RELEASE_ARTIFACT_SIGNING_FORMAT=legacy'\)/u);
});
