#!/usr/bin/env node
import { controlJson, loadControlTls } from "./control-client.mjs";

const sdsPort = Number(process.env.HEXSHIELD_SDS_STATE_PORT ?? 18085);
const secretName = "app.hexshield.test/gateway-server";
const trustBundleSecretName = "hexshield.test/backend-trust-bundle";
const tls = await loadControlTls();

function fetchSdsState() {
  return controlJson({
    port: sdsPort,
    path: "/state",
    servername: "sds.hexshield.test",
    tls,
    timeout: 1500,
  });
}

async function waitForSdsServed() {
  const deadline = Date.now() + 10000;
  let last = null;
  while (Date.now() < deadline) {
    last = await fetchSdsState();
    const secret = last.body.secrets?.[secretName];
    const trustBundle = last.body.secrets?.[trustBundleSecretName];
    if (
      last.statusCode === 200 &&
      last.body.transport === "grpc-mtls" &&
      last.body.allowed_node_id === "gateway-a" &&
      secret?.requests > 0 &&
      secret?.last_served_version === "gateway-a-sds-v1" &&
      !secret?.last_nack_version &&
      trustBundle?.requests > 0 &&
      trustBundle?.last_served_version === "gateway-a-trust-v1" &&
      !trustBundle?.last_nack_version
    ) {
      return last;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return last;
}

const state = await waitForSdsServed();
const secret = state?.body?.secrets?.[secretName] ?? {};
const trustBundle = state?.body?.secrets?.[trustBundleSecretName] ?? {};
const ok = state?.statusCode === 200 &&
  state.body.service === "hexshield-sds" &&
  state.body.transport === "grpc-mtls" &&
  state.body.allowed_node_id === "gateway-a" &&
  state.body.expected_client_identity === "gateway-a.hexshield.test" &&
  state.body.secret_name === secretName &&
  state.body.trust_bundle_secret_name === trustBundleSecretName &&
  secret.requests > 0 &&
  secret.authenticated_requests > 0 &&
  secret.last_authenticated_identity === "gateway-a.hexshield.test" &&
  secret.last_served_version === "gateway-a-sds-v1" &&
  !secret.last_nack_version &&
  trustBundle.requests > 0 &&
  trustBundle.authenticated_requests > 0 &&
  trustBundle.last_authenticated_identity === "gateway-a.hexshield.test" &&
  trustBundle.last_served_version === "gateway-a-trust-v1" &&
  !trustBundle.last_nack_version;

console.log(JSON.stringify({
  ok,
  state_status: state?.statusCode ?? null,
  transport: state?.body?.transport ?? null,
  allowed_node_id: state?.body?.allowed_node_id ?? null,
  expected_client_identity: state?.body?.expected_client_identity ?? null,
  secret_name: state?.body?.secret_name ?? null,
  trust_bundle_secret_name: state?.body?.trust_bundle_secret_name ?? null,
  requests: secret.requests ?? 0,
  authenticated_requests: secret.authenticated_requests ?? 0,
  last_authenticated_identity: secret.last_authenticated_identity ?? null,
  last_served_version: secret.last_served_version ?? null,
  last_ack_version: secret.last_ack_version ?? null,
  last_nack_version: secret.last_nack_version ?? null,
  last_known_good_version: secret.last_known_good_version ?? null,
  trust_bundle_requests: trustBundle.requests ?? 0,
  trust_bundle_authenticated_requests: trustBundle.authenticated_requests ?? 0,
  trust_bundle_last_authenticated_identity: trustBundle.last_authenticated_identity ?? null,
  trust_bundle_last_served_version: trustBundle.last_served_version ?? null,
  trust_bundle_last_ack_version: trustBundle.last_ack_version ?? null,
  trust_bundle_last_nack_version: trustBundle.last_nack_version ?? null,
  trust_bundle_last_known_good_version: trustBundle.last_known_good_version ?? null,
}, null, 2));

process.exitCode = ok ? 0 : 1;
