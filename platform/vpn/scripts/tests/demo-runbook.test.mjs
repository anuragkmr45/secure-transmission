import assert from 'node:assert/strict';
import { readDocumentationChapter } from '../lib/documentation.mjs';
import test from 'node:test';

const runbook = await readDocumentationChapter('DEMO', 'ref-demo-runbook');

test('demo runbook keeps the administrator access-toggle quick path', () => {
  assert.match(runbook, /Admin Quick Path: Give Or Remove Demo Access/u);
  assert.match(runbook, /setup-secure-app-demo\.ps1 access-list/u);
  assert.match(runbook, /setup-secure-app-demo\.ps1 grant-device[\s\S]*-DeviceExternalId demo-client-01/u);
  assert.match(runbook, /setup-secure-app-demo\.ps1 verify-direct-denied/u);
  assert.match(runbook, /-ExpectedDecision allow[\s\S]*-ExpectedGatewayPolicyEpoch <gateway_policy_epoch-from-grant>/u);
  assert.match(runbook, /setup-secure-app-demo\.ps1 revoke-device[\s\S]*-DeviceExternalId demo-client-01/u);
  assert.match(runbook, /-ExpectedDecision deny[\s\S]*-ExpectedGatewayPolicyEpoch <gateway_policy_epoch-from-revoke>/u);
  assert.match(runbook, /setup-secure-app-demo\.ps1 prove-access-toggle/u);
  assert.match(runbook, /prove-user-scope-toggle/u);
  assert.match(runbook, /setup-secure-app-demo\.ps1 verify-tunnel-login/u);
  assert.match(runbook, /-LoginPasswordFile \.\\secure-input\\demo-admin-password\.txt/u);
  assert.match(runbook, /-LoginTotpSecretFile \.\\secure-input\\demo-admin-totp\.txt/u);
  assert.match(runbook, /Use `-LoginMfaCode <current-6-digit-code>` only for a one-off manual check/u);
  assert.match(runbook, /run-local-proof-pack\.ps1/u);
  assert.match(runbook, /-RefreshDemoAcceptance/u);
  assert.match(runbook, /-IncludeTunnelLoginProof/u);
});

test('demo runbook keeps common other-PC and bundle troubleshooting guidance', () => {
  assert.match(runbook, /Fast Fixes For Common Demo Errors/u);
  assert.match(runbook, /400 Bad Request/u);
  assert.match(runbook, /https:\/\/192\.168\.0\.8:8443\//u);
  assert.match(runbook, /Do not use `http:\/\/`, do not use port `3000`/u);
  assert.match(runbook, /Test-NetConnection 192\.168\.0\.8 -Port 8443/u);
  assert.match(runbook, /Test-NetConnection 192\.168\.0\.8 -Port 9443/u);
  assert.match(runbook, /install-secure-app-client\.ps1[\s\S]*-DiagnoseOnly/u);
  assert.match(runbook, /setup-secure-app-demo\.ps1 diagnose-client-bundle[\s\S]*-DeviceExternalId demo-client-01/u);
  assert.match(runbook, /setup-secure-app-demo\.ps1 diagnose-client-bundle[\s\S]*-ClientBundlePath C:\\Temp\\demo-client-01/u);
  assert.match(runbook, /-RequirePromptFreeDemoRoot/u);
  assert.match(runbook, /nothing asked on the client PC/u);
  assert.match(runbook, /required_evidence_present/u);
  assert.match(runbook, /required_demo_tcp_reachability_present/u);
  assert.match(runbook, /prompt_free_demo_root_ready/u);
  assert.match(runbook, /ready_for_browser_demo/u);
  assert.match(runbook, /both TCP 8443 and TCP 9443 are\s+reachable/u);
  assert.match(runbook, /required_files_present: true/u);
  assert.match(runbook, /integrity_manifest_verified: true/u);
  assert.match(runbook, /It does not\s+import the client certificate/u);
  assert.match(runbook, /demo-bundle-password\.txt/u);
  assert.match(runbook, /device-client-compatible\.pfx/u);
  assert.match(runbook, /client-bundle-manifest\.sha256/u);
  assert.match(runbook, /password or Active Directory Principal membership/u);
  assert.match(runbook, /integrity_manifest_verified/u);
  assert.match(runbook, /Do not type a random\s+password/u);
  assert.doesNotMatch(runbook, /and\s+and `install-secure-app-client\.ps1`/u);
  assert.match(runbook, /demo-admin-mfa-qr\.svg/u);
  assert.doesNotMatch(runbook, /printed TOTP secret/u);
});
