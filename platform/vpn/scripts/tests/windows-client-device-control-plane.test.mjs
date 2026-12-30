import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const [runtime, program, broker, oidc, nginx, server] = await Promise.all([
  readFile(new URL('../../client/windows/src/SecureTransmission.Client.Service/ClientServiceRuntime.cs', import.meta.url), 'utf8'),
  readFile(new URL('../../client/windows/src/SecureTransmission.Client.Service/Program.cs', import.meta.url), 'utf8'),
  readFile(new URL('../../client/windows/src/SecureTransmission.Client.Platform.Windows/Broker/TunnelBrokerClient.cs', import.meta.url), 'utf8'),
  readFile(new URL('../../client/windows/src/SecureTransmission.Client.Platform.Windows/Authentication/OidcProtocolClient.cs', import.meta.url), 'utf8'),
  readFile(new URL('../../deploy/nginx/site.conf.template', import.meta.url), 'utf8'),
  readFile(new URL('../../server/src/routes/demo-onboarding.ts', import.meta.url), 'utf8'),
]);

test('interactive OIDC starts through a device-mTLS access portal bootstrap', () => {
  assert.match(program, /AddSingleton<IDeviceControlPlaneClient>[\s\S]*MutualTlsDeviceControlPlaneClient/u);
  assert.match(program, /GetRequiredService<IMachineTunnelCertificateSource>/u);
  assert.match(runtime, /MachineCertificateHttpTransport\.CreateAsync/u);
  assert.match(runtime, /PortalLaunchEndpoint/u);
  assert.match(runtime, /CreatePortalLaunchAsync\(\s*request\.AuthorizationUri/u);
  assert.match(runtime, /MaximumContinuationBytes = 3072/u);
  assert.match(runtime, /AuthorizationParameters/u);
  assert.match(runtime, /StrictJson\.Base64UrlEncode\(bytes\)/u);
  assert.doesNotMatch(runtime, /["']st_reauth["']|["']prompt["']/u);
});

test('client signout uses only the certificate-bound broker transport', () => {
  assert.match(broker, /SessionSignOutEndpoint\s*=>\s*new\(ApiBaseUri, "client\/session\/signout"\)/u);
  assert.match(runtime, /_revocationQueue\.Enqueue\(\s*stateKey,\s*session\.Session\.AccessToken/u);
  assert.match(runtime, /_deviceControlPlane\.SignOutAsync\(\s*accessToken/u);
  assert.match(runtime, /request\.Headers\.Authorization\s*=\s*new AuthenticationHeaderValue\("Bearer", accessToken\.Value\)/u);
  assert.match(runtime, /PinnedHttpClientFactory\.RequireExactHttp2\(request\)/u);
  assert.doesNotMatch(runtime, /_protocolClient\.SignOutAsync/u);
  assert.doesNotMatch(oidc, /Task SignOutAsync\(/u);
});

test('edge and API keep signout private and bind it to the certificate-derived device', () => {
  const publicBlock = nginx.match(/server_name \$\{PUBLIC_FQDN\};[\s\S]*?location = \/api\/v1\/client\/session\/signout \{\s*return 404;/u);
  assert.ok(publicBlock);
  assert.match(nginx, /server_name \$\{PUBLIC_FQDN\};[\s\S]*?location = \/api\/v1\/client\/portal-launch \{\s*return 404;/u);
  const brokerBlock = nginx.match(/server_name \$\{TUNNEL_BROKER_FQDN\};[\s\S]*?location = \/api\/v1\/client\/session\/signout \{\s*limit_req[^\n]*\n\s*proxy_set_header[^\n]*\n\s*include \/etc\/nginx\/snippets\/proxy-api\.conf;\s*\}/u);
  assert.ok(brokerBlock);
  assert.match(nginx, /server_name \$\{TUNNEL_BROKER_FQDN\};[\s\S]*?location = \/api\/v1\/client\/portal-launch \{\s*limit_req[^\n]*\n\s*proxy_set_header[^\n]*\n\s*include \/etc\/nginx\/snippets\/proxy-api\.conf;\s*\}/u);
  assert.match(server, /app\.post\('\/client\/session\/signout'[\s\S]*requireDemoMtlsDevice\(request, deps\.config, deps\.store\)/u);
  assert.match(server, /token\.device_id !== device\.id/u);
  assert.match(server, /CLIENT_SESSION_DEVICE_MISMATCH/u);
});

test('legacy local-validation runtime identity bypass is absent', () => {
  const source = `${runtime}\n${program}`;
  assert.doesNotMatch(source, /LocalValidationAuthenticationController/u);
  assert.doesNotMatch(source, /LocalValidationTunnelConnectionPlanSource/u);
  assert.doesNotMatch(source, /local-validation-not-a-bearer|local-validation-not-an-id-token/u);
});
