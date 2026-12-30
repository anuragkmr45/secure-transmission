import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const openapi = readFileSync(join(process.cwd(), '..', 'server', 'openapi.yaml'), 'utf8');

function pathBlock(path: string): string {
  const marker = `  ${path}:`;
  const start = openapi.indexOf(marker);
  if (start < 0) throw new Error(`Missing OpenAPI path ${path}`);
  const end = openapi.indexOf('\n  /', start + marker.length);
  return openapi.slice(start, end < 0 ? openapi.length : end);
}

function compact(value: string): string {
  return value.replace(/\s+/gu, ' ');
}

describe('OpenAPI contract coverage', () => {
  it('documents the demo-only device access route and freshness epoch contract', () => {
    expect(openapi).toContain('/demo/device-access:');
    expect(openapi).toContain('operationId: demoDeviceAccess');
    expect(openapi).toContain('DEMO_BOOTSTRAP_ENABLED=true');
    expect(openapi).toContain('MFA-authenticated named administrator browser session');
    expect(openapi).toContain('service-token and gateway principals are rejected');
    expect(openapi).toContain('DemoDeviceAccessRequest');
    expect(openapi).toContain('DemoDeviceAccessResponse');
    expect(openapi).toContain('set-user-scope');
    expect(openapi).toContain('any_authenticated_on_device');
    expect(openapi).toContain('selected_identity');
    expect(openapi).toContain('ANY_AUTHENTICATED_ON_DEVICE');
    expect(openapi).toContain('SELECTED_IDENTITIES');
    expect(openapi).toContain('gateway_policy_epoch');
  });

  it('documents one-time MFA enrollment on local identity creation', () => {
    expect(openapi).toContain('operationId: createIdentity');
    expect(openapi).toContain('IdentityCreateResponse');
    expect(openapi).toContain('MfaEnrollment');
    expect(openapi).toContain('mfa_enrollment');
    expect(openapi).toContain('qr_code_data_uri');
    expect(openapi).toContain('otpauth_uri');
    expect(openapi).toContain('one-time Google Authenticator-compatible QR data URI');
  });

  it('documents local test password rotation semantics', () => {
    expect(openapi).toContain('operationId: updateIdentity');
    expect(openapi).toContain('Supplying password rotates the local test password');
    expect(openapi).toContain("revokes that identity's active sessions");
    expect(openapi).toContain('production password lifecycle is');
  });

  it('documents every LAN MVP administration and access interface', () => {
    const operations = new Map([
      ['/demo-onboarding/devices', 'listDemoOnboardingDevices'],
      ['/demo-onboarding/devices/{id}/adopt', 'adoptDemoOnboardingInventoryDevice'],
      ['/demo-onboarding/bulk-import', 'bulkImportDemoOnboardingDevices'],
      ['/demo-onboarding/devices/{id}/approve', 'approveDemoOnboardingDevice'],
      ['/demo-onboarding/devices/{id}/release', 'generateDemoDeviceInstallationRelease'],
      ['/demo-onboarding/devices/{id}/package', 'registerDemoClientPackage'],
      ['/demo-onboarding/generic-package', 'registerDemoGenericClientPackage'],
      ['/demo-onboarding/application-grants', 'createDemoApplicationGrant'],
      ['/access/activate', 'activateDemoDevice'],
      ['/access/client-commissioning', 'exchangeDemoClientCommissioning'],
      ['/access/signup', 'signupDemoUser'],
      ['/access/totp/confirm', 'confirmDemoTotp'],
      ['/access/signin', 'signinDemoUser'],
      ['/access/download', 'downloadDemoClient'],
      ['/access/portal-launch', 'redeemClientPortalLaunch'],
    ]);
    for (const [path, operationId] of operations) {
      expect(pathBlock(path), path).toContain(`operationId: ${operationId}`);
    }

    const manualComputerOperation = pathBlock('/demo-onboarding/devices');
    expect(manualComputerOperation).toContain('operationId: createDemoOnboardingDevice');
    expect(manualComputerOperation).toContain('#/components/parameters/CsrfToken');
    expect(manualComputerOperation).toContain('#/components/parameters/Origin');
    expect(manualComputerOperation).toContain('DemoDeviceImportRow');
    expect(compact(manualComputerOperation)).toContain('same hostname, usable-LAN IPv4 address, physical MAC address, and inventory-conflict checks as bulk import');

    const importOperation = pathBlock('/demo-onboarding/bulk-import');
    expect(importOperation).toContain('sessionCookie: []');
    expect(importOperation).toContain("#/components/parameters/CsrfToken");
    expect(importOperation).toContain("#/components/parameters/Origin");
    expect(importOperation).toContain('DemoDeviceBulkImportRequest');
    expect(importOperation).toContain('DemoDeviceBulkImportResponse');

    const adoptionOperation = pathBlock('/demo-onboarding/devices/{id}/adopt');
    expect(adoptionOperation).toContain('sessionCookie: []');
    expect(adoptionOperation).toContain('#/components/parameters/CsrfToken');
    expect(adoptionOperation).toContain('#/components/parameters/Origin');
    expect(adoptionOperation).toContain('DemoInventoryDeviceAdoptionRequest');
    expect(compact(adoptionOperation)).toContain('Control-plane/demo-host records are rejected');

    expect(pathBlock('/access/activate')).toContain('security: []');
    expect(pathBlock('/access/client-commissioning')).toContain('same high-entropy activation code');
    expect(pathBlock('/access/client-commissioning')).toContain('cannot');
    expect(pathBlock('/access/signup')).toContain('onboardingCookie: []');
    expect(pathBlock('/access/totp/confirm')).toContain('onboardingCookie: []');
    expect(pathBlock('/access/signin')).toContain('portalDeviceCookie: []');
    expect(pathBlock('/access/signin')).toContain('deviceMutualTLS: []');
    expect(pathBlock('/access/download')).toContain('X-Content-SHA256');
    expect(pathBlock('/access/download')).toContain('X-Client-Package-Scope');
    expect(compact(pathBlock('/access/download'))).toContain('registered package for that exact device is mandatory');
    expect(compact(pathBlock('/access/download'))).toContain("another device's package is never selected as a fallback");
    expect(compact(pathBlock('/access/download'))).toContain('non-administrator password-plus-TOTP user session bound to the same approved device');

    const personalizedPackage = pathBlock('/demo-onboarding/devices/{id}/package');
    expect(compact(personalizedPackage)).toContain("outer archive's exact SHA-256 digest and byte size");
    expect(compact(personalizedPackage)).toContain('rejects either mismatch before entering the audit mutation or upserting package metadata');
    const personalizedPackageSchema = openapi.slice(
      openapi.indexOf('    DemoClientPackageRegistrationRequest:'),
      openapi.indexOf('    DemoGenericClientPackageRegistrationRequest:'),
    );
    expect(personalizedPackageSchema).toContain('required: [relative_path, release_id, binding_sha256, uninstall_key_version, sha256, size_bytes]');
    expect(personalizedPackageSchema).toContain("pattern: '^[A-Fa-f0-9]{64}$'");
    expect(personalizedPackageSchema).toContain('maximum: 268435456');

    const genericPackage = pathBlock('/demo-onboarding/generic-package');
    expect(genericPackage).toContain('operationId: getDemoGenericClientPackage');
    expect(genericPackage).toContain('DemoGenericClientPackage');
    expect(compact(genericPackage)).toContain('never accepted, embedded, persisted, or logged as artifact metadata');
    expect(genericPackage).not.toContain('activation_code:');
  });

  it('documents client mTLS identity derivation and device-bound signout', () => {
    const launch = pathBlock('/client/portal-launch');
    expect(launch).toContain('operationId: issueClientPortalLaunch');
    expect(launch).toContain('deviceMutualTLS: []');
    expect(launch).toContain('dedicated mTLS broker listener');

    const catalog = pathBlock('/client/applications');
    expect(catalog).toContain('sessionCookie: []');
    expect(catalog).toContain('deviceMutualTLS: []');
    expect(catalog).toContain('CALLER_DEVICE_CONTEXT_REJECTED');
    expect(catalog).toContain('pqcCapability');
    expect(catalog).toContain('PqcCapabilitySummary');
    expect(compact(catalog)).toContain('derives device identity exclusively from that certificate');
    expect(catalog).not.toContain('Device context may be supplied as device_id');

    const signout = pathBlock('/client/session/signout');
    expect(signout).toContain('operationId: signoutClientSession');
    expect(signout).toContain('deviceMutualTLS: []');
    expect(signout).toContain('oidcAccessBearer: []');
    expect(signout).toContain('recorded device_id exactly matches');
    expect(signout).toContain('dedicated mTLS broker listener');
  });

  it('documents the complete demo OIDC Authorization Code with S256 PKCE surface', () => {
    const operations = new Map([
      ['/oidc/.well-known/openid-configuration', 'getDemoOidcDiscovery'],
      ['/oidc/jwks', 'getDemoOidcJwks'],
      ['/oidc/authorize', 'authorizeDemoOidc'],
      ['/oidc/token', 'exchangeDemoOidcCode'],
      ['/oidc/end-session', 'endDemoOidcSession'],
    ]);
    for (const [path, operationId] of operations) {
      expect(pathBlock(path), path).toContain(`operationId: ${operationId}`);
    }

    const authorize = pathBlock('/oidc/authorize');
    expect(authorize).toContain('code_challenge_method');
    expect(authorize).toContain('const: S256');
    expect(compact(authorize)).toContain('valid for 60 seconds');
    expect(authorize).toContain('two-minute HMAC-bound st_reauth');

    const token = pathBlock('/oidc/token');
    expect(token).toContain('application/x-www-form-urlencoded');
    expect(token).toContain('DemoOidcTokenRequest');
    expect(token).toContain('DemoOidcTokenResponse');
    expect(token).toContain('No refresh token is issued');
  });

  it('documents the read-only exact hybrid-PQC evidence presentation contract', () => {
    const evidence = pathBlock('/pqc-evidence/latest');
    expect(evidence).toContain('operationId: getLatestPqcEvidence');
    expect(evidence).toContain('security: []');
    expect(evidence).toContain('PqcCapabilitySummary');
    expect(evidence).toContain('independently verified, hash-bound evidence');
    for (const required of [
      'architecture_label: { const: PQC-grade architecture }',
      'base_key_exchange: { const: X25519 }',
      'additional_key_exchange: { const: ML-KEM-768 }',
      'traffic_cipher: { const: AES-256-GCM }',
      'rekey_verified: { const: true }',
      'downgrade_rejection_verified: { const: true }',
    ]) {
      expect(openapi).toContain(required);
    }
  });

  it('documents application-bound tunnel sessions and atomic device revocation', () => {
    const issue = pathBlock('/tunnel/assertions');
    const redeem = pathBlock('/tunnel/assertions/redeem');
    expect(issue).toContain('one exact');
    expect(issue).toContain('TunnelAssertionIssue');
    expect(redeem).toContain('gateway/device/application/certificate/tunnel/nonce');
    expect(openapi).toContain('required: [application_id, tunnel_instance_id, client_nonce, gateway_id]');
    expect(openapi).toContain('Must exactly match the signed assertion application binding');
    expect(openapi).toContain("transport: { $ref: '#/components/schemas/TunnelTransportMetadata' }");
    expect(openapi).toContain('required: [protocol, ike_sa_id, child_sa_id, ike_spi_i, ike_spi_r, xfrm_interface_id, xfrm_interface_name, negotiated_proposal, security_profile_id, pqc]');
    expect(openapi).toContain('is never replaced by another application the device can use');

    const revoke = pathBlock('/devices/{id}/revoke');
    expect(revoke).toContain('operationId: revokeDeviceSecurityCredential');
    expect(revoke).toContain('DeviceSecurityRevocationRequest');
    expect(revoke).toContain('DeviceSecurityRevocationResult');
    expect(revoke).toContain('must be re-enrolled');
  });

  it('documents integrity-gated audit export and independent download verification', () => {
    const operation = pathBlock('/audit-events/export');
    expect(operation).toContain('operationId: exportAuditEvents');
    expect(operation).toContain('repeatable-read audited snapshot');
    expect(compact(operation)).toContain('at most 10,000 events');
    expect(operation).toContain('64 MiB');
    expect(operation).toContain('Both limits are enforced before');
    expect(operation).toContain('X-Content-SHA256');
    expect(operation).toContain('Content-Digest');
    expect(operation).toContain('Content-Length');
    expect(operation).toContain("'409'");
    expect(operation).toContain("'413'");
  });

  it('documents the strict webhook update body and every mutation outcome', () => {
    const operations = pathBlock('/integrations/webhook-subscriptions/{id}');
    const deleteStart = operations.indexOf('\n    delete:');
    expect(deleteStart).toBeGreaterThan(0);
    const patch = operations.slice(0, deleteStart);
    const deletion = operations.slice(deleteStart);

    expect(patch).toContain("$ref: '#/components/schemas/IntegrationWebhookSubscriptionUpdate'");
    for (const status of ['401', '403', '404', '409']) {
      expect(patch).toContain(`'${status}'`);
      expect(deletion).toContain(`'${status}'`);
    }

    const schemaStart = openapi.indexOf('    IntegrationWebhookSubscriptionUpdate:');
    const schemaEnd = openapi.indexOf('    IntegrationWebhookSubscriptionV1:', schemaStart);
    expect(schemaStart).toBeGreaterThan(0);
    expect(schemaEnd).toBeGreaterThan(schemaStart);
    const schema = openapi.slice(schemaStart, schemaEnd);
    expect(schema).toContain('additionalProperties: false');
    expect(schema).toContain('required: [expectedVersion]');
    for (const field of ['status:', 'url:', 'eventTypes:', 'signingKeyId:', 'mtlsIdentity:']) {
      expect(schema).toContain(field);
    }
    expect(schema).toContain('maxLength: 2048');
    expect(schema).toContain('uniqueItems: true');
  });

  it('defines a standalone strict webhook response schema under OpenAPI 3.1', () => {
    const schemaStart = openapi.indexOf('    IntegrationWebhookSubscriptionV1:');
    const schemaEnd = openapi.indexOf('    ApplicationAccessBindingV1:', schemaStart);
    expect(schemaStart).toBeGreaterThan(0);
    expect(schemaEnd).toBeGreaterThan(schemaStart);
    const schema = openapi.slice(schemaStart, schemaEnd);

    expect(schema).toContain('type: object');
    expect(schema).toContain('additionalProperties: false');
    expect(schema).toContain(
      'required: [id, source, url, eventTypes, status, signingKeyId, mtlsIdentity, version, createdAt, updatedAt]',
    );
    expect(schema).not.toContain('allOf:');
    expect(schema).not.toContain('IntegrationWebhookSubscriptionWrite');
    for (const field of [
      'id:',
      'source:',
      'url:',
      'eventTypes:',
      'status:',
      'signingKeyId:',
      'mtlsIdentity:',
      'version:',
      'createdAt:',
      'updatedAt:',
    ]) {
      expect(schema).toContain(field);
    }
    expect(schema).toContain('format: uuid');
    expect(schema).toContain('format: date-time');
    expect(schema).toContain('uniqueItems: true');
  });

  it('keeps LAN MVP operation identifiers unique and all referenced schemas declared', () => {
    const operationIds = [...openapi.matchAll(/^\s+operationId:\s+(\S+)\s*$/gmu)].map((match) => match[1]);
    expect(new Set(operationIds).size).toBe(operationIds.length);

    for (const schema of [
      'DemoOnboardingDeviceList',
      'DemoDeviceBulkImportRequest',
      'DemoDeviceApprovalResponse',
      'DemoClientPackage',
      'DemoGenericClientPackage',
      'DemoGenericClientPackageStatus',
      'DemoApplicationGrantRequest',
      'DemoActivationRequest',
      'DemoSignupResponse',
      'DemoSignedInResponse',
      'DemoPortalLaunchIssueResponse',
      'DemoClientSignoutResponse',
      'DemoOidcDiscovery',
      'DemoOidcJwks',
      'DemoOidcTokenRequest',
      'DemoOidcTokenResponse',
      'PqcCapabilitySummary',
    ]) {
      expect(openapi).toContain(`    ${schema}:`);
    }
  });
});
