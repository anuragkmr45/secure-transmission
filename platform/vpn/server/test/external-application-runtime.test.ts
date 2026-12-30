import { describe, expect, it } from 'vitest';
import { externalApplicationRuntimeReadiness } from '../src/domain/external-application-runtime.js';
import type { Application, IntegrationSnapshotRecord, JsonObject } from '../src/types.js';

const applicationId = '11111111-1111-4111-8111-111111111111';
const now = '2026-08-09T12:00:00.000Z';
const nowMs = Date.parse(now);

describe('external application runtime authority', () => {
  it('permits only an exact, fresh HexShield v2 and authoritative HexDNS projection', () => {
    const result = externalApplicationRuntimeReadiness(
      application(),
      requirements(),
      { hexshield: hexShieldSnapshot(), hexdns: hexDnsSnapshot() },
      nowMs,
    );

    expect(result).toEqual({
      ready: true,
      code: 'EXTERNAL_RUNTIME_READY',
      revalidationDeadlineMs: nowMs + 120_000,
      hexshieldGeneration: 7,
      hexdnsGeneration: 11,
    });
  });

  it('fails closed when the signed v2 scope does not authorize the local application ID', () => {
    const snapshot = hexShieldSnapshot();
    snapshot.projectionScope = {
      ...(snapshot.projectionScope as JsonObject),
      applicationIds: ['22222222-2222-4222-8222-222222222222'],
    };

    expect(readiness(snapshot, hexDnsSnapshot())).toMatchObject({
      ready: false,
      code: 'HEXSHIELD_APPLICATION_OUT_OF_SCOPE',
    });
  });

  it('rejects HexShield v1 even when legacy projected fields otherwise look ready', () => {
    const snapshot = hexShieldSnapshot();
    snapshot.schemaVersion = 1;
    snapshot.projectionScope = null;
    expect(readiness(snapshot, hexDnsSnapshot())).toMatchObject({
      ready: false,
      code: 'HEXSHIELD_SCHEMA_UNSUPPORTED',
    });
  });

  it.each([
    ['listener mismatch', (snapshot: IntegrationSnapshotRecord) => {
      applicationProjection(snapshot).listenerPort = 8443;
    }, 'HEXSHIELD_LISTENER_MISMATCH'],
    ['route generation not acknowledged', (snapshot: IntegrationSnapshotRecord) => {
      const route = applicationProjection(snapshot).route as JsonObject;
      route.deployedGeneration = 3;
    }, 'HEXSHIELD_ROUTE_NOT_READY'],
    ['SDS NACK', (snapshot: IntegrationSnapshotRecord) => {
      const route = applicationProjection(snapshot).route as JsonObject;
      const sds = route.sds as JsonObject;
      sds.nackCode = 'CERTIFICATE_REJECTED';
    }, 'HEXSHIELD_ROUTE_NOT_READY'],
    ['certificate generation mismatch', (snapshot: IntegrationSnapshotRecord) => {
      const certificate = applicationProjection(snapshot).certificate as JsonObject;
      certificate.currentGeneration = 3;
    }, 'HEXSHIELD_CERTIFICATE_NOT_READY'],
    ['certificate profile mismatch', (snapshot: IntegrationSnapshotRecord) => {
      const certificate = applicationProjection(snapshot).certificate as JsonObject;
      certificate.profile = 'wrong-profile';
    }, 'HEXSHIELD_CERTIFICATE_NOT_READY'],
    ['missing authoritative DNS evidence', (snapshot: IntegrationSnapshotRecord) => {
      const activation = applicationProjection(snapshot).activationEvidence as JsonObject;
      activation.dnsObserved = false;
    }, 'HEXSHIELD_ACTIVATION_EVIDENCE_INCOMPLETE'],
    ['unhealthy backend', (snapshot: IntegrationSnapshotRecord) => {
      const backend = (applicationProjection(snapshot).backends as JsonObject[])[0]!;
      (backend.health as JsonObject).status = 'unhealthy';
    }, 'HEXSHIELD_BACKEND_NOT_HEALTHY'],
  ])('denies a HexShield projection with %s', (_label, mutate, code) => {
    const snapshot = hexShieldSnapshot();
    mutate(snapshot);
    expect(readiness(snapshot, hexDnsSnapshot())).toMatchObject({ ready: false, code });
  });

  it('denies retired applications even if a stale active application entry is still present', () => {
    const snapshot = hexShieldSnapshot();
    (snapshot.data.tombstones as JsonObject[]).push({
      applicationId,
      applicationGeneration: 4,
    });

    expect(readiness(snapshot, hexDnsSnapshot())).toMatchObject({
      ready: false,
      code: 'HEXSHIELD_APPLICATION_RETIRED',
    });
  });

  it.each([
    ['desired-only DNS', { state: 'desired_state_recorded' }],
    ['unverified authoritative DNS', { authoritativeVerificationStatus: 'not_observed' }],
    ['DNS drift', { driftState: 'drifted' }],
    ['DNS tombstone', { removed: true, tombstone: { removedAt: now } }],
    ['wrong application generation', { applicationGeneration: '3' }],
  ])('denies %s', (_label, mutation) => {
    const snapshot = hexDnsSnapshot();
    Object.assign((snapshot.data.records as JsonObject[])[0]!, mutation);

    expect(readiness(hexShieldSnapshot(), snapshot)).toMatchObject({
      ready: false,
      code: 'HEXDNS_APPLICATION_RECORD_NOT_LIVE',
    });
  });

  it.each([
    [null, 'HEXDNS_OBSERVATION_TIME_INVALID'],
    ['invalid', 'HEXDNS_OBSERVATION_TIME_INVALID'],
    [new Date(nowMs + 1).toISOString(), 'HEXDNS_OBSERVATION_TIME_INVALID'],
    [new Date(nowMs - 120_000).toISOString(), 'HEXDNS_OBSERVATION_STALE'],
  ])('denies invalid or expired signed DNS time %s despite fresh receipt', (observationTimestamp, code) => {
    const snapshot = hexDnsSnapshot();
    (snapshot.data.records as JsonObject[])[0]!.observationTimestamp = observationTimestamp;
    expect(readiness(hexShieldSnapshot(), snapshot)).toMatchObject({ ready: false, code });
  });

  it('denies stale provider state even when the projected application still says active', () => {
    const snapshot = hexShieldSnapshot();
    snapshot.updatedAt = new Date(nowMs - 120_001).toISOString();

    expect(readiness(snapshot, hexDnsSnapshot())).toMatchObject({
      ready: false,
      code: 'HEXSHIELD_SNAPSHOT_STALE',
    });
  });

  it('denies a fresh receipt that wraps stale signed observation or application evidence', () => {
    const staleSnapshot = hexShieldSnapshot();
    staleSnapshot.observedAt = new Date(nowMs - 120_001).toISOString();
    expect(readiness(staleSnapshot, hexDnsSnapshot())).toMatchObject({
      ready: false,
      code: 'HEXSHIELD_SNAPSHOT_STALE',
    });

    const staleEvidence = hexShieldSnapshot();
    const activation = applicationProjection(staleEvidence).activationEvidence as JsonObject;
    activation.observedAt = new Date(nowMs - 120_001).toISOString();
    expect(readiness(staleEvidence, hexDnsSnapshot())).toMatchObject({
      ready: false,
      code: 'HEXSHIELD_ACTIVATION_EVIDENCE_INCOMPLETE',
    });
  });

  it('caps authorization at the earliest evidence or certificate deadline', () => {
    const evidenceNearExpiry = hexShieldSnapshot();
    const activation = applicationProjection(evidenceNearExpiry).activationEvidence as JsonObject;
    activation.observedAt = new Date(nowMs - 119_000).toISOString();
    expect(readiness(evidenceNearExpiry, hexDnsSnapshot())).toMatchObject({
      ready: true,
      revalidationDeadlineMs: nowMs + 1_000,
    });

    const certificateNearExpiry = hexShieldSnapshot();
    const certificate = applicationProjection(certificateNearExpiry).certificate as JsonObject;
    certificate.notAfter = new Date(nowMs + 500).toISOString();
    expect(readiness(certificateNearExpiry, hexDnsSnapshot())).toMatchObject({
      ready: true,
      revalidationDeadlineMs: nowMs + 500,
    });
  });

  it('uses approved generation independently of local edits and denies unbound or mismatched deployments', () => {
    const oldGeneration = hexShieldSnapshot();
    const snapshots = { hexshield: oldGeneration, hexdns: hexDnsSnapshot() };
    expect(externalApplicationRuntimeReadiness({ ...application(), version: 99 }, requirements(), snapshots, nowMs).ready).toBe(true);
    for (const patch of [{ approved_deployment_generation: null }, { deployment_change_id: null }]) {
      expect(externalApplicationRuntimeReadiness({ ...application(), ...patch }, requirements(), snapshots, nowMs))
        .toMatchObject({ ready: false, code: 'HEXSHIELD_APPLICATION_GENERATION_UNBOUND' });
    }
    expect(externalApplicationRuntimeReadiness(
      { ...application(), approved_deployment_generation: 5, deployment_high_water: 5 },
      requirements(),
      { hexshield: oldGeneration, hexdns: hexDnsSnapshot() },
      nowMs,
    )).toMatchObject({ ready: false, code: 'HEXSHIELD_APPLICATION_GENERATION_INVALID' });

    const wrongBackend = hexShieldSnapshot();
    const backend = (applicationProjection(wrongBackend).backends as JsonObject[])[0]!;
    backend.host = '10.70.20.12';
    expect(readiness(wrongBackend, hexDnsSnapshot())).toMatchObject({
      ready: false,
      code: 'HEXSHIELD_BACKEND_NOT_HEALTHY',
    });

    const wrongTls = hexShieldSnapshot();
    const wrongTlsBackend = (applicationProjection(wrongTls).backends as JsonObject[])[0]!;
    wrongTlsBackend.mtlsProfile = 'gateway-client';
    expect(readiness(wrongTls, hexDnsSnapshot())).toMatchObject({
      ready: false,
      code: 'HEXSHIELD_BACKEND_NOT_HEALTHY',
    });
  });
});

function readiness(
  hexshield: IntegrationSnapshotRecord,
  hexdns: IntegrationSnapshotRecord,
) {
  return externalApplicationRuntimeReadiness(
    application(),
    requirements(),
    { hexshield, hexdns },
    nowMs,
  );
}

function requirements() {
  return { requireHexShield: true, requireHexDns: true, maximumSnapshotAgeSeconds: 120 };
}

function application(): Application {
  return {
    id: applicationId,
    name: 'Finance Portal',
    fqdn: 'finance.campus.internal',
    business_owner: 'Finance',
    technical_owner: 'Platform',
    criticality: 'high',
    status: 'published',
    vip_address: '10.60.10.20',
    listener_protocol: 'tcp',
    listener_port: 443,
    backends: [{ name: 'finance-primary', host: '10.70.20.11', port: 8443, protocol: 'https' }],
    tls_mode: 'reencrypt',
    certificate_profile: 'gateway-server',
    logging_profile: 'full',
    metadata: {},
    approved_deployment_generation: 4,
    deployment_high_water: 4,
    deployment_change_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    version: 4,
    created_at: now,
    updated_at: now,
  };
}

function hexShieldSnapshot(): IntegrationSnapshotRecord {
  return {
    source: 'hexshield',
    schemaVersion: 2,
    sourceGeneration: 7,
    observedAt: now,
    validUntil: new Date(nowMs + 300_000).toISOString(),
    updatedAt: now,
    payloadDigestSha256: 'a'.repeat(64),
    signature: { algorithm: 'Ed25519', keyId: 'hexshield-v2', digestSha256: 'a'.repeat(64), value: 'x'.repeat(86) },
    projectionScope: {
      sites: ['site-a'],
      environments: ['prod'],
      zones: ['campus.internal'],
      applicationIds: [applicationId],
      tenants: ['finance'],
    },
    data: {
      applications: [{
        applicationId,
        applicationGeneration: 4,
        generation: 4,
        displayName: 'Finance Portal',
        site: 'site-a',
        environment: 'prod',
        tenant: 'finance',
        fqdn: 'finance.campus.internal',
        vip: '10.60.10.20',
        listenerProtocol: 'tls',
        listenerPort: 443,
        state: 'active',
        proxyIdentity: `spiffe://site-a/hexshield/proxy/${applicationId}`,
        certificate: {
          leafFingerprint: `sha256:${'b'.repeat(64)}`,
          profile: 'gateway-server',
          chainProfileId: 'site-pki-v3',
          notBefore: '2026-08-01T00:00:00.000Z',
          notAfter: '2027-08-01T00:00:00.000Z',
          state: 'deployed',
          revocation: 'not_revoked',
          currentGeneration: 4,
          nextGeneration: null,
        },
        route: {
          hostSni: ['finance.campus.internal'],
          desiredGeneration: 4,
          deployedGeneration: 4,
          configuredGeneration: 4,
          ack: true,
          nack: false,
          lastKnownGood: 'xds-v4',
          failureReason: null,
          xds: runtimePlane('xds-v4'),
          sds: runtimePlane('sds-v4'),
        },
        backends: [{
          backendId: '33333333-3333-4333-8333-333333333333',
          host: '10.70.20.11',
          port: 8443,
          protocol: 'https',
          expectedIdentity: 'backend.example.test',
          mtlsProfile: 'none',
          trustProfile: 'site-pki',
          health: { status: 'healthy', observedAt: now, evidenceReference: 'backend-health:4' },
          weight: 100,
          priority: 0,
        }],
        activationEvidence: {
          dnsObserved: true,
          certificateHealthy: true,
          routeAcked: true,
          sdsAcked: true,
          backendHealthy: true,
          probePassed: true,
          observedAt: now,
          evidenceReference: 'activation:4',
        },
        change: { status: 'active', generation: 4, observedAt: now, correlationId: 'corr-4' },
        retirement: {
          status: 'none',
          requestedAt: null,
          retiredAt: null,
          hexdnsChangeId: null,
          hexdnsSourceGeneration: null,
          evidenceReference: null,
        },
      }],
      tombstones: [],
    },
  };
}

function runtimePlane(version: string): JsonObject {
  return {
    desiredGeneration: 4,
    desiredVersion: version,
    deliveredVersion: version,
    ackVersion: version,
    nackVersion: null,
    nackCode: null,
    lastKnownGoodVersion: version,
    acknowledged: true,
  };
}

function hexDnsSnapshot(): IntegrationSnapshotRecord {
  return {
    source: 'hexdns',
    schemaVersion: 1,
    sourceGeneration: 11,
    observedAt: now,
    validUntil: null,
    updatedAt: now,
    payloadDigestSha256: 'c'.repeat(64),
    signature: { algorithm: 'Ed25519', keyId: 'hexdns-v1', digestSha256: 'c'.repeat(64), value: 'y'.repeat(86) },
    projectionScope: null,
    data: {
      records: [{
        owner: 'finance.campus.internal.',
        fqdn: 'finance.campus.internal.',
        type: 'A',
        recordType: 'A',
        ttl: 60,
        values: ['10.60.10.20'],
        canonicalRRset: ['10.60.10.20'],
        state: 'authoritatively_observed',
        sourceApplicationId: applicationId,
        applicationId,
        applicationGeneration: '4',
        changeId: 'dns-change-4',
        sourceGeneration: 11,
        publicationStatus: 'independently_observed',
        observedStateStatus: 'converged',
        observationTimestamp: now,
        authoritativeVerificationStatus: 'observed',
        driftState: 'none',
        degraded: false,
        failureState: '',
        removed: false,
        tombstone: null,
        auditEvidenceReference: 'dns-change:4',
      }],
      resolverViews: [],
    },
  };
}

function applicationProjection(snapshot: IntegrationSnapshotRecord): JsonObject {
  return (snapshot.data.applications as JsonObject[])[0]!;
}
