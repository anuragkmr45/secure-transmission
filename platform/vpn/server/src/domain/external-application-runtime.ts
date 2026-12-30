import { isIP } from 'node:net';
import { isRecord } from '../errors.js';
import type { Application, IntegrationSnapshotRecord } from '../types.js';

export interface ExternalApplicationRuntimeRequirements {
  requireHexShield: boolean;
  requireHexDns: boolean;
  maximumSnapshotAgeSeconds: number;
}

export interface ExternalApplicationRuntimeSnapshots {
  hexshield: IntegrationSnapshotRecord | null;
  hexdns: IntegrationSnapshotRecord | null;
}

export interface ExternalApplicationRuntimeReadiness {
  ready: boolean;
  code: string;
  revalidationDeadlineMs: number;
  hexshieldGeneration: number | null;
  hexdnsGeneration: number | null;
}

interface HexShieldApplicationAuthority {
  applicationGeneration: number;
  revalidationDeadlineMs: number;
}

export function externalApplicationRuntimeReadiness(
  application: Application,
  requirements: ExternalApplicationRuntimeRequirements | undefined,
  snapshots: ExternalApplicationRuntimeSnapshots,
  evaluatedAtMs: number,
): ExternalApplicationRuntimeReadiness {
  if (!requirements || (!requirements.requireHexShield && !requirements.requireHexDns)) {
    return ready(Number.POSITIVE_INFINITY, null, null);
  }
  if (!Number.isSafeInteger(evaluatedAtMs) || evaluatedAtMs < 0) {
    return denied('EXTERNAL_RUNTIME_CLOCK_INVALID');
  }

  let deadline = Number.POSITIVE_INFINITY;
  let hexshield: HexShieldApplicationAuthority | null = null;
  if (requirements.requireHexShield) {
    const freshness = snapshotFreshness(
      snapshots.hexshield,
      'hexshield',
      requirements.maximumSnapshotAgeSeconds,
      evaluatedAtMs,
    );
    if (!freshness.ready) return denied(freshness.code);
    deadline = Math.min(deadline, freshness.deadlineMs);
    const projected = hexShieldApplicationAuthority(
      application,
      snapshots.hexshield!,
      evaluatedAtMs,
      requirements.maximumSnapshotAgeSeconds * 1000,
    );
    if (!projected.ready) return denied(projected.code);
    hexshield = projected.application;
    deadline = Math.min(deadline, hexshield.revalidationDeadlineMs);
  }

  if (requirements.requireHexDns) {
    if (!hexshield) return denied('HEXDNS_REQUIRES_HEXSHIELD_AUTHORITY');
    const freshness = snapshotFreshness(
      snapshots.hexdns,
      'hexdns',
      requirements.maximumSnapshotAgeSeconds,
      evaluatedAtMs,
    );
    if (!freshness.ready) return denied(freshness.code);
    deadline = Math.min(deadline, freshness.deadlineMs);
    const dns = hexDnsApplicationAuthority(
      application, hexshield, snapshots.hexdns!, evaluatedAtMs, requirements.maximumSnapshotAgeSeconds * 1000,
    );
    if (!dns.ready) return denied(dns.code);
    deadline = Math.min(deadline, dns.deadlineMs);
  }

  return ready(
    deadline,
    snapshots.hexshield?.sourceGeneration ?? null,
    snapshots.hexdns?.sourceGeneration ?? null,
  );
}

function snapshotFreshness(
  snapshot: IntegrationSnapshotRecord | null,
  source: 'hexdns' | 'hexshield',
  maximumAgeSeconds: number,
  evaluatedAtMs: number,
): { ready: true; deadlineMs: number } | { ready: false; code: string } {
  const label = source.toUpperCase();
  if (!snapshot || snapshot.source !== source) return { ready: false, code: `${label}_SNAPSHOT_MISSING` };
  const updatedAtMs = Date.parse(snapshot.updatedAt);
  const observedAtMs = Date.parse(snapshot.observedAt);
  if (
    !Number.isFinite(updatedAtMs)
    || !Number.isFinite(observedAtMs)
    || updatedAtMs > evaluatedAtMs + 60_000
    || observedAtMs > evaluatedAtMs + 60_000
  ) {
    return { ready: false, code: `${label}_SNAPSHOT_TIME_INVALID` };
  }
  const ageDeadline = Math.min(updatedAtMs, observedAtMs) + maximumAgeSeconds * 1000;
  const validityDeadline = snapshot.validUntil ? Date.parse(snapshot.validUntil) : Number.POSITIVE_INFINITY;
  const deadlineMs = Math.min(ageDeadline, validityDeadline);
  if (!Number.isFinite(deadlineMs) || deadlineMs <= evaluatedAtMs) {
    return { ready: false, code: `${label}_SNAPSHOT_STALE` };
  }
  return { ready: true, deadlineMs };
}

function hexShieldApplicationAuthority(
  application: Application,
  snapshot: IntegrationSnapshotRecord,
  evaluatedAtMs: number,
  maximumEvidenceAgeMs: number,
): { ready: true; application: HexShieldApplicationAuthority } | { ready: false; code: string } {
  if (snapshot.schemaVersion !== 2) {
    return { ready: false, code: 'HEXSHIELD_SCHEMA_UNSUPPORTED' };
  }
  const scope = snapshot.projectionScope;
  if (!isRecord(scope) || !Array.isArray(scope.applicationIds) || !scope.applicationIds.includes(application.id)) {
    return { ready: false, code: 'HEXSHIELD_APPLICATION_OUT_OF_SCOPE' };
  }
  const applications = snapshot.data.applications;
  const tombstones = snapshot.data.tombstones;
  if (!Array.isArray(applications) || !Array.isArray(tombstones)) {
    return { ready: false, code: 'HEXSHIELD_PROJECTION_INVALID' };
  }
  if (tombstones.some((value) => isRecord(value) && value.applicationId === application.id)) {
    return { ready: false, code: 'HEXSHIELD_APPLICATION_RETIRED' };
  }
  const matches: Record<string, unknown>[] = [];
  for (const value of applications) {
    if (isRecord(value) && value.applicationId === application.id) matches.push(value);
  }
  if (matches.length !== 1) {
    return { ready: false, code: matches.length === 0 ? 'HEXSHIELD_APPLICATION_MISSING' : 'HEXSHIELD_APPLICATION_DUPLICATE' };
  }
  const projected = matches[0]!;
  if (!application.deployment_change_id || application.approved_deployment_generation == null) {
    return { ready: false, code: 'HEXSHIELD_APPLICATION_GENERATION_UNBOUND' };
  }
  const generation = projected.applicationGeneration;
  if (
    typeof generation !== 'number'
    || !Number.isSafeInteger(generation)
    || generation < 1
    || projected.generation !== generation
    || generation !== application.approved_deployment_generation
    || generation !== application.deployment_high_water
  ) {
    return { ready: false, code: 'HEXSHIELD_APPLICATION_GENERATION_INVALID' };
  }
  if (
    projected.state !== 'active'
    || projected.retirement === null
    || !isRecord(projected.retirement)
    || projected.retirement.status !== 'none'
  ) {
    return { ready: false, code: 'HEXSHIELD_APPLICATION_NOT_ACTIVE' };
  }
  if (
    projected.fqdn !== application.fqdn.toLowerCase()
    || projected.vip !== application.vip_address
    || projected.listenerProtocol !== 'tls'
    || projected.listenerPort !== application.listener_port
  ) {
    return { ready: false, code: 'HEXSHIELD_LISTENER_MISMATCH' };
  }
  if (typeof projected.proxyIdentity !== 'string' || projected.proxyIdentity.length < 1) {
    return { ready: false, code: 'HEXSHIELD_PROXY_IDENTITY_INVALID' };
  }
  if (!hexShieldRouteReady(projected.route, application.fqdn.toLowerCase(), generation)) {
    return { ready: false, code: 'HEXSHIELD_ROUTE_NOT_READY' };
  }
  if (!hexShieldCertificateReady(
    projected.certificate,
    generation,
    application.certificate_profile,
    evaluatedAtMs,
  )) {
    return { ready: false, code: 'HEXSHIELD_CERTIFICATE_NOT_READY' };
  }
  if (!hexShieldActivationReady(projected.activationEvidence, evaluatedAtMs, maximumEvidenceAgeMs)) {
    return { ready: false, code: 'HEXSHIELD_ACTIVATION_EVIDENCE_INCOMPLETE' };
  }
  if (!hexShieldBackendsReady(projected.backends, application, evaluatedAtMs, maximumEvidenceAgeMs)) {
    return { ready: false, code: 'HEXSHIELD_BACKEND_NOT_HEALTHY' };
  }
  if (!hexShieldChangeReady(projected.change, generation, evaluatedAtMs, maximumEvidenceAgeMs)) {
    return { ready: false, code: 'HEXSHIELD_CHANGE_EVIDENCE_INVALID' };
  }
  const revalidationDeadlineMs = hexShieldEvidenceDeadline(projected, maximumEvidenceAgeMs);
  if (!Number.isFinite(revalidationDeadlineMs) || revalidationDeadlineMs <= evaluatedAtMs) {
    return { ready: false, code: 'HEXSHIELD_EVIDENCE_DEADLINE_INVALID' };
  }
  return { ready: true, application: { applicationGeneration: generation, revalidationDeadlineMs } };
}

function hexShieldEvidenceDeadline(projected: Record<string, unknown>, maximumEvidenceAgeMs: number): number {
  const certificate = projected.certificate as Record<string, unknown>;
  const activation = projected.activationEvidence as Record<string, unknown>;
  const change = projected.change as Record<string, unknown>;
  const backends = projected.backends as Record<string, unknown>[];
  return Math.min(
    Date.parse(String(certificate.notAfter)),
    Date.parse(String(activation.observedAt)) + maximumEvidenceAgeMs,
    Date.parse(String(change.observedAt)) + maximumEvidenceAgeMs,
    ...backends.map((backend) => (
      Date.parse(String((backend.health as Record<string, unknown>).observedAt)) + maximumEvidenceAgeMs
    )),
  );
}

function hexShieldRouteReady(value: unknown, fqdn: string, generation: number): boolean {
  if (
    !isRecord(value)
    || !Array.isArray(value.hostSni)
    || value.hostSni.length !== 1
    || value.hostSni[0] !== fqdn
  ) return false;
  if (
    value.desiredGeneration !== generation
    || value.deployedGeneration !== generation
    || value.configuredGeneration !== generation
    || value.ack !== true
    || value.nack !== false
  ) return false;
  return runtimePlaneReady(value.xds, generation) && runtimePlaneReady(value.sds, generation);
}

function runtimePlaneReady(value: unknown, generation: number): boolean {
  return isRecord(value)
    && value.desiredGeneration === generation
    && value.acknowledged === true
    && typeof value.desiredVersion === 'string'
    && value.desiredVersion.length > 0
    && value.deliveredVersion === value.desiredVersion
    && value.ackVersion === value.desiredVersion
    && value.lastKnownGoodVersion === value.desiredVersion
    && value.nackVersion === null
    && value.nackCode === null;
}

function hexShieldCertificateReady(
  value: unknown,
  generation: number,
  expectedProfile: string,
  evaluatedAtMs: number,
): boolean {
  if (!isRecord(value)) return false;
  const notBeforeMs = typeof value.notBefore === 'string' ? Date.parse(value.notBefore) : Number.NaN;
  const notAfterMs = typeof value.notAfter === 'string' ? Date.parse(value.notAfter) : Number.NaN;
  return typeof value.leafFingerprint === 'string'
    && /^sha256:[a-f0-9]{64}$/u.test(value.leafFingerprint)
    && value.profile === expectedProfile
    && typeof value.chainProfileId === 'string'
    && value.chainProfileId.length > 0
    && (value.state === 'issued' || value.state === 'deployed')
    && value.revocation === 'not_revoked'
    && value.currentGeneration === generation
    && Number.isFinite(notBeforeMs)
    && notBeforeMs <= evaluatedAtMs
    && Number.isFinite(notAfterMs)
    && notAfterMs > evaluatedAtMs;
}

function hexShieldActivationReady(value: unknown, evaluatedAtMs: number, maximumAgeMs: number): boolean {
  return isRecord(value)
    && value.dnsObserved === true
    && value.certificateHealthy === true
    && value.routeAcked === true
    && value.sdsAcked === true
    && value.backendHealthy === true
    && value.probePassed === true
    && freshEvidenceTime(value.observedAt, evaluatedAtMs, maximumAgeMs)
    && typeof value.evidenceReference === 'string'
    && value.evidenceReference.length > 0;
}

function hexShieldBackendsReady(
  value: unknown,
  application: Application,
  evaluatedAtMs: number,
  maximumAgeMs: number,
): boolean {
  if (!Array.isArray(value) || value.length !== application.backends.length || value.length === 0) return false;
  const expectedTuples = new Set(application.backends.map((backend) => (
    `${backend.host}|${backend.port}|${backend.protocol}`
  )));
  const projectedTuples = new Set<string>();
  for (const backend of value) {
    if (!isRecord(backend) || !isRecord(backend.health)) return false;
    const tuple = `${String(backend.host)}|${String(backend.port)}|${String(backend.protocol)}`;
    if (
      !expectedTuples.has(tuple)
      || projectedTuples.has(tuple)
      || typeof backend.backendId !== 'string'
      || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(backend.backendId)
      || typeof backend.expectedIdentity !== 'string'
      || backend.expectedIdentity.length < 1
      || typeof backend.mtlsProfile !== 'string'
      || backend.mtlsProfile.length < 1
      || typeof backend.trustProfile !== 'string'
      || backend.trustProfile.length < 1
      || (application.tls_mode === 'mtls' && backend.mtlsProfile === 'none')
      || (application.tls_mode !== 'mtls' && backend.mtlsProfile !== 'none')
      || backend.health.status !== 'healthy'
      || !freshEvidenceTime(backend.health.observedAt, evaluatedAtMs, maximumAgeMs)
      || typeof backend.health.evidenceReference !== 'string'
      || backend.health.evidenceReference.length < 1
    ) return false;
    projectedTuples.add(tuple);
  }
  return projectedTuples.size === expectedTuples.size;
}

function hexShieldChangeReady(
  value: unknown,
  generation: number,
  evaluatedAtMs: number,
  maximumAgeMs: number,
): boolean {
  return isRecord(value)
    && value.generation === generation
    && value.status === 'active'
    && freshEvidenceTime(value.observedAt, evaluatedAtMs, maximumAgeMs)
    && typeof value.correlationId === 'string'
    && value.correlationId.length > 0
    && value.correlationId !== 'none';
}

function freshEvidenceTime(value: unknown, evaluatedAtMs: number, maximumAgeMs: number): boolean {
  if (typeof value !== 'string') return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed)
    && parsed <= evaluatedAtMs + 60_000
    && parsed + maximumAgeMs > evaluatedAtMs;
}

function hexDnsApplicationAuthority(
  application: Application,
  hexshield: HexShieldApplicationAuthority,
  snapshot: IntegrationSnapshotRecord,
  evaluatedAtMs: number,
  maximumAgeMs: number,
): { ready: true; deadlineMs: number } | { ready: false; code: string } {
  if (snapshot.schemaVersion !== 1) return { ready: false, code: 'HEXDNS_SCHEMA_UNSUPPORTED' };
  const records = snapshot.data.records;
  if (!Array.isArray(records)) return { ready: false, code: 'HEXDNS_PROJECTION_INVALID' };
  const fqdn = `${application.fqdn.toLowerCase().replace(/\.$/u, '')}.`;
  const recordType = application.vip_address && isIP(application.vip_address) === 6 ? 'AAAA' : 'A';
  const matches: Record<string, unknown>[] = [];
  for (const value of records) {
    if (
      isRecord(value)
      && value.applicationId === application.id
      && canonicalDnsName(value.fqdn ?? value.owner) === fqdn
      && (value.recordType ?? value.type) === recordType
    ) {
      matches.push(value);
    }
  }
  if (matches.length !== 1) {
    return { ready: false, code: matches.length === 0 ? 'HEXDNS_APPLICATION_RECORD_MISSING' : 'HEXDNS_APPLICATION_RECORD_DUPLICATE' };
  }
  const record = matches[0]!;
  const values = record.canonicalRRset ?? record.values;
  if (
    record.applicationGeneration !== String(hexshield.applicationGeneration)
    || record.state !== 'authoritatively_observed'
    || record.authoritativeVerificationStatus !== 'observed'
    || record.publicationStatus !== 'independently_observed'
    || !['converged', 'matched'].includes(String(record.observedStateStatus).toLowerCase())
    || !['in_sync', 'none', 'no_drift'].includes(String(record.driftState).toLowerCase())
    || record.degraded !== false
    || record.failureState !== ''
    || record.removed !== false
    || record.tombstone !== null
    || !Array.isArray(values)
    || values.length !== 1
    || values[0] !== application.vip_address
  ) {
    return { ready: false, code: 'HEXDNS_APPLICATION_RECORD_NOT_LIVE' };
  }
  // The v1 envelope's receipt time is not proof of a fresh authoritative observation.
  const observation = record.observationTimestamp;
  if (typeof observation !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/u.test(observation)) {
    return { ready: false, code: 'HEXDNS_OBSERVATION_TIME_INVALID' };
  }
  const observedAtMs = Date.parse(observation);
  if (!Number.isFinite(observedAtMs) || observedAtMs > evaluatedAtMs) {
    return { ready: false, code: 'HEXDNS_OBSERVATION_TIME_INVALID' };
  }
  const deadlineMs = observedAtMs + maximumAgeMs;
  if (deadlineMs <= evaluatedAtMs) return { ready: false, code: 'HEXDNS_OBSERVATION_STALE' };
  return { ready: true, deadlineMs };
}

function canonicalDnsName(value: unknown): string | null {
  if (typeof value !== 'string' || value.length < 2 || value.length > 254) return null;
  return `${value.toLowerCase().replace(/\.$/u, '')}.`;
}

function ready(
  revalidationDeadlineMs: number,
  hexshieldGeneration: number | null,
  hexdnsGeneration: number | null,
): ExternalApplicationRuntimeReadiness {
  return {
    ready: true,
    code: 'EXTERNAL_RUNTIME_READY',
    revalidationDeadlineMs,
    hexshieldGeneration,
    hexdnsGeneration,
  };
}

function denied(code: string): ExternalApplicationRuntimeReadiness {
  return {
    ready: false,
    code,
    revalidationDeadlineMs: 0,
    hexshieldGeneration: null,
    hexdnsGeneration: null,
  };
}
