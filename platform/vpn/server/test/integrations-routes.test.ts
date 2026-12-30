import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { hashOpaqueToken } from '../src/auth/crypto.js';
import { canonicalJson, sha256 } from '../src/audit/canonical.js';
import { AuditService } from '../src/audit/service.js';
import { buildApp } from '../src/app.js';
import type { AppConfig } from '../src/config.js';
import type {
  CreateIntegrationEventInput,
  CreateIntegrationWebhookSubscriptionInput,
  ReplaceIntegrationWebhookSubscriptionInput,
  UpsertIntegrationSnapshotInput,
} from '../src/store/types.js';
import type {
  AuditInput,
  IntegrationEventRecord,
  IntegrationSnapshotRecord,
  IntegrationSourceStatus,
  IntegrationWebhookSubscription,
  JsonObject,
  Page,
  ServiceTokenRecord,
} from '../src/types.js';
import type { ControlPlaneStore } from '../src/store/types.js';

const sessionSecret = 'session-secret-with-at-least-32-bytes';
const serviceToken = 'service_token_' + 'y'.repeat(43);
const now = '2026-07-27T00:00:00.000Z';

function config(): AppConfig {
  return {
    env: 'test',
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',
    trustProxy: false,
    cookieSecure: false,
    sessionTtlSeconds: 3600,
    sessionSecret,
    fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
    migrationsDir: join(process.cwd(), 'migrations'),
    publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null,
    releaseArtifactSigning: { format: 'legacy' },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
}

function servicePrincipal(permissions: string[]): ServiceTokenRecord & { active: boolean } {
  return {
    id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    name: 'hexshield-integration',
    roles: [],
    permissions,
    gateway_id: null,
    mtls_certificate_thumbprint_sha256: 'ab'.repeat(32),
    expires_at: new Date(Date.now() + 3_600_000).toISOString(),
    last_used_at: null,
    revoked_at: null,
    created_by: null,
    created_at: now,
    active: true,
  };
}

function dependencies(permissions: string[] = ['integrations:read', 'integrations:write', 'integrations:webhooks:manage']) {
  const store = new RecordingIntegrationStore(servicePrincipal(permissions));
  const appConfig = config();
  const typedStore = store as RecordingIntegrationStore & ControlPlaneStore;
  return { config: appConfig, store: typedStore, audit: new AuditService(typedStore, appConfig.fieldEncryptionKey) };
}

describe('integration contract routes', () => {
  it('publishes capabilities only to integration-readable principals', async () => {
    const app = await buildApp(dependencies(['integrations:read']));

    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/integrations/capabilities',
      headers: { authorization: `Bearer ${serviceToken}` },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().supportedSources).toEqual(['hexdns', 'hexshield']);
    expect(response.json().forbiddenMaterial).toContain('raw seed');
    expect(response.json().inbound).toMatchObject({
      mode: 'disabled_for_polling_owned_sources',
      pollingOwnedSources: ['hexdns', 'hexshield'],
      events: { enabled: false },
      snapshots: { enabled: false },
    });
    await app.close();
  });

  it('denies generic event and snapshot writes for both polling-owned sources', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    for (const source of ['hexdns', 'hexshield'] as const) {
      const event = await app.inject({
        method: 'POST',
        url: '/api/v1/integrations/events',
        headers: { authorization: `Bearer ${serviceToken}` },
        payload: integrationEvent({ source }),
      });
      const snapshot = await app.inject({
        method: 'PUT',
        url: `/api/v1/integrations/snapshots/${source}`,
        headers: { authorization: `Bearer ${serviceToken}` },
        payload: integrationSnapshot({ source }),
      });

      expect(event.statusCode).toBe(409);
      expect(event.json().error.code).toBe('INTEGRATION_INBOUND_SOURCE_POLLING_OWNED');
      expect(snapshot.statusCode).toBe(409);
      expect(snapshot.json().error.code).toBe('INTEGRATION_INBOUND_SOURCE_POLLING_OWNED');
    }
    expect(deps.store.events).toHaveLength(0);
    await app.close();
  });

  it('requires integrations:write before returning the polling-only denial', async () => {
    const app = await buildApp(dependencies(['integrations:read']));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/integrations/events',
      headers: { authorization: `Bearer ${serviceToken}` },
      payload: integrationEvent(),
    });

    expect(response.statusCode).toBe(403);
    await app.close();
  });

  it('advertises the key lifecycle schema but fails closed until signed HexDNS source trust is commissioned', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const data = {
      contractVersion: 1,
      provider: 'hexdns',
      custody: 'external-provider',
      exportable: false,
      keyId: 'hexdns-tunnel-assertion-2026-08',
      rotationId: 'rotation-2026-08',
      purpose: 'tunnel-assertion-signing',
      algorithm: 'Ed25519',
      state: 'staged',
      publicKeyFingerprintSha256: 'a'.repeat(64),
      notBefore: '2026-08-08T00:00:00.000Z',
      notAfter: '2026-11-08T00:00:00.000Z',
    };
    const digest = sha256(canonicalJson(data));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/integrations/events',
      headers: { authorization: `Bearer ${serviceToken}` },
      payload: integrationEvent({
        source: 'hexdns',
        type: 'key.lifecycle',
        aggregateId: data.keyId,
        data,
        payloadDigestSha256: digest,
        signature: { algorithm: 'external', keyId: 'hexdns-current', digestSha256: digest },
      }),
    });
    const capabilities = await app.inject({
      method: 'GET',
      url: '/api/v1/integrations/capabilities',
      headers: { authorization: `Bearer ${serviceToken}` },
    });

    expect(response.statusCode).toBe(503);
    expect(response.json().error.code).toBe('KEY_LIFECYCLE_INTAKE_NOT_COMMISSIONED');
    expect(deps.store.events).toHaveLength(0);
    expect(capabilities.json().eventTypes).not.toContain('key.lifecycle');
    expect(capabilities.json().provisionalEventTypes).toContain('key.lifecycle');
    expect(capabilities.json().keyLifecycle.intake).toBe('disabled_pending_signed_source_contract');
    await app.close();
  });

  it('does not let self-computed digest metadata bypass polling ownership', async () => {
    const app = await buildApp(dependencies());
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/integrations/events',
      headers: { authorization: `Bearer ${serviceToken}` },
      payload: integrationEvent({ payloadDigestSha256: '0'.repeat(64) }),
    });

    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('INTEGRATION_INBOUND_SOURCE_POLLING_OWNED');
    await app.close();
  });

  it('never advances source high-water state through the disabled inbound routes', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'POST',
      url: '/api/v1/integrations/events',
      headers: { authorization: `Bearer ${serviceToken}` },
      payload: integrationEvent({ generation: 42 }),
    });
    expect(first.statusCode).toBe(409);

    const staleEvent = await app.inject({
      method: 'POST',
      url: '/api/v1/integrations/events',
      headers: { authorization: `Bearer ${serviceToken}` },
      payload: integrationEvent({
        eventId: '39a3e68d-6ae5-43f7-8b5e-a2f4591c6b10',
        aggregateVersion: 41,
        generation: 41,
      }),
    });
    const staleSnapshot = await app.inject({
      method: 'PUT',
      url: '/api/v1/integrations/snapshots/hexshield',
      headers: { authorization: `Bearer ${serviceToken}` },
      payload: integrationSnapshot({ sourceGeneration: 41 }),
    });

    expect(staleEvent.statusCode).toBe(409);
    expect(staleEvent.json().error.code).toBe('INTEGRATION_INBOUND_SOURCE_POLLING_OWNED');
    expect(staleSnapshot.statusCode).toBe(409);
    expect(staleSnapshot.json().error.code).toBe('INTEGRATION_INBOUND_SOURCE_POLLING_OWNED');
    expect(deps.store.events).toHaveLength(0);
    expect((await deps.store.getIntegrationSourceStatus('hexshield')).highWaterGeneration).toBe(0);
    await app.close();
  });

  it('records named, secret-safe audit evidence for every webhook subscription mutation', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const headers = { authorization: `Bearer ${serviceToken}` };
    const created = await app.inject({
      method: 'POST',
      url: '/api/v1/integrations/webhook-subscriptions',
      headers,
      payload: {
        source: 'hexdns',
        url: 'https://hooks.example.test/private/callback?credential=must-not-be-audited',
        eventTypes: ['dns.published'],
        signingKeyId: 'hexdns-webhook-v1',
        mtlsIdentity: 'spiffe://example.test/hexdns-webhook',
      },
    });
    expect(created.statusCode).toBe(201);

    const id = created.json().id as string;
    const updated = await app.inject({
      method: 'PATCH',
      url: `/api/v1/integrations/webhook-subscriptions/${id}`,
      headers,
      payload: {
        expectedVersion: 1,
        status: 'active',
        eventTypes: ['dns.published', 'dns.drift_detected'],
      },
    });
    expect(updated.statusCode).toBe(200);

    const deleted = await app.inject({
      method: 'DELETE',
      url: `/api/v1/integrations/webhook-subscriptions/${id}`,
      headers,
    });
    expect(deleted.statusCode).toBe(204);

    expect(deps.store.audits.map((event) => event.action)).toEqual([
      'integration.webhook_subscription.create',
      'integration.webhook_subscription.update',
      'integration.webhook_subscription.delete',
    ]);
    expect(deps.store.audits.every((event) => event.actor_type === 'service')).toBe(true);
    expect(deps.store.audits.every((event) => event.actor_id === servicePrincipal([]).id)).toBe(true);
    expect(deps.store.audits[0]?.details).toMatchObject({
      source: 'hexdns',
      endpoint_origin: 'https://hooks.example.test',
      event_type_count: 1,
      mtls_identity_configured: true,
    });
    expect(JSON.stringify(deps.store.audits)).not.toContain('must-not-be-audited');
    expect(JSON.stringify(deps.store.audits)).not.toContain('spiffe://example.test/hexdns-webhook');
    await app.close();
  });

  it('does not commit a success audit when a webhook version check fails', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const headers = { authorization: `Bearer ${serviceToken}` };
    const created = await app.inject({
      method: 'POST',
      url: '/api/v1/integrations/webhook-subscriptions',
      headers,
      payload: {
        source: 'hexshield',
        url: 'https://hooks.example.test/callback',
        eventTypes: ['application.activated'],
        signingKeyId: 'hexshield-webhook-v1',
        mtlsIdentity: 'spiffe://example.test/hexshield-webhook',
      },
    });
    const response = await app.inject({
      method: 'PATCH',
      url: `/api/v1/integrations/webhook-subscriptions/${created.json().id as string}`,
      headers,
      payload: { expectedVersion: 2, status: 'active' },
    });

    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('VERSION_CONFLICT');
    expect(deps.store.audits.map((event) => event.action)).toEqual([
      'integration.webhook_subscription.create',
    ]);
    await app.close();
  });

  it('does not delete or audit success when a webhook changes during deletion', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const headers = { authorization: `Bearer ${serviceToken}` };
    const created = await app.inject({
      method: 'POST',
      url: '/api/v1/integrations/webhook-subscriptions',
      headers,
      payload: {
        source: 'hexdns',
        url: 'https://hooks.example.test/callback',
        eventTypes: ['dns.published'],
        signingKeyId: 'hexdns-webhook-v1',
        mtlsIdentity: 'spiffe://example.test/hexdns-webhook',
      },
    });
    deps.store.forceDeleteVersionConflict = true;

    const response = await app.inject({
      method: 'DELETE',
      url: `/api/v1/integrations/webhook-subscriptions/${created.json().id as string}`,
      headers,
    });

    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('VERSION_CONFLICT');
    expect(deps.store.audits.map((event) => event.action)).toEqual([
      'integration.webhook_subscription.create',
    ]);
    expect((await deps.store.listIntegrationWebhookSubscriptions()).total).toBe(1);
    await app.close();
  });
});

function integrationEvent(overrides: Record<string, unknown> = {}) {
  const data = (overrides.data ?? {
    fqdn: 'finance.campus.internal',
    vip: '10.60.10.20',
    listenerPort: 443,
    certificateFingerprint: 'SHA256:REDACTED',
  }) as JsonObject;
  return {
    eventId: '2b1d55e8-6ad3-4a1c-8ce3-9b2aa5a4f4c1',
    source: 'hexshield',
    type: 'application.activated',
    schemaVersion: 1,
    aggregateId: 'finance-portal',
    aggregateVersion: 42,
    generation: 42,
    correlationId: 'CHG-2026-0042',
    eventAt: now,
    validFrom: now,
    payloadDigestSha256: sha256(canonicalJson(data)),
    signature: {
      algorithm: 'external',
      keyId: 'hexshield-signing-v1',
      digestSha256: sha256(canonicalJson(data)),
    },
    data,
    ...overrides,
  };
}

function integrationSnapshot(overrides: Record<string, unknown> = {}) {
  const data = (overrides.data ?? {
    applications: [
      { id: 'finance-portal', generation: 42, state: 'active' },
    ],
  }) as JsonObject;
  return {
    source: 'hexshield',
    schemaVersion: 1,
    sourceGeneration: 42,
    observedAt: now,
    payloadDigestSha256: sha256(canonicalJson(data)),
    signature: {
      algorithm: 'external',
      keyId: 'hexshield-signing-v1',
      digestSha256: sha256(canonicalJson(data)),
    },
    data,
    ...overrides,
  };
}

class RecordingIntegrationStore implements Partial<ControlPlaneStore> {
  public readonly events: IntegrationEventRecord[] = [];
  public readonly audits: AuditInput[] = [];
  public forceDeleteVersionConflict = false;
  private readonly statuses = new Map<string, IntegrationSourceStatus>();
  private readonly subscriptions: IntegrationWebhookSubscription[] = [];

  constructor(private readonly token: ServiceTokenRecord & { active: boolean }) {}

  async close(): Promise<void> {}
  async ping(): Promise<boolean> { return true; }
  async getAppliedMigrations(): Promise<Record<string, string>> { return {}; }

  async findServiceTokenByHash(input: string) {
    return input === hashOpaqueToken(serviceToken, sessionSecret) ? this.token : null;
  }

  async touchServiceToken(): Promise<void> {}

  async auditedMutation<T>(
    input: AuditInput,
    _hmacKey: string,
    operation: (transaction: ControlPlaneStore) => Promise<T>,
  ): Promise<T> {
    const result = await operation(this as unknown as ControlPlaneStore);
    this.audits.push(input);
    return result;
  }

  async createIntegrationEvent(input: CreateIntegrationEventInput): Promise<IntegrationEventRecord> {
    const existing = this.events.find((event) => event.eventId === input.eventId);
    if (existing) return existing;
    const event: IntegrationEventRecord = {
      eventId: input.eventId,
      source: input.source,
      type: input.type,
      schemaVersion: input.schemaVersion,
      aggregateId: input.aggregateId,
      aggregateVersion: input.aggregateVersion,
      generation: input.generation,
      correlationId: input.correlationId,
      changeId: input.changeId,
      eventAt: input.eventAt,
      validFrom: input.validFrom,
      validUntil: input.validUntil,
      payloadDigestSha256: input.payloadDigestSha256,
      signature: input.signature as never,
      data: input.data,
      receivedAt: now,
    };
    this.events.push(event);
    this.statuses.set(input.source, {
      source: input.source,
      status: 'healthy',
      highWaterGeneration: input.generation,
      lastEventId: input.eventId,
      lastEventAt: input.eventAt,
      lastSnapshotGeneration: null,
      lastSnapshotAt: null,
      deadLetterCount: 0,
      lastErrorCode: null,
      updatedAt: now,
    });
    return event;
  }

  async upsertIntegrationSnapshot(input: UpsertIntegrationSnapshotInput): Promise<IntegrationSnapshotRecord> {
    this.statuses.set(input.source, {
      source: input.source,
      status: 'healthy',
      highWaterGeneration: input.sourceGeneration,
      lastEventId: null,
      lastEventAt: null,
      lastSnapshotGeneration: input.sourceGeneration,
      lastSnapshotAt: input.observedAt,
      deadLetterCount: 0,
      lastErrorCode: null,
      updatedAt: now,
    });
    return {
      source: input.source,
      schemaVersion: input.schemaVersion,
      sourceGeneration: input.sourceGeneration,
      observedAt: input.observedAt,
      validUntil: input.validUntil,
      payloadDigestSha256: input.payloadDigestSha256,
      signature: input.signature as never,
      projectionScope: input.projectionScope ?? null,
      data: input.data,
      updatedAt: now,
    };
  }

  async getIntegrationSourceStatus(source: string): Promise<IntegrationSourceStatus> {
    return this.statuses.get(source) ?? {
      source,
      status: 'unknown',
      highWaterGeneration: 0,
      lastEventId: null,
      lastEventAt: null,
      lastSnapshotGeneration: null,
      lastSnapshotAt: null,
      deadLetterCount: 0,
      lastErrorCode: null,
      updatedAt: null,
    };
  }

  async listIntegrationWebhookSubscriptions(): Promise<Page<IntegrationWebhookSubscription>> {
    return { items: this.subscriptions, total: this.subscriptions.length, page: 1, page_size: 25 };
  }

  async createIntegrationWebhookSubscription(input: CreateIntegrationWebhookSubscriptionInput): Promise<IntegrationWebhookSubscription> {
    const item: IntegrationWebhookSubscription = {
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      source: input.source,
      url: input.url,
      eventTypes: input.eventTypes,
      status: 'draft',
      signingKeyId: input.signingKeyId,
      mtlsIdentity: input.mtlsIdentity,
      version: 1,
      createdAt: now,
      updatedAt: now,
    };
    this.subscriptions.push(item);
    return item;
  }

  async getIntegrationWebhookSubscription(id: string): Promise<IntegrationWebhookSubscription | null> {
    return this.subscriptions.find((item) => item.id === id) ?? null;
  }

  async replaceIntegrationWebhookSubscription(
    id: string,
    input: ReplaceIntegrationWebhookSubscriptionInput,
  ): Promise<IntegrationWebhookSubscription | null> {
    const index = this.subscriptions.findIndex((item) => item.id === id && item.version === input.expectedVersion);
    if (index < 0) return null;
    const current = this.subscriptions[index]!;
    const updated = {
      id: current.id,
      createdAt: current.createdAt,
      source: input.source,
      url: input.url,
      eventTypes: input.eventTypes,
      status: input.status,
      signingKeyId: input.signingKeyId,
      mtlsIdentity: input.mtlsIdentity,
      version: input.expectedVersion + 1,
      updatedAt: now,
    };
    this.subscriptions[index] = updated;
    return updated;
  }

  async deleteIntegrationWebhookSubscription(
    id: string,
    expectedVersion?: number,
  ): Promise<boolean> {
    if (this.forceDeleteVersionConflict) return false;
    const index = this.subscriptions.findIndex(
      (item) => item.id === id &&
        (expectedVersion === undefined || item.version === expectedVersion),
    );
    if (index < 0) return false;
    this.subscriptions.splice(index, 1);
    return true;
  }
}
