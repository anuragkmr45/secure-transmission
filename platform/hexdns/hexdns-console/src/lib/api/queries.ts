import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import { apiRequest } from "./client";
import { isApiMode } from "./config";
// eslint-disable-next-line no-restricted-imports -- this adapter is the only runtime mock-data boundary
import * as mock from "@/lib/mock/data";
import { mapMFACredentials, type MFACredential } from "@/lib/mfa-workflow";
import type {
  Alert,
  ApiToken,
  AuditEvent,
  Backup,
  ChangeRequest,
  DnsRecord,
  Health,
  Node,
  NodeRole,
  OssComponent,
  RecordType,
  Risk,
  TsigKey,
  User,
  Zone,
  ZoneStatus,
  ZoneType,
} from "@/lib/mock/types";

/* eslint-disable @typescript-eslint/no-explicit-any */

export function useHexDNSQuery<T, U>(
  queryKey: readonly unknown[],
  path: string,
  mockValue: U,
  map: (value: T) => U,
  options: { enabled?: boolean } = {},
) {
  const apiMode = isApiMode();
  const enabled = options.enabled ?? true;
  const query = useQuery({
    queryKey,
    queryFn: () => apiRequest<T>(path),
    enabled: apiMode && enabled,
    staleTime: 30_000,
    retry: 1,
  });
  return {
    ...query,
    data: apiMode ? (query.data === undefined ? emptyLike(mockValue) : map(query.data)) : mockValue,
    isApiMode: apiMode,
    isMockFallback: !apiMode,
    dataSource: apiMode
      ? !enabled
        ? "api-disabled"
        : query.data === undefined
          ? query.isError
            ? "api-error"
            : "api-loading"
          : "api"
      : "mock",
  };
}

export function useOpsStatus(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, any>(
    ["ops-status"],
    "/api/v1/ops/status",
    mockOpsStatus(),
    (value) => value ?? {},
    options,
  );
}

export function useMetricsSummary(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, any>(
    ["metrics-summary"],
    "/api/v1/ops/metrics-summary",
    {},
    (value) => value ?? {},
    options,
  );
}

export interface OverviewTelemetry {
  manager: Record<string, unknown>;
  dns: {
    qps: number;
    servfailPct: number;
    cacheHitPct: number;
    estimatedTotal: number;
    averageQps: number;
    peakQps: number;
    quality: DNSTelemetryQuality;
  } | null;
  queryVolume: Array<{ hour: string; queries: number | null }>;
  responseCodes: Array<{ code: string; count: number }>;
}

export interface DNSTelemetryQuality {
  status: "GOOD" | "PARTIAL" | "STALE" | "UNAVAILABLE";
  expectedTargets: number;
  reportingTargets: number;
  coveragePercent: number;
  counterResets: number;
  scrapeGaps: number;
  partial: boolean;
  lastSuccessfulSampleAt?: string;
  synchronizationLagSeconds: number;
}

interface DNSTelemetryResponse {
  estimatedTotal: number;
  averageQps: number;
  peakQps: number;
  series: Array<{
    labels: Record<string, string>;
    points: Array<{ timestamp: string; value: number | null }>;
  }>;
  dataQuality: DNSTelemetryQuality;
}

const emptyDNSQuality: DNSTelemetryQuality = {
  status: "UNAVAILABLE",
  expectedTargets: 0,
  reportingTargets: 0,
  coveragePercent: 0,
  counterResets: 0,
  scrapeGaps: 0,
  partial: true,
  synchronizationLagSeconds: 0,
};

export function useOverviewTelemetry(
  options: {
    enabled?: boolean;
    rangeHours?: number;
    from?: string;
    to?: string;
    siteId?: string;
    plane?: "recursive" | "authoritative";
  } = {},
) {
  const query = useMetricsSummary(options);
  const telemetryPath = useMemo(() => {
    const to = options.to ? new Date(options.to) : new Date();
    to.setUTCSeconds(0, 0);
    const from = options.from
      ? new Date(options.from)
      : new Date(to.getTime() - (options.rangeHours ?? 24) * 60 * 60 * 1000);
    const parameters = new URLSearchParams({
      from: from.toISOString(),
      to: to.toISOString(),
      plane: options.plane ?? "recursive",
    });
    if (options.siteId) parameters.set("siteId", options.siteId);
    return parameters.toString();
  }, [options.from, options.plane, options.rangeHours, options.siteId, options.to]);
  const volume = useHexDNSQuery<DNSTelemetryResponse, DNSTelemetryResponse>(
    ["dns-query-volume", telemetryPath],
    `/api/v1/ops/dns/query-volume?${telemetryPath}`,
    mockQueryVolumeTelemetry(),
    mapDNSTelemetry,
    options,
  );
  const rcodes = useHexDNSQuery<DNSTelemetryResponse, DNSTelemetryResponse>(
    ["dns-response-codes", telemetryPath],
    `/api/v1/ops/dns/response-codes?${telemetryPath}`,
    mockResponseCodeTelemetry(),
    mapDNSTelemetry,
    options,
  );
  const cache = useHexDNSQuery<DNSTelemetryResponse, DNSTelemetryResponse>(
    ["dns-cache", telemetryPath],
    `/api/v1/ops/dns/cache?${telemetryPath}`,
    mockCacheTelemetry(),
    mapDNSTelemetry,
    options,
  );
  const volumeData = mapDNSTelemetry(volume.data);
  const responseCodeData = mapDNSTelemetry(rcodes.data);
  const cacheData = mapDNSTelemetry(cache.data);
  const available = volumeData.dataQuality.status !== "UNAVAILABLE" && volumeData.series.length > 0;
  const latestCache = latestTelemetryValue(cacheData);
  const responseCodes = responseCodeData.series.map((series) => ({
    code: series.labels.rcode ?? "OTHER",
    count: latestSeriesValue(series) ?? 0,
  }));
  return {
    ...query,
    isLoading: query.isLoading || volume.isLoading || rcodes.isLoading || cache.isLoading,
    isError: query.isError || volume.isError || rcodes.isError || cache.isError,
    data: {
      manager: query.data ?? {},
      dns: available
        ? {
            qps: latestTelemetryValue(volumeData) ?? 0,
            servfailPct: responseCodePercent(responseCodes, "SERVFAIL"),
            cacheHitPct: (latestCache ?? 0) * 100,
            estimatedTotal: volumeData.estimatedTotal,
            averageQps: volumeData.averageQps,
            peakQps: volumeData.peakQps,
            quality: volumeData.dataQuality,
          }
        : null,
      queryVolume: flattenTelemetryPoints(volumeData),
      responseCodes,
    } satisfies OverviewTelemetry,
  };
}

function mapDNSTelemetry(value: DNSTelemetryResponse): DNSTelemetryResponse {
  return {
    estimatedTotal: Number(value?.estimatedTotal ?? 0),
    averageQps: Number(value?.averageQps ?? 0),
    peakQps: Number(value?.peakQps ?? 0),
    series: Array.isArray(value?.series) ? value.series : [],
    dataQuality: value?.dataQuality ?? emptyDNSQuality,
  };
}

function flattenTelemetryPoints(value: DNSTelemetryResponse) {
  const points = new Map<string, number | null>();
  for (const series of value.series) {
    for (const point of series.points ?? []) {
      if (point.value == null) {
        if (!points.has(point.timestamp)) points.set(point.timestamp, null);
      } else {
        points.set(point.timestamp, (points.get(point.timestamp) ?? 0) + Number(point.value));
      }
    }
  }
  return Array.from(points, ([timestamp, queries]) => ({ hour: timestamp, queries })).sort(
    (left, right) => left.hour.localeCompare(right.hour),
  );
}

function latestSeriesValue(series: DNSTelemetryResponse["series"][number]) {
  return series.points?.at(-1)?.value ?? null;
}
function latestTelemetryValue(value: DNSTelemetryResponse) {
  const values = value.series.map(latestSeriesValue).filter((item): item is number => item != null);
  return values.length ? values.reduce((sum, item) => sum + item, 0) : null;
}
function responseCodePercent(values: Array<{ code: string; count: number }>, code: string) {
  const total = values.reduce((sum, item) => sum + item.count, 0);
  return total > 0 ? ((values.find((item) => item.code === code)?.count ?? 0) / total) * 100 : 0;
}

function mockQuality(): DNSTelemetryQuality {
  return {
    ...emptyDNSQuality,
    status: "GOOD",
    expectedTargets: 3,
    reportingTargets: 3,
    coveragePercent: 100,
    partial: false,
    lastSuccessfulSampleAt: new Date().toISOString(),
  };
}
function mockQueryVolumeTelemetry(): DNSTelemetryResponse {
  return {
    estimatedTotal: mock.queryVolume.reduce((sum, item) => sum + item.queries, 0),
    averageQps: mock.kpi.qps * 1000,
    peakQps: mock.kpi.qps * 1250,
    series: [
      {
        labels: { site_id: "mock-site", plane: "recursive" },
        points: mock.queryVolume.map((item, index) => ({
          timestamp: new Date(
            Date.now() - (mock.queryVolume.length - index) * 3600000,
          ).toISOString(),
          value: item.queries,
        })),
      },
    ],
    dataQuality: mockQuality(),
  };
}
function mockResponseCodeTelemetry(): DNSTelemetryResponse {
  return {
    estimatedTotal: 0,
    averageQps: 0,
    peakQps: 0,
    series: mock.responseCodes.map((item) => ({
      labels: { rcode: item.code },
      points: [{ timestamp: new Date().toISOString(), value: item.count }],
    })),
    dataQuality: mockQuality(),
  };
}
function mockCacheTelemetry(): DNSTelemetryResponse {
  return {
    estimatedTotal: 0,
    averageQps: 0,
    peakQps: 0,
    series: [
      {
        labels: { plane: "recursive" },
        points: [{ timestamp: new Date().toISOString(), value: 0.84 }],
      },
    ],
    dataQuality: mockQuality(),
  };
}

export function useActiveAlerts(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, Alert[]>(
    ["active-alerts"],
    "/api/v1/ops/alerts/active",
    mock.alerts,
    mapAlerts,
    options,
  );
}

export function useZones(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, Zone[]>(["zones"], "/api/v1/zones", mock.zones, mapZones, options);
}

export function useRecords(q = "", options: { enabled?: boolean } = {}) {
  const path = `/api/v1/records/search${q ? `?q=${encodeURIComponent(q)}` : ""}`;
  return useHexDNSQuery<any, DnsRecord[]>(["records", q], path, mock.records, mapRecords, options);
}

export function useZoneRecords(zoneId: string, options: { enabled?: boolean } = {}) {
  const fallback = mock.records.filter((record) => record.zoneId === zoneId);
  return useHexDNSQuery<any, DnsRecord[]>(
    ["zone-records", zoneId],
    `/api/v1/zones/${encodeURIComponent(zoneId)}/records`,
    fallback,
    (value) => mapRecords(value),
    options,
  );
}

export function useNodes(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, Node[]>(["nodes"], "/api/v1/nodes", mock.nodes, mapNodes, options);
}

export interface ResolverPoolMember {
  nodeId: string;
  address?: string;
  priority?: number;
  status?: string;
}

export interface ResolverPool {
  id: string;
  name: string;
  site: string;
  members: ResolverPoolMember[];
  authServers: string[];
  trustedCidrs: string[];
  strictAirgap: boolean;
  status: string;
  createdAt: string;
  updatedAt: string;
}

export interface ResolverPoolRequest {
  name: string;
  site: string;
  members?: ResolverPoolMember[];
  authServers?: string[];
  trustedCidrs?: string[];
  strictAirgap?: boolean;
  status?: string;
}

export function useResolverPools(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, ResolverPool[]>(
    ["resolver-pools"],
    "/api/v1/topology/resolver-pools",
    [],
    mapResolverPools,
    options,
  );
}

export function useCreateResolverPool() {
  return useApiPost<ResolverPoolRequest, ResolverPool>("/api/v1/topology/resolver-pools", [
    ["resolver-pools"],
    ["topology-summary"],
    ["ops-status"],
  ]);
}

export interface ManagerDesiredStateSignature {
  algorithm?: string;
  keyId?: string;
  payloadHash?: string;
  signedAt?: string;
}

export interface ManagerDesiredStateActivationProbe {
  name?: string;
  server?: string;
  port?: number;
  protocol?: "udp" | "tcp";
  queryName?: string;
  queryType?: "A" | "AAAA" | "CNAME" | "TXT";
  expectedRcode?: "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "REFUSED";
  expectedAnswers?: string[];
  timeoutMs?: number;
  required?: boolean;
}

export interface ManagerNodeDesiredState {
  nodeId?: string;
  configVersion?: string;
  roles?: string[];
  site?: string;
  internalZones?: string[];
  trustedCidrs?: string[];
  authServers?: string[];
  resolverPool?: string[];
  activationProbes?: ManagerDesiredStateActivationProbe[];
  strictAirgap?: boolean;
  checksum?: string;
  issuedAt?: string;
  expiresAt?: string;
  payloadHash?: string;
  signature?: ManagerDesiredStateSignature;
}

export interface ManagerNodeHeartbeat {
  activeConfigVersion?: string;
  lastKnownGoodVersion?: string;
  agentVersion?: string;
  diskFreeBytes?: number;
  currentTime?: string;
  warnings?: string[];
  errors?: string[];
  certFingerprint?: string;
  certExpiresAt?: string;
  signatureStatus?: string;
  healthGateStatus?: string;
  serviceReloadStatus?: string;
  rollbackStatus?: string;
  createdAt?: string;
}

export interface ManagerNodeServiceHealth {
  service?: string;
  status?: string;
  detail?: string;
  checkedAt?: string;
}

export interface ManagerNodeHealth {
  heartbeat?: ManagerNodeHeartbeat;
  serviceHealth?: ManagerNodeServiceHealth[];
}

export interface ManagerNodeConfigApply {
  id?: string;
  configVersion?: string;
  status?: string;
  signatureStatus?: string;
  healthGateStatus?: string;
  serviceReloadStatus?: string;
  rollbackStatus?: string;
  validationStatus?: string;
  dnsProbeStatus?: string;
  certFingerprint?: string;
  startedAt?: string;
  finishedAt?: string;
  createdAt?: string;
}

export type ManagerNodeDeliveryStatus =
  | "pending"
  | "claimed"
  | "retry_wait"
  | "delivered"
  | "dead_letter"
  | "superseded";

export interface ManagerNodeDeliveryTask {
  id: string;
  nodeId?: string;
  deliveryId?: string;
  generation?: number;
  status: ManagerNodeDeliveryStatus | string;
  availableAt?: string;
  attemptCount?: number;
  maxAttempts?: number;
  claimExpiresAt?: string;
  lastErrorCode?: string;
  deliveredAt?: string;
  deadLetteredAt?: string;
  supersededAt?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface ManagerNodeCertificateOverlap {
  nodeId?: string;
  fingerprint: string;
  validUntil?: string;
}

export function useNode(id: string, options: { enabled?: boolean } = {}) {
  const fallback = mock.nodes.find((node) => node.id === id || node.hostname === id);
  return useHexDNSQuery<any, Node | undefined>(
    ["node", id],
    `/api/v1/nodes/${encodeURIComponent(id)}`,
    fallback,
    (value) =>
      value && typeof value === "object" && !Array.isArray(value)
        ? mapNodes([value])[0]
        : undefined,
    options,
  );
}

export function useNodeCertificateOverlaps(id: string, options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, ManagerNodeCertificateOverlap[]>(
    ["node-certificate-overlaps", id],
    `/api/v1/nodes/${encodeURIComponent(id)}/certificates/overlaps`,
    [],
    mapNodeCertificateOverlaps,
    options,
  );
}

export function useNodeDesiredStateDeliveries(
  id: string,
  status?: ManagerNodeDeliveryStatus | "all",
  options: { enabled?: boolean } = {},
) {
  const activeStatus = status && status !== "all" ? status : "";
  const path = `/api/v1/nodes/${encodeURIComponent(id)}/desired-state-deliveries${
    activeStatus ? `?status=${encodeURIComponent(activeStatus)}` : ""
  }`;
  return useHexDNSQuery<any, ManagerNodeDeliveryTask[]>(
    ["node-desired-state-deliveries", id, activeStatus || "all"],
    path,
    [],
    mapNodeDeliveryTasks,
    options,
  );
}

export function useNodeDesiredState(id: string, options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, ManagerNodeDesiredState | undefined>(
    ["node-desired-state", id],
    `/api/v1/nodes/${encodeURIComponent(id)}/desired-state`,
    undefined,
    (value) =>
      value && typeof value === "object" && !Array.isArray(value)
        ? (value as ManagerNodeDesiredState)
        : undefined,
    options,
  );
}

export function useNodeHealth(id: string, options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, ManagerNodeHealth | undefined>(
    ["node-health", id],
    `/api/v1/nodes/${encodeURIComponent(id)}/health`,
    undefined,
    (value) =>
      value && typeof value === "object" && !Array.isArray(value)
        ? (value as ManagerNodeHealth)
        : undefined,
    options,
  );
}

export function useNodeConfigApplies(id: string, options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, ManagerNodeConfigApply[]>(
    ["node-config-applies", id],
    `/api/v1/nodes/${encodeURIComponent(id)}/config-applies`,
    [],
    (value) => asArray(value) as ManagerNodeConfigApply[],
    options,
  );
}

export function useChangeRequests(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, ChangeRequest[]>(
    ["change-requests"],
    "/api/v1/change-requests",
    mock.changeRequests,
    mapChangeRequests,
    options,
  );
}

export function useBackups(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, Backup[]>(
    ["backups"],
    "/api/v1/backups",
    mock.backups,
    mapBackups,
    options,
  );
}

export interface SupportBundle {
  id: string;
  at: string;
  reason: string;
  size: string;
  checksum: string;
  path: string;
}

export function useSupportBundles(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, SupportBundle[]>(
    ["support-bundles"],
    "/api/v1/support-bundles",
    [],
    mapSupportBundles,
    options,
  );
}

export function useTopology(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, any>(
    ["topology"],
    "/api/v1/topology",
    {},
    (value) => value ?? {},
    options,
  );
}

export function useTopologyHealth(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, any>(
    ["topology-health"],
    "/api/v1/topology/health",
    {},
    (value) => value ?? {},
    options,
  );
}

export interface ObservedStateObservation {
  source: string;
  role: string;
  rrset: string[];
  ttl: number;
  soaSerial: string;
  rrsetState: string;
  driftState: string;
  dnsdistVipResult: string;
  resolverResult: string;
}

export interface ObservedStateFailure {
  source: string;
  role: string;
  server: string;
  port: number;
  protocol: string;
  message: string;
  observedAt: string;
}

export interface ZoneObservedState {
  id: string;
  zoneId: string;
  zoneName: string;
  fqdn: string;
  recordType: string;
  expectedRRset: string[];
  observedTTL: Record<string, number>;
  rrsetDigest: string;
  zoneDigest: string;
  soaSerial: string;
  convergenceState: string;
  driftState: string;
  dnssecState: string;
  secondaryTransferState: string;
  dnsdistVipResult: string;
  resolverResult: string;
  observationTimestamp: string;
  observations: ObservedStateObservation[];
  failedObservations: ObservedStateFailure[];
}

export interface ResolverCacheInvalidationTask {
  id: string;
  nodeId: string;
  nodeHostname: string;
  status: string;
  attemptCount: number;
  maxAttempts: number;
  lastErrorCode: string;
  observedStateHash: string;
  observedSoaSerial: number;
  rcode: string;
  updatedAt: string;
}

export interface ResolverCacheInvalidationEvent {
  id: string;
  zoneId: string;
  zoneName: string;
  scope: string;
  action: string;
  ownerName: string;
  recordType: string;
  expectedStateHash: string;
  expectedSoaSerial: number;
  clientCacheNotAfter: string;
  aggregateState: string;
  targetCount: number;
  succeededCount: number;
  failedCount: number;
  unsupportedCount: number;
  tasks: ResolverCacheInvalidationTask[];
  createdAt: string;
  updatedAt: string;
}

export function useTopologyObservedStates(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, ZoneObservedState[]>(
    ["topology-observed-state"],
    "/api/v1/topology/observed-state",
    [],
    mapObservedStates,
    options,
  );
}

export function useZoneObservedState(zoneId: string, options: { enabled?: boolean } = {}) {
  const apiMode = isApiMode();
  const enabled = (options.enabled ?? true) && zoneId.trim() !== "";
  const query = useQuery({
    queryKey: ["zone-observed-state", zoneId],
    queryFn: () => apiRequest<any>(`/api/v1/zones/${encodeURIComponent(zoneId)}/observed-state`),
    enabled: apiMode && enabled,
    staleTime: 30_000,
    retry: 1,
  });
  return {
    ...query,
    data: apiMode ? (query.data == null ? null : mapObservedState(query.data)) : null,
    isApiMode: apiMode,
    isMockFallback: !apiMode,
    dataSource: apiMode
      ? !enabled
        ? "api-disabled"
        : query.data === undefined
          ? query.isError
            ? "api-error"
            : "api-loading"
          : "api"
      : "mock",
  };
}

export function useZoneObservedStateHistory(zoneId: string, options: { enabled?: boolean } = {}) {
  const apiMode = isApiMode();
  const enabled = (options.enabled ?? true) && zoneId.trim() !== "";
  return useHexDNSQuery<any, ZoneObservedState[]>(
    ["zone-observed-state-history", zoneId],
    `/api/v1/zones/${encodeURIComponent(zoneId)}/observed-state/history`,
    [],
    mapObservedStates,
    { ...options, enabled: apiMode && enabled },
  );
}

export function useZoneResolverCacheInvalidations(
  zoneId: string,
  options: { enabled?: boolean } = {},
) {
  const enabled = (options.enabled ?? true) && zoneId.trim() !== "";
  return useHexDNSQuery<any, ResolverCacheInvalidationEvent[]>(
    ["zone-resolver-cache-invalidations", zoneId],
    `/api/v1/zones/${encodeURIComponent(zoneId)}/resolver-cache-invalidations`,
    [],
    mapResolverCacheInvalidations,
    { ...options, enabled },
  );
}

export function useReplicationStatus(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, any>(
    ["replication-status"],
    "/api/v1/topology/replication-status",
    {},
    (value) => value ?? {},
    options,
  );
}

export function useTSIGCustodyStatus(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, any>(
    ["tsig-custody"],
    "/api/v1/topology/tsig-keys/custody-status",
    {},
    (value) => value ?? {},
    options,
  );
}

export function useTSIGKeys(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, TsigKey[]>(
    ["tsig-keys"],
    "/api/v1/topology/tsig-keys",
    mock.tsigKeys,
    mapTSIGKeys,
    options,
  );
}

export function useAPITokens(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, ApiToken[]>(
    ["api-tokens"],
    "/api/v1/auth/api-tokens",
    mock.apiTokens,
    mapAPITokens,
    options,
  );
}

export interface SecurityUser {
  id: string;
  username: string;
  displayName: string;
  email: string;
  enabled: boolean;
  status: string;
  roles: string[];
  version: number;
  provisioningState: string;
  identity: {
    provider: string;
    issuer: string;
    subject: string;
  };
  links: Record<string, string>;
}

export interface SecurityRole {
  id: string;
  name: string;
  description: string;
  permissions: string[];
  highPrivilege: boolean;
  assignable: boolean;
  assignmentWarning: string;
  providerRoleExposed: boolean;
}

export function useSecurityUsers(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, SecurityUser[]>(
    ["security-users"],
    "/api/v1/security/users",
    mapMockSecurityUsers(mock.users),
    mapSecurityUsers,
    options,
  );
}

export function useSecurityRoles(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, SecurityRole[]>(
    ["security-roles"],
    "/api/v1/security/roles",
    mockSecurityRoles,
    mapSecurityRoles,
    options,
  );
}

export interface IdentityProvider {
  id: string;
  type: "local" | "ldap" | "oidc" | string;
  name: string;
  enabled: boolean;
  profile: string;
  issuerUrl: string;
  ldapUrl: string;
  baseDn: string;
  bindDn: string;
  groupMappingCount: number;
  status: string;
  warning: string;
  createdAt: string;
}

export interface OIDCIdentityBinding {
  id: string;
  issuer: string;
  subject: string;
  userId: string;
  username: string;
  displayName: string;
  status: string;
  createdAt: string;
  revokedAt?: string;
}

export function useIdentityProviders() {
  return useHexDNSQuery<any, IdentityProvider[]>(
    ["identity-providers"],
    "/api/v1/security/identity/providers",
    [],
    mapIdentityProviders,
  );
}

export function useOIDCIdentityBindings(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, OIDCIdentityBinding[]>(
    ["oidc-identity-bindings"],
    "/api/v1/security/identity/oidc-bindings",
    [],
    mapOIDCIdentityBindings,
    options,
  );
}

export function useMFACredentials(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, MFACredential[]>(
    ["mfa-credentials"],
    "/api/v1/security/mfa",
    [],
    mapMFACredentials,
    options,
  );
}

export interface HexShieldCapabilities {
  contractVersion: string;
  product: string;
  operations: string[];
  allowedRecordTypes: string[];
  forbiddenRecordTypes: string[];
  scopePrefixes: string[];
  requestAccepted: string;
  requestAcceptedDoesNotMean: string[];
  authoritativeSuccessRequires: string[];
}

export function useHexShieldCapabilities(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, HexShieldCapabilities | null>(
    ["hexshield-capabilities"],
    "/api/v1/integrations/hexshield/capabilities",
    null,
    mapHexShieldCapabilities,
    options,
  );
}

export function useComplianceSummary(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, any>(
    ["compliance-summary"],
    "/api/v1/security/compliance/summary",
    {},
    (value) => value ?? {},
    options,
  );
}

export function useAuditIntegrity(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, any>(
    ["audit-integrity"],
    "/api/v1/audit/integrity/status",
    {},
    (value) => value ?? {},
    options,
  );
}

export function useAuditEvents(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, AuditEvent[]>(
    ["audit-export"],
    "/api/v1/audit/export",
    mock.auditEvents,
    mapAuditExport,
    options,
  );
}

export function useDNSSECStatus(zoneId?: string) {
  const activeZoneId = zoneId ?? "";
  const activeZonePath = encodeURIComponent(activeZoneId);
  return useHexDNSQuery<any, any>(
    ["dnssec", activeZoneId],
    `/api/v1/zones/${activeZonePath}/dnssec`,
    {},
    (value) => value ?? {},
    { enabled: activeZoneId !== "" },
  );
}

export function useDNSProviderHealth(options: { enabled?: boolean } = {}) {
  return useHexDNSQuery<any, any>(
    ["dns-provider-health"],
    "/api/v1/dns/provider/health",
    {},
    (value) => value ?? {},
    options,
  );
}

export function useSecureDNSStatus() {
  return useHexDNSQuery<any, any>(
    ["secure-dns-status"],
    "/api/v1/secure-dns/status",
    {},
    (value) => value ?? {},
  );
}

export function useVersionStatus() {
  return useHexDNSQuery<any, any>(["version"], "/api/v1/version", {}, (value) => value ?? {});
}

export function useOSSComponents() {
  return useHexDNSQuery<any, OssComponent[]>(
    ["oss-components"],
    "/api/v1/version",
    mock.ossComponents,
    mapRuntimeComponents,
  );
}

export function useApiPost<TInput, TOutput>(
  path: string,
  invalidateKeys: readonly unknown[][] = [],
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: TInput) =>
      apiRequest<TOutput>(path, {
        method: "POST",
        body: input,
        idempotencyKey: true,
      }),
    onSuccess: () => {
      for (const key of invalidateKeys) {
        void queryClient.invalidateQueries({ queryKey: key });
      }
    },
  });
}

function asArray(value: any): any[] {
  if (Array.isArray(value)) return value;
  if (Array.isArray(value?.data)) return value.data;
  if (Array.isArray(value?.items)) return value.items;
  if (Array.isArray(value?.zones)) return value.zones;
  if (Array.isArray(value?.records)) return value.records;
  if (Array.isArray(value?.nodes)) return value.nodes;
  if (Array.isArray(value?.tasks)) return value.tasks;
  if (Array.isArray(value?.deliveries)) return value.deliveries;
  if (Array.isArray(value?.overlaps)) return value.overlaps;
  if (Array.isArray(value?.resolverPools)) return value.resolverPools;
  if (Array.isArray(value?.changeRequests)) return value.changeRequests;
  if (Array.isArray(value?.requests)) return value.requests;
  if (Array.isArray(value?.backups)) return value.backups;
  if (Array.isArray(value?.bundles)) return value.bundles;
  if (Array.isArray(value?.events)) return value.events;
  if (Array.isArray(value?.alerts)) return value.alerts;
  if (Array.isArray(value?.apiTokens)) return value.apiTokens;
  if (Array.isArray(value?.tokens)) return value.tokens;
  if (Array.isArray(value?.bindings)) return value.bindings;
  if (Array.isArray(value?.tsigKeys)) return value.tsigKeys;
  return [];
}

function emptyLike<U>(value: U): U {
  if (Array.isArray(value)) return [] as U;
  if (value && typeof value === "object") return {} as U;
  return undefined as U;
}

function mapZones(value: any): Zone[] {
  return asArray(value).map((zone: any): Zone => {
    const name = String(zone.name ?? zone.zoneName ?? "unknown.").replace(/\.+$/, ".");
    return {
      id: String(zone.id ?? name),
      name,
      type: mapZoneType(zone.kind ?? zone.type ?? name),
      status: mapZoneStatus(zone.status),
      records: Number(zone.recordCount ?? zone.records ?? zone.record_count ?? 0),
      serial: Number(zone.serial ?? zone.soaSerial ?? zone.soa_serial ?? 0),
      defaultTtl: Number(zone.defaultTtl ?? zone.default_ttl ?? 3600),
      replication: mapReplication(zone.replicationStatus ?? zone.replication),
      owner: String(zone.owner ?? zone.description ?? "platform"),
      lastChanged: String(
        zone.lastChanged ??
          zone.last_changed ??
          zone.updatedAt ??
          zone.updated_at ??
          zone.createdAt ??
          new Date().toISOString(),
      ),
      site: String(zone.site ?? "default"),
    };
  });
}

function mapRecords(value: any): DnsRecord[] {
  return asArray(value).map((record: any): DnsRecord => {
    const values = Array.isArray(record.values)
      ? record.values
      : [record.value ?? record.content ?? ""];
    return {
      id: String(
        record.id ??
          `${record.zoneId ?? record.zone_id ?? "zone"}-${record.name ?? "record"}-${record.type ?? "A"}`,
      ),
      zoneId: String(record.zoneId ?? record.zoneID ?? record.zone_id ?? ""),
      name: relativeRecordName(
        String(record.name ?? record.fqdn ?? "@"),
        String(record.zoneName ?? record.zone_name ?? ""),
      ),
      type: mapRecordType(record.type),
      ttl: Number(record.ttl ?? 300),
      value: values.filter(Boolean).join(", "),
      status:
        record.status === "disabled"
          ? "disabled"
          : record.status === "pending"
            ? "pending"
            : "active",
      lastChanged: String(
        record.lastChanged ??
          record.last_changed ??
          record.updatedAt ??
          record.updated_at ??
          record.createdAt ??
          new Date().toISOString(),
      ),
      owner: String(record.owner ?? "platform"),
    };
  });
}

function mapNodes(value: any): Node[] {
  return asArray(value).map((node: any): Node => {
    const roles = Array.isArray(node.roles) ? node.roles : [node.role ?? "resolver"];
    const role = mapNodeRole(String(roles[0] ?? "resolver"));
    const status = mapHealth(node.status);
    return {
      id: String(node.id ?? node.hostname),
      hostname: String(node.hostname ?? node.name ?? "node"),
      role,
      site: String(node.site ?? "default"),
      ip: String(
        node.managementIp ?? node.managementIP ?? node.management_ip ?? node.ip ?? "unknown",
      ),
      status,
      version: String(node.agentVersion ?? node.agent_version ?? node.version ?? "unknown"),
      services: Array.isArray(node.services)
        ? node.services.map((service: any) => ({
            name: String(service.name ?? service.service ?? "dns"),
            version: String(service.version ?? "unknown"),
            status: mapHealth(service.status),
          }))
        : [],
      heartbeat: String(node.lastHeartbeatAt ?? node.last_heartbeat_at ?? node.heartbeat ?? ""),
      configVersion: String(node.configVersion ?? node.config_version ?? ""),
      lastKnownGoodVersion: String(node.lastKnownGoodVersion ?? node.last_known_good_version ?? ""),
      certFingerprint: String(node.certFingerprint ?? node.cert_fingerprint ?? ""),
      certSubject: String(node.certSubject ?? node.cert_subject ?? ""),
      certExpiry: String(
        node.certExpiresAt ?? node.cert_expires_at ?? node.credentialExpiresAt ?? "",
      ),
      uptime: String(node.uptime ?? ""),
      cpu: Number(node.cpu ?? 0),
      mem: Number(node.mem ?? 0),
    };
  });
}

function mapNodeDeliveryTasks(value: any): ManagerNodeDeliveryTask[] {
  return asArray(value).map(
    (task: any): ManagerNodeDeliveryTask => ({
      id: String(task.id ?? task.taskId ?? ""),
      nodeId: optionalString(task.nodeId ?? task.nodeID ?? task.node_id),
      deliveryId: optionalString(task.deliveryId ?? task.deliveryID ?? task.delivery_id),
      generation: optionalNumber(task.generation),
      status: String(task.status ?? "pending"),
      availableAt: optionalString(task.availableAt ?? task.available_at),
      attemptCount: optionalNumber(task.attemptCount ?? task.attempt_count),
      maxAttempts: optionalNumber(task.maxAttempts ?? task.max_attempts),
      claimExpiresAt: optionalString(task.claimExpiresAt ?? task.claim_expires_at),
      lastErrorCode: optionalString(task.lastErrorCode ?? task.last_error_code),
      deliveredAt: optionalString(task.deliveredAt ?? task.delivered_at),
      deadLetteredAt: optionalString(task.deadLetteredAt ?? task.dead_lettered_at),
      supersededAt: optionalString(task.supersededAt ?? task.superseded_at),
      createdAt: optionalString(task.createdAt ?? task.created_at),
      updatedAt: optionalString(task.updatedAt ?? task.updated_at),
    }),
  );
}

function mapNodeCertificateOverlaps(value: any): ManagerNodeCertificateOverlap[] {
  return asArray(value).map(
    (overlap: any): ManagerNodeCertificateOverlap => ({
      nodeId: optionalString(overlap.nodeId ?? overlap.nodeID ?? overlap.node_id),
      fingerprint: String(overlap.fingerprint ?? overlap.certFingerprint ?? ""),
      validUntil: optionalString(overlap.validUntil ?? overlap.valid_until),
    }),
  );
}

function mapResolverPools(value: any): ResolverPool[] {
  return asArray(value).map(
    (pool: any): ResolverPool => ({
      id: String(pool.id ?? pool.name ?? ""),
      name: String(pool.name ?? "unnamed-resolver-pool"),
      site: String(pool.site ?? ""),
      members: asArray(pool.members).map(
        (member: any): ResolverPoolMember => ({
          nodeId: String(member.nodeId ?? member.node_id ?? ""),
          address: optionalString(member.address),
          priority: optionalNumber(member.priority),
          status: optionalString(member.status),
        }),
      ),
      authServers: stringArray(pool.authServers ?? pool.auth_servers),
      trustedCidrs: stringArray(pool.trustedCidrs ?? pool.trusted_cidrs),
      strictAirgap: Boolean(pool.strictAirgap ?? pool.strict_airgap),
      status: String(pool.status ?? "active"),
      createdAt: String(pool.createdAt ?? pool.created_at ?? ""),
      updatedAt: String(pool.updatedAt ?? pool.updated_at ?? ""),
    }),
  );
}

function stringArray(value: any): string[] {
  return asArray(value)
    .map((item) => String(item).trim())
    .filter(Boolean);
}

function asRecord(value: any): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function asStringRecord(value: any): Record<string, string> {
  const record = asRecord(value);
  return Object.fromEntries(Object.entries(record).map(([key, item]) => [key, String(item)]));
}

function optionalString(value: any): string | undefined {
  if (value === undefined || value === null) return undefined;
  const text = String(value).trim();
  return text || undefined;
}

function optionalNumber(value: any): number | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  const number = Number(value);
  return Number.isFinite(number) ? number : undefined;
}

function mapChangeRequests(value: any): ChangeRequest[] {
  return asArray(value).map(
    (request: any): ChangeRequest => ({
      id: String(request.id ?? request.requestNumber ?? request.request_number ?? "request"),
      title: String(
        request.title ?? request.requestNumber ?? request.request_number ?? "DNS change request",
      ),
      requester: String(
        request.requesterDisplayName ??
          request.requester_display_name ??
          request.requester ??
          "unknown",
      ),
      reason: String(request.reason ?? request.description ?? ""),
      ticket: String(request.ticketRef ?? request.ticket_ref ?? request.ticket ?? "n/a"),
      zone: request.zoneName ?? request.zone_name,
      risk: mapRisk(request.risk),
      status: mapRequestStatus(request.status),
      createdAt: String(request.createdAt ?? request.created_at ?? new Date().toISOString()),
      scheduledAt: request.scheduledFor ?? request.scheduled_for ?? request.scheduledAt,
      before: request.diff?.before ?? request.items?.[0]?.diff?.before ?? null,
      after: request.diff?.after ?? request.items?.[0]?.diff?.after ?? request,
      approvals: Array.isArray(request.approvals)
        ? request.approvals.map((approval: any) => ({
            actor: String(
              approval.approverDisplayName ??
                approval.approver_display_name ??
                approval.actorDisplayName ??
                approval.actor_display_name ??
                approval.actor ??
                "approver",
            ),
            action:
              approval.decision === "rejected"
                ? "rejected"
                : approval.decision === "approved"
                  ? "approved"
                  : "commented",
            at: String(
              approval.createdAt ??
                approval.created_at ??
                approval.decidedAt ??
                new Date().toISOString(),
            ),
            note: approval.note ?? approval.reason,
          }))
        : request.approvalSummary
          ? [
              {
                actor: `${request.approvalSummary.receivedApprovals ?? 0}/${request.approvalSummary.requiredApprovals ?? 1} approvals`,
                action: request.approvalSummary.quorumSatisfied ? "approved" : "commented",
                at: String(request.updatedAt ?? request.createdAt ?? new Date().toISOString()),
              },
            ]
          : [],
      log: Array.isArray(request.events)
        ? request.events.map((event: any) => ({
            at: String(event.createdAt ?? event.created_at ?? new Date().toISOString()),
            level: event.result === "failure" ? "error" : "info",
            msg: String(event.action ?? event.message ?? "workflow event"),
          }))
        : [],
    }),
  );
}

function mapBackups(value: any): Backup[] {
  return asArray(value).map(
    (backup: any): Backup => ({
      id: String(backup.id ?? backup.backupNumber ?? backup.backup_number ?? "backup"),
      at: String(
        backup.completedAt ??
          backup.completed_at ??
          backup.startedAt ??
          backup.createdAt ??
          new Date().toISOString(),
      ),
      size: formatBytes(Number(backup.sizeBytes ?? backup.size_bytes ?? backup.size ?? 0)),
      type: String(backup.kind ?? backup.type ?? "manual").includes("scheduled")
        ? "scheduled"
        : "manual",
      status: ["succeeded", "verified", "ok"].includes(String(backup.status)) ? "ok" : "failed",
      kind: optionalReportedString(backup.kind ?? backup.type),
      rawStatus: optionalReportedString(backup.status),
      encryptionStatus: optionalReportedString(
        backup.encryptionStatus ?? backup.encryption_status ?? backup.manifest?.encryptionStatus,
      ),
      verificationStatus: optionalReportedString(
        backup.verification?.status ?? backup.verificationStatus ?? backup.verification_status,
      ),
      checksum: String(
        backup.checksumSha256 ?? backup.checksum_sha256 ?? backup.checksum ?? "Not reported",
      ),
    }),
  );
}

function mapSupportBundles(value: any): SupportBundle[] {
  return asArray(value).map((bundle: any, index: number) => {
    const id = String(bundle.id ?? bundle.bundleNumber ?? `support-bundle-${index}`);
    return {
      id,
      at: String(
        bundle.completedAt ?? bundle.createdAt ?? bundle.startedAt ?? bundle.created_at ?? "",
      ),
      reason: String(bundle.reason ?? bundle.description ?? bundle.status ?? "Not reported"),
      size: formatBytes(Number(bundle.sizeBytes ?? bundle.size_bytes ?? bundle.size ?? 0)),
      checksum: String(
        bundle.checksumSha256 ?? bundle.checksum_sha256 ?? bundle.checksum ?? "Not reported",
      ),
      path: String(
        bundle.downloadPath ?? `/api/v1/support-bundles/${encodeURIComponent(id)}/download`,
      ),
    };
  });
}

function mapAlerts(value: any): Alert[] {
  return asArray(value).map(
    (alert: any, index: number): Alert => ({
      id: String(alert.id ?? alert.name ?? `alert-${index}`),
      severity:
        alert.severity === "critical" ? "critical" : alert.severity === "info" ? "info" : "warning",
      title: String(alert.title ?? alert.name ?? "Operational alert"),
      detail: String(alert.detail ?? alert.description ?? alert.message ?? ""),
      at: String(alert.createdAt ?? alert.created_at ?? alert.startsAt ?? new Date().toISOString()),
      source: String(alert.source ?? alert.component ?? "manager"),
    }),
  );
}

function mapAPITokens(value: any): ApiToken[] {
  return asArray(value).map(
    (token: any): ApiToken => ({
      id: String(token.id ?? token.tokenPrefix ?? "api-token"),
      name: String(token.displayName ?? token.name ?? token.tokenPrefix ?? "API token"),
      owner: String(token.ownerName ?? token.ownerUserId ?? token.owner ?? "unknown"),
      scopes: Array.isArray(token.scopes) ? token.scopes.map(String) : [],
      lastUsed: String(token.lastUsedAt ?? token.last_used_at ?? ""),
      expiresAt: String(token.expiresAt ?? token.expires_at ?? ""),
      revokedAt: String(token.revokedAt ?? token.revoked_at ?? ""),
    }),
  );
}

const mockSecurityRoles: SecurityRole[] = [
  {
    id: "Platform Admin",
    name: "Platform Admin",
    description: "Full platform administration including security administration.",
    permissions: ["*"],
    highPrivilege: true,
    assignable: true,
    assignmentWarning: "Grants full platform administration.",
    providerRoleExposed: false,
  },
  {
    id: "DNS Admin",
    name: "DNS Admin",
    description: "DNS namespace, record, provider, and workflow operations.",
    permissions: ["zones:read", "zones:write", "records:read", "records:write", "dns:apply"],
    highPrivilege: false,
    assignable: true,
    assignmentWarning: "",
    providerRoleExposed: false,
  },
  {
    id: "DNS Operator",
    name: "DNS Operator",
    description: "DNS request and record operations without security administration.",
    permissions: ["zones:read", "records:read", "records:write", "requests:write"],
    highPrivilege: false,
    assignable: true,
    assignmentWarning: "",
    providerRoleExposed: false,
  },
  {
    id: "Auditor",
    name: "Auditor",
    description: "Read-only operational, security, and audit visibility.",
    permissions: ["zones:read", "records:read", "security:read", "audit:read"],
    highPrivilege: false,
    assignable: true,
    assignmentWarning: "",
    providerRoleExposed: false,
  },
  {
    id: "App Owner",
    name: "App Owner",
    description: "Application-owner DNS request access.",
    permissions: ["zones:read", "records:read", "requests:write"],
    highPrivilege: false,
    assignable: true,
    assignmentWarning: "",
    providerRoleExposed: false,
  },
];

function mapMockSecurityUsers(users: User[]): SecurityUser[] {
  return users.map((user) => {
    const role =
      user.role === "admin"
        ? "Platform Admin"
        : user.role === "operator"
          ? "DNS Operator"
          : user.role === "auditor"
            ? "Auditor"
            : "App Owner";
    return {
      id: user.id,
      username: user.email.split("@")[0] || user.id,
      displayName: user.name,
      email: user.email,
      enabled: true,
      status: "active",
      roles: [role],
      version: 1,
      provisioningState: "active",
      identity: { provider: "local", issuer: "", subject: user.id },
      links: {},
    };
  });
}

function mapSecurityUsers(value: any): SecurityUser[] {
  return asArray(value).map((user: any): SecurityUser => {
    const id = String(user.id ?? user.userId ?? user.username ?? "user");
    const status = String(user.status ?? (user.enabled === false ? "disabled" : "active"));
    const identity = asRecord(user.identity);
    return {
      id,
      username: String(user.username ?? user.name ?? id),
      displayName: String(user.displayName ?? user.name ?? user.username ?? id),
      email: String(user.email ?? ""),
      enabled: user.enabled === undefined ? status === "active" : user.enabled === true,
      status,
      roles: stringArray(user.roles),
      version: Number(user.version ?? 1),
      provisioningState: String(user.provisioningState ?? (status === "disabled" ? "disabled" : "active")),
      identity: {
        provider: String(identity.provider ?? "local"),
        issuer: String(identity.issuer ?? ""),
        subject: String(identity.subject ?? id),
      },
      links: asStringRecord(user.links),
    };
  });
}

function mapSecurityRoles(value: any): SecurityRole[] {
  return asArray(value).map(
    (role: any): SecurityRole => ({
      id: String(role.id ?? role.name ?? "role"),
      name: String(role.name ?? role.id ?? "Role"),
      description: String(role.description ?? ""),
      permissions: stringArray(role.permissions),
      highPrivilege: role.highPrivilege === true,
      assignable: role.assignable !== false,
      assignmentWarning: String(role.assignmentWarning ?? ""),
      providerRoleExposed: role.providerRoleExposed === true,
    }),
  );
}

function mapIdentityProviders(value: any): IdentityProvider[] {
  return asArray(value).map(
    (provider: any): IdentityProvider => ({
      id: String(provider.id ?? provider.type ?? "identity-provider"),
      type: String(provider.type ?? "unknown"),
      name: String(provider.name ?? provider.type ?? "Identity provider"),
      enabled: provider.enabled === true,
      profile: String(provider.profile ?? ""),
      issuerUrl: String(provider.issuerUrl ?? provider.issuer_url ?? ""),
      ldapUrl: String(provider.ldapUrl ?? provider.ldap_url ?? ""),
      baseDn: String(provider.baseDn ?? provider.base_dn ?? ""),
      bindDn: String(provider.bindDn ?? provider.bind_dn ?? ""),
      groupMappingCount: Array.isArray(provider.groupMappings) ? provider.groupMappings.length : 0,
      status: String(provider.status ?? (provider.enabled === true ? "active" : "disabled")),
      warning: String(provider.warning ?? ""),
      createdAt: String(provider.createdAt ?? provider.created_at ?? ""),
    }),
  );
}

function mapOIDCIdentityBindings(value: any): OIDCIdentityBinding[] {
  return asArray(value).map(
    (binding: any): OIDCIdentityBinding => ({
      id: String(binding.id ?? ""),
      issuer: String(binding.issuer ?? ""),
      subject: String(binding.subject ?? ""),
      userId: String(binding.userId ?? binding.user_id ?? ""),
      username: String(binding.username ?? ""),
      displayName: String(binding.displayName ?? binding.display_name ?? ""),
      status: String(binding.status ?? ""),
      createdAt: String(binding.createdAt ?? binding.created_at ?? ""),
      revokedAt: optionalString(binding.revokedAt ?? binding.revoked_at),
    }),
  );
}

function mapHexShieldCapabilities(value: any): HexShieldCapabilities | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const applicationRecord =
    value.applicationRecord && typeof value.applicationRecord === "object"
      ? value.applicationRecord
      : {};
  const authorization =
    value.authorization && typeof value.authorization === "object" ? value.authorization : {};
  const truthModel =
    value.truthModel && typeof value.truthModel === "object" ? value.truthModel : {};
  return {
    contractVersion: String(value.contractVersion ?? ""),
    product: String(value.product ?? ""),
    operations: asArray(value.operations).map(String),
    allowedRecordTypes: asArray(applicationRecord.allowedRecordTypes).map(String),
    forbiddenRecordTypes: asArray(applicationRecord.forbiddenRecordTypes).map(String),
    scopePrefixes: asArray(authorization.scopePrefixes).map(String),
    requestAccepted: String(truthModel.requestAccepted ?? ""),
    requestAcceptedDoesNotMean: asArray(truthModel.requestAcceptedDoesNotMean).map(String),
    authoritativeSuccessRequires: asArray(truthModel.authoritativeSuccessRequires).map(String),
  };
}

function mapTSIGKeys(value: any): TsigKey[] {
  return asArray(value).map(
    (key: any): TsigKey => ({
      id: String(key.id ?? key.name ?? "tsig-key"),
      name: String(key.name ?? "TSIG key"),
      algorithm: String(key.algorithm ?? "unknown"),
      createdAt: String(key.createdAt ?? key.created_at ?? key.rotatedAt ?? ""),
    }),
  );
}

function mapObservedStates(value: any): ZoneObservedState[] {
  return asArray(value).map(mapObservedState);
}

function mapResolverCacheInvalidations(value: any): ResolverCacheInvalidationEvent[] {
  return asArray(value)
    .map((event: any): ResolverCacheInvalidationEvent => ({
      id: String(event?.id ?? ""),
      zoneId: String(event?.zoneId ?? ""),
      zoneName: String(event?.zoneName ?? ""),
      scope: String(event?.scope ?? ""),
      action: String(event?.action ?? ""),
      ownerName: String(event?.ownerName ?? ""),
      recordType: String(event?.recordType ?? ""),
      expectedStateHash: String(event?.expectedStateHash ?? ""),
      expectedSoaSerial: Number(event?.expectedSoaSerial ?? 0),
      clientCacheNotAfter: String(event?.clientCacheNotAfter ?? ""),
      aggregateState: String(event?.aggregateState ?? ""),
      targetCount: Number(event?.targetCount ?? 0),
      succeededCount: Number(event?.succeededCount ?? 0),
      failedCount: Number(event?.failedCount ?? 0),
      unsupportedCount: Number(event?.unsupportedCount ?? 0),
      tasks: asArray(event?.tasks).map((task: any): ResolverCacheInvalidationTask => ({
        id: String(task?.id ?? ""),
        nodeId: String(task?.nodeId ?? ""),
        nodeHostname: String(task?.nodeHostname ?? ""),
        status: String(task?.status ?? ""),
        attemptCount: Number(task?.attemptCount ?? 0),
        maxAttempts: Number(task?.maxAttempts ?? 0),
        lastErrorCode: String(task?.lastErrorCode ?? ""),
        observedStateHash: String(task?.observedStateHash ?? ""),
        observedSoaSerial: Number(task?.observedSoaSerial ?? 0),
        rcode: String(task?.rcode ?? ""),
        updatedAt: String(task?.updatedAt ?? ""),
      })),
      createdAt: String(event?.createdAt ?? ""),
      updatedAt: String(event?.updatedAt ?? ""),
    }))
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

function mapObservedState(value: any): ZoneObservedState {
  const artifact = value?.artifact && typeof value.artifact === "object" ? value.artifact : value;
  const ttlSource = artifact?.observedTTL ?? value?.observedTTL;
  const observedTTL =
    ttlSource && typeof ttlSource === "object" && !Array.isArray(ttlSource)
      ? Object.fromEntries(Object.entries(ttlSource).map(([key, ttl]) => [key, Number(ttl)]))
      : {};
  return {
    id: String(value?.id ?? artifact?.id ?? artifact?.zoneId ?? "observed-state"),
    zoneId: String(value?.zoneId ?? artifact?.zoneId ?? ""),
    zoneName: String(value?.zoneName ?? artifact?.zone ?? ""),
    fqdn: String(value?.fqdn ?? artifact?.fqdn ?? ""),
    recordType: String(value?.recordType ?? artifact?.recordType ?? ""),
    expectedRRset: asArray(artifact?.expectedRRset ?? value?.expectedRRset).map(String),
    observedTTL,
    rrsetDigest: String(value?.rrsetDigest ?? artifact?.rrsetDigest ?? ""),
    zoneDigest: String(value?.zoneDigest ?? artifact?.zoneDigest ?? ""),
    soaSerial: String(value?.soaSerial ?? artifact?.soaSerial ?? ""),
    convergenceState: String(value?.convergenceState ?? artifact?.convergenceState ?? ""),
    driftState: String(value?.driftState ?? artifact?.driftState ?? ""),
    dnssecState: String(value?.dnssecState ?? artifact?.dnssecState ?? ""),
    secondaryTransferState: String(
      value?.secondaryTransferState ?? artifact?.secondaryTransferState ?? "",
    ),
    dnsdistVipResult: String(value?.dnsdistVipResult ?? artifact?.dnsdistVipResult ?? ""),
    resolverResult: String(value?.resolverResult ?? artifact?.resolverResult ?? ""),
    observationTimestamp: String(
      value?.observationTimestamp ?? artifact?.observationTimestamp ?? value?.createdAt ?? "",
    ),
    observations: asArray(artifact?.observations).map(
      (observation: any): ObservedStateObservation => ({
        source: String(observation.observationSource ?? observation.source ?? "unknown"),
        role: String(observation.role ?? "unknown"),
        rrset: asArray(observation.completeObservedRRset).map(String),
        ttl: Number(observation.observedTTL ?? 0),
        soaSerial: String(observation.soaSerial ?? ""),
        rrsetState: String(observation.rrsetState ?? ""),
        driftState: String(observation.driftState ?? artifact?.driftState ?? ""),
        dnsdistVipResult: String(observation.dnsdistVipResult ?? ""),
        resolverResult: String(observation.resolverResult ?? ""),
      }),
    ),
    failedObservations: asArray(artifact?.failedObservations).map(
      (failure: any): ObservedStateFailure => ({
        source: String(failure.observationSource ?? failure.source ?? "unknown"),
        role: String(failure.role ?? "unknown"),
        server: String(failure.server ?? ""),
        port: Number(failure.port ?? 0),
        protocol: String(failure.protocol ?? ""),
        message: String(failure.message ?? "observation failed"),
        observedAt: String(failure.observationTimestamp ?? ""),
      }),
    ),
  };
}

function mapRuntimeComponents(value: any): OssComponent[] {
  if (!value || typeof value !== "object") return [];
  const product = String(value.product ?? "HexDNS Airgap");
  const service = String(value.service ?? "manager-api");
  const version = String(value.version ?? "unknown");
  return [
    {
      name: `${product} ${service}`,
      version,
      license: "Not reported by API",
      purpose: "Running Manager API service",
    },
  ];
}

function mapAuditExport(value: any): AuditEvent[] {
  const events = asArray(value);
  return events.map((event: any, index: number): AuditEvent => ({
    id: String(event.id ?? event.eventId ?? event.event_id ?? `audit-${index}`),
    at: String(event.createdAt ?? event.created_at ?? event.at ?? new Date().toISOString()),
    actor: String(
      event.actorDisplayName ??
        event.actor_display_name ??
        event.actorId ??
        event.actor ??
        "system",
    ),
    action: String(event.action ?? "audit.event"),
    object: auditObjectLabel(event),
    risk: mapRisk(event.risk ?? "low"),
    before: event.beforeValue ?? event.before_value ?? event.before,
    after: event.afterValue ?? event.after_value ?? event.after,
  }));
}

function auditObjectLabel(event: any): string {
  const objectType = String(
    event.objectType ?? event.object_type ?? event.resourceType ?? event.resource_type ?? "",
  ).trim();
  const objectId = String(
    event.objectId ??
      event.object_id ??
      event.resourceId ??
      event.resource_id ??
      event.object ??
      "",
  ).trim();
  const primary = [objectType, objectId].filter(Boolean).join(":") || objectId || objectType;
  const beforeValue = event.beforeValue ?? event.before_value ?? event.before;
  const afterValue = event.afterValue ?? event.after_value ?? event.after;
  const evidence = [...auditObjectEvidence(afterValue), ...auditObjectEvidence(beforeValue)];
  const parts = [primary || "resource", ...evidence].filter(Boolean);
  return Array.from(new Set(parts)).join(" ");
}

function auditObjectEvidence(value: any): string[] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  const artifact = value.artifact && typeof value.artifact === "object" ? value.artifact : {};
  return [
    value.zoneId,
    value.zoneName,
    value.zone,
    value.fqdn,
    value.recordId,
    value.recordName,
    artifact.zoneId,
    artifact.zone,
    artifact.fqdn,
  ]
    .map((part) => (typeof part === "string" ? part.trim() : ""))
    .filter(Boolean);
}

function mapZoneType(value: unknown): ZoneType {
  const text = String(value ?? "").toLowerCase();
  if (text.includes("secondary") || text.includes("slave")) return "secondary";
  if (text.includes("reverse") || text.includes("in-addr") || text.includes("ip6.arpa"))
    return "reverse";
  if (text.includes("stub")) return "stub";
  return "primary";
}

function mapZoneStatus(value: unknown): ZoneStatus {
  const text = String(value ?? "active").toLowerCase();
  if (["disabled", "paused", "pending_delete"].includes(text)) return "paused";
  if (["failed", "error", "critical"].includes(text)) return "error";
  if (["syncing", "pending"].includes(text)) return "syncing";
  return "active";
}

function mapReplication(value: unknown): Zone["replication"] {
  const text = String(value ?? "").toLowerCase();
  if (!text || text.includes("not-applied") || text.includes("unknown")) return "unknown";
  if (text.includes("sync") || text.includes("applied") || text.includes("healthy")) {
    return "in-sync";
  }
  if (text.includes("lag")) return "lagging";
  if (text.includes("fail") || text.includes("broken")) return "broken";
  return "unknown";
}

function mapRecordType(value: unknown): RecordType {
  const text = String(value ?? "A").toUpperCase();
  if (["A", "AAAA", "CNAME", "TXT", "MX", "SRV", "PTR", "CAA", "NS", "SOA"].includes(text))
    return text as RecordType;
  return "A";
}

function mapNodeRole(value: string): NodeRole {
  const text = value.toLowerCase();
  if (text === "manager") return "manager";
  if (text.includes("primary")) return "hidden-primary";
  if (text.includes("secondary")) return "auth-secondary";
  if (text.includes("edge")) return "edge";
  return "resolver";
}

function mapHealth(value: unknown): Health {
  const text = String(value ?? "healthy").toLowerCase();
  if (["critical", "down", "offline", "failed"].includes(text)) return "down";
  if (["warning", "degraded", "lagging"].includes(text))
    return text === "warning" ? "warning" : "degraded";
  return "healthy";
}

function mapRisk(value: unknown): Risk {
  const text = String(value ?? "low").toLowerCase();
  if (text === "critical" || text === "high" || text === "medium") return text;
  return "low";
}

function mapRequestStatus(value: unknown): ChangeRequest["status"] {
  const text = String(value ?? "pending").toLowerCase();
  if (["draft"].includes(text)) return "draft";
  if (["approved"].includes(text)) return "approved";
  if (["scheduled", "queued", "executing"].includes(text)) return "scheduled";
  if (["delivered"].includes(text)) return "delivered";
  if (["succeeded", "executed", "applied"].includes(text)) return "executed";
  if (
    ["forward_recovery", "forward_recovery_required", "rolled_back", "rollback_ready"].includes(
      text,
    )
  )
    return "forward_recovery";
  if (["failed"].includes(text)) return "failed";
  if (["rejected", "cancelled", "canceled"].includes(text)) return "rejected";
  return "pending";
}

function relativeRecordName(name: string, zoneName: string) {
  const clean = name.replace(/\.+$/, "");
  const zone = zoneName.replace(/\.+$/, "");
  if (zone && clean === zone) return "@";
  if (zone && clean.endsWith(`.${zone}`)) return clean.slice(0, -zone.length - 1) || "@";
  return clean || "@";
}

function formatBytes(value: number) {
  if (!Number.isFinite(value) || value <= 0) return "0 B";
  if (value >= 1024 * 1024 * 1024) return `${(value / (1024 * 1024 * 1024)).toFixed(1)} GB`;
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${value} B`;
}

function optionalReportedString(value: unknown): string | undefined {
  if (value == null) return undefined;
  const reported = String(value).trim();
  return reported === "" ? undefined : reported;
}

function mockOpsStatus() {
  return {
    manager: { status: "ready", version: "mock" },
    database: { ready: true },
    dnsProvider: { provider: "mock", status: "healthy" },
    features: {
      airgapMode: true,
      directDnsApplyEnabled: false,
      workflowDnsExecutionEnabled: false,
      workflowRollbackEnabled: false,
      restoreEnabled: false,
      topologyApplyEnabled: false,
      dnssecEnabled: false,
      secureDnsEnabled: false,
    },
    counts: {
      changeRequests: {
        pendingApproval: mock.changeRequests.filter((request) => request.status === "pending")
          .length,
        failed: mock.changeRequests.filter((request) => request.status === "failed").length,
      },
      nodes: {
        healthy: mock.nodes.filter((node) => node.status === "healthy").length,
        warning: mock.nodes.filter((node) => node.status !== "healthy").length,
        critical: 0,
      },
      backups: {
        succeeded: mock.backups.filter((backup) => backup.status === "ok").length,
        failed: mock.backups.filter((backup) => backup.status === "failed").length,
      },
    },
    warnings: [],
  };
}
