export type APITokenTemplate = "manual" | "hexshield-dns01" | "hexshield-application-record";

export interface HexShieldDNS01TemplateInput {
  zone: string;
}

export interface HexShieldApplicationRecordTemplateInput {
  zone: string;
  environment: string;
  site: string;
  applicationId: string;
  fqdn: string;
  recordType: string;
  gatewayId: string;
  gatewayValue: string;
  maxTtl: string;
}

export const HEXSHIELD_DNS01_BASE_SCOPES = [
  "dns01:read",
  "dns01:present",
  "dns01:cleanup",
  "dns01:check",
] as const;

export const HEXSHIELD_APPLICATION_RECORD_BASE_SCOPES = [
  "hexshield:read",
  "hexshield:application_records:write",
] as const;

export function hexShieldDNS01Scopes(input: HexShieldDNS01TemplateInput): string[] {
  const zone = normalizeZone(input.zone);
  return [...HEXSHIELD_DNS01_BASE_SCOPES, `dns01:zone:${zone}`];
}

export function hexShieldApplicationRecordScopes(
  input: HexShieldApplicationRecordTemplateInput,
): string[] {
  const zone = normalizeZone(input.zone);
  const environment = requiredScopeSegment(input.environment, "environment");
  const site = requiredScopeSegment(input.site, "site");
  const applicationId = requiredScopeSegment(input.applicationId, "application");
  const fqdn = requiredScopeSegment(input.fqdn, "fqdn").toLowerCase();
  const recordType = requiredScopeSegment(input.recordType, "record type").toUpperCase();
  const gatewayId = requiredScopeSegment(input.gatewayId, "gateway");
  const gatewayValue = requiredScopeSegment(input.gatewayValue, "gateway value");
  const maxTtl = requiredScopeSegment(input.maxTtl, "max TTL");
  if (!/^\d+$/.test(maxTtl)) {
    throw new Error("max TTL must be a positive integer");
  }

  return [
    ...HEXSHIELD_APPLICATION_RECORD_BASE_SCOPES,
    `hexshield:zone:${zone}`,
    `hexshield:environment:${environment}`,
    `hexshield:site:${site}`,
    `hexshield:application:${applicationId}`,
    `hexshield:fqdn:${fqdn}`,
    `hexshield:record-type:${recordType}`,
    `hexshield:gateway:${gatewayId}`,
    `hexshield:gateway-value:${gatewayValue}`,
    `hexshield:max-ttl:${maxTtl}`,
  ];
}

export function scopesToText(scopes: string[]): string {
  return Array.from(new Set(scopes)).join("\n");
}

function normalizeZone(value: string): string {
  const zone = requiredScopeSegment(value, "zone").toLowerCase();
  return zone.endsWith(".") ? zone : `${zone}.`;
}

function requiredScopeSegment(value: string, label: string): string {
  const text = String(value ?? "").trim();
  if (!text) {
    throw new Error(`${label} is required`);
  }
  if (/[\s]/.test(text)) {
    throw new Error(`${label} must not contain whitespace`);
  }
  return text;
}
