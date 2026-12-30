export type RecordType =
  | "A"
  | "AAAA"
  | "CNAME"
  | "TXT"
  | "MX"
  | "SRV"
  | "PTR"
  | "CAA"
  | "NS"
  | "SOA";
export type ZoneType = "primary" | "secondary" | "reverse" | "stub";
export type ZoneStatus = "active" | "syncing" | "error" | "paused";
export type Health = "healthy" | "degraded" | "down" | "warning";
export type NodeRole = "manager" | "hidden-primary" | "auth-secondary" | "resolver" | "edge";
export type RequestStatus =
  | "draft"
  | "pending"
  | "approved"
  | "scheduled"
  | "delivered"
  | "executed"
  | "failed"
  | "forward_recovery"
  | "rejected";
export type Risk = "low" | "medium" | "high" | "critical";

export interface Zone {
  id: string;
  name: string;
  type: ZoneType;
  status: ZoneStatus;
  records: number;
  serial: number;
  defaultTtl?: number;
  replication: "in-sync" | "lagging" | "broken" | "unknown";
  owner: string;
  lastChanged: string;
  site: string;
}

export interface DnsRecord {
  id: string;
  zoneId: string;
  name: string;
  type: RecordType;
  ttl: number;
  value: string;
  status: "active" | "pending" | "disabled";
  lastChanged: string;
  owner: string;
}

export interface Node {
  id: string;
  hostname: string;
  role: NodeRole;
  site: string;
  ip: string;
  status: Health;
  version: string;
  services: { name: string; version: string; status: Health }[];
  heartbeat: string;
  configVersion: string;
  lastKnownGoodVersion?: string;
  certFingerprint?: string;
  certSubject?: string;
  certExpiry: string;
  uptime: string;
  cpu: number;
  mem: number;
}

export interface ChangeRequest {
  id: string;
  title: string;
  requester: string;
  reason: string;
  ticket: string;
  zone?: string;
  risk: Risk;
  status: RequestStatus;
  createdAt: string;
  scheduledAt?: string;
  before: unknown;
  after: unknown;
  approvals: {
    actor: string;
    action: "approved" | "rejected" | "commented";
    at: string;
    note?: string;
  }[];
  log: { at: string; level: "info" | "warn" | "error"; msg: string }[];
}

export interface AuditEvent {
  id: string;
  at: string;
  actor: string;
  action: string;
  object: string;
  risk: Risk;
  before?: unknown;
  after?: unknown;
}

export interface Alert {
  id: string;
  severity: "info" | "warning" | "critical";
  title: string;
  detail: string;
  at: string;
  source: string;
}

export interface User {
  id: string;
  name: string;
  email: string;
  role: "admin" | "operator" | "auditor" | "viewer";
  mfa: boolean;
  lastLogin: string;
}

export interface ApiToken {
  id: string;
  name: string;
  owner: string;
  scopes: string[];
  lastUsed: string;
  expiresAt: string;
  revokedAt?: string;
}

export interface TsigKey {
  id: string;
  name: string;
  algorithm: string;
  createdAt: string;
}

export interface Backup {
  id: string;
  at: string;
  size: string;
  type: "scheduled" | "manual";
  status: "ok" | "failed";
  checksum: string;
  kind?: string;
  rawStatus?: string;
  encryptionStatus?: string;
  verificationStatus?: string;
}

export interface OssComponent {
  name: string;
  version: string;
  license: string;
  purpose: string;
}
