export type HttpMethod = "GET" | "POST" | "PATCH" | "DELETE";

export interface EndpointExpectation {
  method: HttpMethod;
  pattern: RegExp;
  label: string;
  idempotencyKey?: boolean;
  optional?: boolean;
  allowedStatuses?: number[];
}

export interface PageContract {
  name: string;
  path: string;
  heading: RegExp;
  roles: string[];
  allowedSources: string[];
  allowedEvidence: string[];
  required: EndpointExpectation[];
  staticOnly?: boolean;
  notes?: string;
}

export const pageContracts: PageContract[] = [
  {
    name: "Overview",
    path: "/overview",
    heading: /Command Center/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor", "App Owner"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [
      get(/\/api\/v1\/ops\/status$/, "ops status"),
      get(/\/api\/v1\/ops\/metrics-summary$/, "metrics summary"),
      get(/\/api\/v1\/ops\/dns\/query-volume\?.*$/, "DNS query volume"),
      get(/\/api\/v1\/ops\/dns\/response-codes\?.*$/, "DNS response codes"),
      get(/\/api\/v1\/ops\/dns\/cache\?.*$/, "DNS cache ratio"),
      get(/\/api\/v1\/ops\/alerts\/active$/, "active alerts"),
      get(/\/api\/v1\/change-requests$/, "change requests"),
      get(/\/api\/v1\/backups$/, "backups"),
      get(/\/api\/v1\/nodes$/, "nodes"),
      get(/\/api\/v1\/zones$/, "zones"),
      get(/\/api\/v1\/records\/search(?:\?.*)?$/, "records search"),
      get(/\/api\/v1\/audit\/export$/, "audit export"),
      get(/\/api\/v1\/topology\/replication-status$/, "replication status"),
      get(/\/api\/v1\/security\/compliance\/summary$/, "compliance summary"),
    ],
  },
  {
    name: "DNS Operations",
    path: "/dns-ops",
    heading: /DNS operations/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [
      get(/\/api\/v1\/zones$/, "zones"),
      get(/\/api\/v1\/records\/search(?:\?.*)?$/, "records search"),
    ],
  },
  {
    name: "Zones",
    path: "/zones",
    heading: /Zones/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor", "App Owner"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [get(/\/api\/v1\/zones$/, "zones")],
  },
  {
    name: "Records Search",
    path: "/records/search",
    heading: /Record search/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor", "App Owner"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [
      get(/\/api\/v1\/records\/search(?:\?.*)?$/, "records search"),
      get(/\/api\/v1\/zones$/, "zones"),
    ],
  },
  {
    name: "Workflow",
    path: "/workflows",
    heading: /Change workflow/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "App Owner"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [
      get(/\/api\/v1\/change-requests$/, "change requests"),
      get(/\/api\/v1\/zones$/, "zones"),
    ],
  },
  {
    name: "Requests",
    path: "/requests",
    heading: /Change requests/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor", "App Owner"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [get(/\/api\/v1\/change-requests$/, "change requests")],
  },
  {
    name: "Fleet",
    path: "/fleet",
    heading: /Node & agent fleet/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [get(/\/api\/v1\/nodes$/, "nodes")],
  },
  {
    name: "Nodes",
    path: "/nodes",
    heading: /Nodes/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [get(/\/api\/v1\/nodes$/, "nodes")],
  },
  {
    name: "Topology",
    path: "/topology",
    heading: /HA topology/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [
      get(/\/api\/v1\/nodes$/, "nodes"),
      get(/\/api\/v1\/zones$/, "zones"),
      get(/\/api\/v1\/topology$/, "topology"),
      get(/\/api\/v1\/topology\/health$/, "topology health"),
      get(/\/api\/v1\/topology\/observed-state$/, "observed state"),
      get(/\/api\/v1\/topology\/replication-status$/, "replication status"),
      get(/\/api\/v1\/topology\/tsig-keys\/custody-status$/, "TSIG custody"),
    ],
  },
  {
    name: "Security Compliance",
    path: "/security-compliance",
    heading: /Security & compliance/i,
    roles: ["Platform Admin", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [
      get(/\/api\/v1\/security\/compliance\/summary$/, "compliance summary"),
      get(/\/api\/v1\/audit\/integrity\/status$/, "audit integrity"),
    ],
  },
  {
    name: "Audit",
    path: "/audit",
    heading: /Audit/i,
    roles: ["Platform Admin", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["historical"],
    required: [get(/\/api\/v1\/audit\/export$/, "audit export")],
  },
  {
    name: "Backup DR",
    path: "/backup-dr",
    heading: /Backup, DR & Support/i,
    roles: ["Platform Admin", "DNS Admin", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [
      get(/\/api\/v1\/backups$/, "backups"),
      get(/\/api\/v1\/support-bundles$/, "support bundles"),
    ],
  },
  {
    name: "Backups",
    path: "/backups",
    heading: /Backups/i,
    roles: ["Platform Admin", "DNS Admin", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [get(/\/api\/v1\/backups$/, "backups")],
  },
  {
    name: "Ops",
    path: "/ops",
    heading: /Observability & Acceptance/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["unverified"],
    required: [
      get(/\/api\/v1\/ops\/status$/, "ops status"),
      get(/\/api\/v1\/ops\/metrics-summary$/, "metrics summary"),
      get(/\/api\/v1\/ops\/alerts\/active$/, "active alerts"),
    ],
  },
  {
    name: "DNSSEC",
    path: "/dnssec",
    heading: /DNSSEC/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["foundation"],
    required: [
      get(/\/api\/v1\/zones$/, "zones"),
      optionalGet(/\/api\/v1\/zones\/[^/]+\/dnssec$/, "zone DNSSEC status"),
    ],
    notes: "Zone-scoped DNSSEC status is required only when the Manager returns at least one zone.",
  },
  {
    name: "Secure DNS",
    path: "/secure-dns",
    heading: /Secure DNS/i,
    roles: ["Platform Admin", "DNS Admin", "DNS Operator", "Auditor"],
    allowedSources: ["api"],
    allowedEvidence: ["foundation"],
    required: [get(/\/api\/v1\/secure-dns\/status$/, "secure DNS status")],
  },
  {
    name: "Settings",
    path: "/settings",
    heading: /Settings/i,
    roles: ["Platform Admin"],
    allowedSources: ["static"],
    allowedEvidence: ["foundation"],
    required: [],
    staticOnly: true,
    notes: "Static settings page; detailed settings API is not exposed in this UI.",
  },
  {
    name: "Open Source Notices",
    path: "/settings/notices",
    heading: /Open Source Notices/i,
    roles: ["Platform Admin"],
    allowedSources: ["api"],
    allowedEvidence: ["foundation"],
    required: [get(/\/api\/v1\/version$/, "Manager release identity")],
    notes:
      "The Manager reports release identity only; installed-component license inventory and complete SBOM evidence are not exposed.",
  },
];

export const mutationContracts = {
  createZone: post(/\/api\/v1\/zones$/, "create zone"),
  createChangeRequest: post(/\/api\/v1\/change-requests$/, "create change request"),
  createBackup: post(/\/api\/v1\/backups$/, "create backup"),
  createSupportBundle: post(/\/api\/v1\/support-bundles$/, "create support bundle"),
  createRestorePlan: post(/\/api\/v1\/restores\/plan$/, "restore plan"),
  auditExport: post(/\/api\/v1\/audit\/export$/, "audit export"),
  auditAnchor: post(/\/api\/v1\/audit\/anchor$/, "audit anchor"),
  complianceReport: post(/\/api\/v1\/security\/compliance\/report$/, "compliance report"),
  acceptanceRun: post(/\/api\/v1\/ops\/acceptance\/run$/, "ops acceptance run"),
  topologyValidate: post(/\/api\/v1\/topology\/validate$/, "topology validate"),
  replicationCheck: post(/\/api\/v1\/topology\/replication\/check$/, "replication check"),
  tsigRotationPlan: post(
    /\/api\/v1\/topology\/tsig-keys\/[^/]+\/rotation-plan$/,
    "TSIG rotation plan",
  ),
  dnssecPlan: post(/\/api\/v1\/zones\/[^/]+\/dnssec\/plan$/, "DNSSEC plan"),
  dnssecValidate: post(/\/api\/v1\/zones\/[^/]+\/dnssec\/validate$/, "DNSSEC validate"),
  dnssecEnable: post(/\/api\/v1\/zones\/[^/]+\/dnssec\/enable$/, "DNSSEC enable"),
  dnssecDisable: post(/\/api\/v1\/zones\/[^/]+\/dnssec\/disable$/, "DNSSEC disable"),
  secureDnsCreateListener: post(/\/api\/v1\/secure-dns\/listeners$/, "create secure DNS listener"),
  secureDnsValidateListener: post(
    /\/api\/v1\/secure-dns\/listeners\/[^/]+\/validate$/,
    "validate secure DNS listener",
  ),
} as const;

function get(pattern: RegExp, label: string): EndpointExpectation {
  return { method: "GET", pattern, label };
}

function optionalGet(pattern: RegExp, label: string): EndpointExpectation {
  return { method: "GET", pattern, label, optional: true };
}

function post(pattern: RegExp, label: string, idempotencyKey = true): EndpointExpectation {
  return { method: "POST", pattern, label, idempotencyKey };
}
