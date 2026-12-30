export const apiRoutes = [
  { path: "/overview", heading: /Command Center/i },
  { path: "/dns-ops", heading: /DNS operations/i },
  { path: "/zones", heading: /Zones/i },
  { path: "/records/search", heading: /Record search/i },
  { path: "/workflows", heading: /Change workflow/i },
  { path: "/requests", heading: /Change requests/i },
  { path: "/fleet", heading: /Node & agent fleet/i },
  { path: "/nodes", heading: /Nodes/i },
  { path: "/topology", heading: /HA topology/i },
  { path: "/security-compliance", heading: /Security & compliance/i },
  { path: "/audit", heading: /Audit/i },
  { path: "/backup-dr", heading: /Backup, DR & Support/i },
  { path: "/backups", heading: /Backups/i },
  { path: "/ops", heading: /Observability & Acceptance/i },
  { path: "/dnssec", heading: /DNSSEC/i },
  { path: "/secure-dns", heading: /Secure DNS/i },
  { path: "/settings", heading: /Settings/i },
];

export const roleExpectations = {
  "Platform Admin": {
    visible: ["DNS Operations", "Workflow", "Fleet", "HA Topology", "Security", "Backup & DR"],
    hidden: [] as string[],
  },
  "DNS Admin": {
    visible: ["DNS Operations", "Workflow", "Fleet", "HA Topology", "Backup & DR"],
    hidden: ["Security", "Settings"],
  },
  "DNS Operator": {
    visible: ["DNS Operations", "Workflow", "Fleet", "HA Topology", "Observability"],
    hidden: ["Security", "Backup & DR", "Settings"],
  },
  Auditor: {
    visible: ["DNS Operations", "Security", "Backup & DR", "Observability"],
    hidden: ["Workflow", "Fleet", "HA Topology", "Settings"],
  },
  "App Owner": {
    visible: ["Workflow"],
    hidden: ["DNS Operations", "Fleet", "HA Topology", "Security", "Backup & DR", "Settings"],
  },
} as const;
