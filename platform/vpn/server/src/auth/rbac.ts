import type { Principal } from '../types.js';

export const permissions = [
  'registry:read',
  'identities:write',
  'devices:write',
  'applications:write',
  'policies:write',
  'changes:write',
  'changes:approve',
  'artifacts:generate',
  'audit:read',
  'tokens:manage',
  'policy:decide',
  'tunnel:redeem',
  'tunnel:heartbeat',
  'tunnel:events',
  'tunnel:policy',
  'tunnel:terminate',
  'tunnel:sessions:read',
  'tunnel:sessions:terminate',
  'tunnel:gateways:read',
  'tunnel:gateways:write',
  'integrations:read',
  'integrations:write',
  'integrations:webhooks:manage',
  'metrics:read',
] as const;

export type Permission = (typeof permissions)[number];

const rolePermissions: Readonly<Record<string, readonly (Permission | '*')[]>> = {
  admin: ['*'],
  security_admin: ['registry:read', 'identities:write', 'devices:write', 'applications:write', 'policies:write', 'changes:write', 'changes:approve', 'audit:read', 'tokens:manage', 'policy:decide', 'tunnel:gateways:read', 'tunnel:gateways:write', 'integrations:read', 'integrations:write', 'integrations:webhooks:manage'],
  network_admin: ['registry:read', 'applications:write', 'changes:write', 'changes:approve', 'artifacts:generate', 'policy:decide', 'tunnel:gateways:read', 'tunnel:gateways:write', 'integrations:read'],
  app_admin: ['registry:read', 'applications:write', 'changes:write', 'artifacts:generate'],
  operator: ['registry:read', 'policy:decide', 'integrations:read'],
  auditor: ['registry:read', 'audit:read', 'integrations:read'],
};

const adminDeviceBoundRoles = new Set(['admin', 'security_admin', 'network_admin', 'app_admin']);

export function effectivePermissions(roles: readonly string[], explicit: readonly string[] = []): string[] {
  const result = new Set(explicit);
  for (const role of roles) {
    for (const permission of rolePermissions[role] ?? []) result.add(permission);
  }
  return [...result].sort();
}

export function hasPermission(principal: Principal, permission: Permission): boolean {
  const effective = new Set(effectivePermissions(principal.roles, principal.permissions));
  return effective.has('*') || effective.has(permission);
}

export function areKnownRoles(roles: readonly string[]): boolean {
  return roles.every((role) => role in rolePermissions);
}

export function requiresAdminDeviceBoundSession(roles: readonly string[]): boolean {
  return roles.some((role) => adminDeviceBoundRoles.has(role));
}
