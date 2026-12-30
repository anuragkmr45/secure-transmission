import { createFileRoute } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { DataTable } from "@/components/app/DataTable";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Mono } from "@/components/app/Mono";
import { Button } from "@/components/ui/button";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { PreflightChecklist } from "@/components/app/PreflightChecklist";
import { EmptyState } from "@/components/app/EmptyState";
import {
  useAPITokens,
  useComplianceSummary,
  useMFACredentials,
  useSecurityRoles,
  useSecurityUsers,
  useTSIGKeys,
  type SecurityRole,
  type SecurityUser,
} from "@/lib/api/queries";
import { useAuth } from "@/lib/api/auth";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import {
  apiTokenActionPhrase,
  apiTokenActionRequest,
  type APITokenAction,
} from "@/lib/api-token-workflow";
import {
  hexShieldApplicationRecordScopes,
  hexShieldDNS01Scopes,
  scopesToText,
  type APITokenTemplate,
} from "@/lib/api-token-templates";
import { mfaChecklistStatus } from "@/lib/compliance-checklist";
import { mfaEnrollmentState, type MFACredential } from "@/lib/mfa-workflow";
import { useRoleCapability } from "@/lib/role";
import { fmtRelative } from "@/lib/format";
import type { ApiToken } from "@/lib/mock/types";
import {
  CheckCircle2,
  Copy,
  Fingerprint,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldX,
} from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

export const Route = createFileRoute("/_app/security")({
  head: () => ({ meta: [{ title: "Security — HexDNS" }] }),
  component: SecurityPage,
});

function SecurityPage() {
  const apiMode = isApiMode();
  const { actor, can } = useAuth();
  const canReadTSIG = !apiMode || can("topology:tsig_read");
  const canReadSecurity = !apiMode || can("security:read");
  const apiTokensQuery = useAPITokens({ enabled: canReadSecurity });
  const tsigKeysQuery = useTSIGKeys({ enabled: canReadTSIG });
  const complianceQuery = useComplianceSummary({ enabled: canReadSecurity });
  const securityUsersQuery = useSecurityUsers({ enabled: canReadSecurity });
  const securityRolesQuery = useSecurityRoles({ enabled: canReadSecurity });
  const mfaCredentialsQuery = useMFACredentials({
    enabled: apiMode && canReadSecurity && actor?.type === "user",
  });
  const apiTokens = apiTokensQuery.data;
  const tsigKeys = tsigKeysQuery.data;
  const securityUsers = securityUsersQuery.data;
  const securityRoles = securityRolesQuery.data;
  const mfaCredentials = mfaCredentialsQuery.data;
  const compliance = asObject(complianceQuery.data);
  const mfa = asObject(compliance.mfa);
  const actorRoles = Array.isArray(actor?.roles) ? actor.roles : [];
  const actorPermissions = Array.isArray(actor?.permissions) ? actor.permissions : [];
  const canManageSecurity = useRoleCapability("policy", "security:write");
  const canIssueToken = apiMode && canManageSecurity && actor?.type === "user";
  const canAdminTokens = canIssueToken;
  const [tokenDialogOpen, setTokenDialogOpen] = useState(false);
  const [tokenForm, setTokenForm] = useState({ displayName: "", scopes: "" });
  const [tokenTemplate, setTokenTemplate] = useState<APITokenTemplate>("manual");
  const [tokenTemplateForm, setTokenTemplateForm] = useState(emptyAPITokenTemplateForm());
  const [issuedToken, setIssuedToken] = useState("");
  const [issuingToken, setIssuingToken] = useState(false);
  const [tokenAction, setTokenAction] = useState<{
    action: APITokenAction;
    token: ApiToken;
  } | null>(null);
  const [tokenActionBusy, setTokenActionBusy] = useState<"" | APITokenAction>("");
  const [userDialogOpen, setUserDialogOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<SecurityUser | null>(null);
  const [userForm, setUserForm] = useState(emptySecurityUserForm());
  const [savingUser, setSavingUser] = useState(false);
  const [userStatusAction, setUserStatusAction] = useState<SecurityUser | null>(null);
  const [pendingRoleElevation, setPendingRoleElevation] = useState<{
    user: SecurityUser | null;
    roles: string[];
    form: ReturnType<typeof emptySecurityUserForm>;
  } | null>(null);
  const updateTokenDialog = (open: boolean) => {
    setTokenDialogOpen(open);
    if (!open) {
      setIssuedToken("");
      setTokenForm({ displayName: "", scopes: "" });
      setTokenTemplate("manual");
      setTokenTemplateForm(emptyAPITokenTemplateForm());
    }
  };
  const applyTokenTemplate = () => {
    try {
      if (tokenTemplate === "hexshield-dns01") {
        const scopes = hexShieldDNS01Scopes({ zone: tokenTemplateForm.zone });
        setTokenForm({
          displayName:
            tokenForm.displayName.trim() || `HexShield DNS-01 ${tokenTemplateForm.zone.trim()}`,
          scopes: scopesToText(scopes),
        });
        toast.success("HexShield DNS-01 scopes added");
        return;
      }
      if (tokenTemplate === "hexshield-application-record") {
        const scopes = hexShieldApplicationRecordScopes(tokenTemplateForm);
        setTokenForm({
          displayName:
            tokenForm.displayName.trim() ||
            `HexShield application record ${tokenTemplateForm.fqdn.trim()}`,
          scopes: scopesToText(scopes),
        });
        toast.success("HexShield application-record scopes added");
      }
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Token template is invalid");
    }
  };
  const handleTokenAction = async (action: APITokenAction, token: ApiToken) => {
    const result = apiTokenActionRequest(token.id, action);
    if ("error" in result) {
      toast.error(result.error);
      return;
    }
    setTokenActionBusy(action);
    try {
      if (action === "rotate") {
        const response = await apiRequest<{ token: string; apiToken?: Record<string, unknown> }>(
          result.request.path,
          {
            method: result.request.method,
            idempotencyKey: result.request.idempotencyKey,
          },
        );
        if (!response.token) {
          throw new Error("Manager did not return the one-time rotated token value");
        }
        setIssuedToken(response.token);
        setTokenDialogOpen(true);
        toast.success("API token rotated");
      } else {
        await apiRequest(result.request.path, {
          method: result.request.method,
          idempotencyKey: result.request.idempotencyKey,
        });
        toast.success("API token revoked");
      }
      setTokenAction(null);
      await apiTokensQuery.refetch();
    } catch (error) {
      toast.error(action === "rotate" ? "API token rotation failed" : "API token revoke failed", {
        description: apiErrorMessage(error),
      });
    } finally {
      setTokenActionBusy("");
    }
  };
  const openCreateUserDialog = () => {
    setEditingUser(null);
    setUserForm(emptySecurityUserForm());
    setUserDialogOpen(true);
  };
  const openEditUserDialog = (user: SecurityUser) => {
    setEditingUser(user);
    setUserForm({
      username: user.username,
      displayName: user.displayName,
      email: user.email,
      temporaryPassword: "",
      enabled: user.enabled,
      roles: user.roles,
    });
    setUserDialogOpen(true);
  };
  const closeUserDialog = () => {
    setUserDialogOpen(false);
    setEditingUser(null);
    setUserForm(emptySecurityUserForm());
  };
  const saveUserWithRoles = async (
    form: ReturnType<typeof emptySecurityUserForm>,
    roles: string[],
    user: SecurityUser | null,
  ) => {
    setSavingUser(true);
    try {
      if (user) {
        await apiRequest(`/api/v1/security/users/${encodeURIComponent(user.id)}`, {
          method: "PATCH",
          body: {
            displayName: form.displayName,
            email: form.email,
            expectedVersion: user.version,
          },
          idempotencyKey: true,
        });
        if (!sameStringSet(user.roles, roles)) {
          await apiRequest(`/api/v1/security/users/${encodeURIComponent(user.id)}/roles`, {
            method: "PUT",
            body: { roles, expectedVersion: user.version + 1 },
            idempotencyKey: true,
          });
        }
        toast.success("User updated");
      } else {
        await apiRequest("/api/v1/security/users", {
          method: "POST",
          body: {
            username: form.username,
            displayName: form.displayName,
            email: form.email,
            enabled: form.enabled,
            roles,
            temporaryPassword: form.temporaryPassword,
          },
          idempotencyKey: true,
        });
        toast.success("User created");
      }
      closeUserDialog();
      await securityUsersQuery.refetch();
    } catch (error) {
      toast.error(user ? "User update failed" : "User creation failed", {
        description: apiErrorMessage(error),
      });
    } finally {
      setSavingUser(false);
    }
  };
  const submitUserForm = async () => {
    const roles = userForm.roles.slice().sort();
    if (roles.length === 0) {
      toast.error("Select at least one role");
      return;
    }
    const grantsPlatformAdmin =
      roles.includes("Platform Admin") && !editingUser?.roles.includes("Platform Admin");
    if (grantsPlatformAdmin) {
      setPendingRoleElevation({ user: editingUser, roles, form: userForm });
      return;
    }
    await saveUserWithRoles(userForm, roles, editingUser);
  };
  const toggleUserStatus = async (user: SecurityUser) => {
    const operation = user.enabled ? "disable" : "enable";
    try {
      await apiRequest(`/api/v1/security/users/${encodeURIComponent(user.id)}/${operation}`, {
        method: "POST",
        idempotencyKey: true,
      });
      toast.success(user.enabled ? "User disabled" : "User enabled");
      setUserStatusAction(null);
      await securityUsersQuery.refetch();
    } catch (error) {
      toast.error(user.enabled ? "Disable failed" : "Enable failed", {
        description: apiErrorMessage(error),
      });
    }
  };

  return (
    <>
      <PageHeader
        title="Security"
        description="Operators, machine identities, and hardening posture."
      />
      <Tabs defaultValue={initialSecurityTab()}>
        <TabsList className="bg-card border">
          <TabsTrigger value="users">Users</TabsTrigger>
          <TabsTrigger value="mfa">MFA</TabsTrigger>
          <TabsTrigger value="roles">Roles</TabsTrigger>
          <TabsTrigger value="tokens">API tokens</TabsTrigger>
          <TabsTrigger value="certs">Management certificates</TabsTrigger>
          {canReadTSIG && <TabsTrigger value="tsig">TSIG keys</TabsTrigger>}
          <TabsTrigger value="harden">Hardening</TabsTrigger>
        </TabsList>

        <TabsContent value="users" className="mt-4">
          <div className="mb-3 flex justify-end">
            <Button
              disabled={!canManageSecurity || actor?.type !== "user"}
              onClick={openCreateUserDialog}
              title={!canManageSecurity ? "Requires security:write" : undefined}
            >
              <Plus className="h-4 w-4" /> Add user
            </Button>
          </div>
          {apiMode && !canReadSecurity && (
            <div className="mb-3 text-xs text-muted-foreground">
              The current credential cannot read the user directory.
            </div>
          )}
          <DataTable
            rows={securityUsers}
            empty={
              securityUsersQuery.dataSource === "api-error"
                ? "Manager API user directory request failed."
                : "No security users returned by Manager API."
            }
            getKey={(u) => u.id}
            columns={[
              {
                key: "name",
                header: "User",
                cell: (u) => (
                  <div>
                    <span className="text-sm font-medium">{u.displayName}</span>
                    <div className="text-xs text-muted-foreground">{u.email || u.username}</div>
                  </div>
                ),
              },
              {
                key: "status",
                header: "Status",
                cell: (u) => (
                  <span className={u.enabled ? "text-xs" : "text-xs text-muted-foreground"}>
                    {u.status}
                  </span>
                ),
              },
              {
                key: "identity",
                header: "Identity",
                cell: (u) => <Mono>{u.identity.subject}</Mono>,
              },
              {
                key: "roles",
                header: "Roles",
                cell: (u) => <span>{u.roles.join(", ") || "No roles"}</span>,
              },
              {
                key: "version",
                header: "Version",
                cell: (u) => <Mono>{String(u.version)}</Mono>,
              },
              ...(canManageSecurity && actor?.type === "user"
                ? [
                    {
                      key: "actions",
                      header: "Actions",
                      cell: (u: SecurityUser) => (
                        <div className="flex flex-wrap justify-end gap-2">
                          <Button size="sm" variant="outline" onClick={() => openEditUserDialog(u)}>
                            Edit
                          </Button>
                          <Button
                            size="sm"
                            variant={u.enabled ? "ghost" : "outline"}
                            onClick={() =>
                              u.enabled ? setUserStatusAction(u) : void toggleUserStatus(u)
                            }
                          >
                            {u.enabled ? "Disable" : "Enable"}
                          </Button>
                        </div>
                      ),
                    },
                  ]
                : []),
            ]}
          />
        </TabsContent>

        <TabsContent value="mfa" className="mt-4">
          <MFAWorkflowPanel
            apiMode={apiMode}
            actorType={actor?.type}
            canManageSecurity={canManageSecurity}
            credentials={mfaCredentials}
            dataSource={mfaCredentialsQuery.dataSource}
            queryError={mfaCredentialsQuery.error}
            policyStatus={String(mfa.status ?? "not reported")}
            policyWarning={typeof mfa.warning === "string" ? mfa.warning : ""}
            externalMethods={stringArray(mfa.externalMethods)}
            externalMethodsNote={
              typeof mfa.externalMethodsNote === "string" ? mfa.externalMethodsNote : ""
            }
            onChanged={async () => {
              await Promise.all([mfaCredentialsQuery.refetch(), complianceQuery.refetch()]);
            }}
          />
        </TabsContent>

        <TabsContent value="roles" className="mt-4">
          {apiMode ? (
            securityRoles.length > 0 ? (
              <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                {securityRoles.map((role) => (
                  <div key={role.id} className="surface p-5">
                    <div className="flex items-center justify-between gap-3">
                      <div className="text-sm font-semibold">{role.name}</div>
                      {role.highPrivilege && (
                        <span className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] text-amber-800">
                          elevated
                        </span>
                      )}
                    </div>
                    <div className="mt-1 text-xs text-muted-foreground">{role.description}</div>
                    {role.assignmentWarning && (
                      <div className="mt-2 text-xs text-amber-700">{role.assignmentWarning}</div>
                    )}
                    <div className="mt-3 flex flex-wrap gap-1.5">
                      {role.permissions.slice(0, 10).map((permission) => (
                        <span
                          key={permission}
                          className="rounded border bg-[color:var(--sand-soft)] px-1.5 py-0.5 font-mono text-[10px]"
                        >
                          {permission}
                        </span>
                      ))}
                      {role.permissions.length > 10 && (
                        <span className="text-[10px] text-muted-foreground">
                          +{role.permissions.length - 10}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
                <div className="surface p-5">
                  <div className="text-sm font-semibold">Current actor</div>
                  <div className="mt-3 flex flex-wrap gap-2">
                    {actorRoles.map((role) => (
                      <span
                        key={role}
                        className="rounded border bg-[color:var(--sand-soft)] px-2 py-1 text-xs"
                      >
                        {role}
                      </span>
                    ))}
                  </div>
                  <div className="mt-4 text-xs text-muted-foreground">
                    {actorPermissions.length} effective permission
                    {actorPermissions.length === 1 ? "" : "s"} returned by Manager API.
                  </div>
                </div>
              </div>
            ) : (
              <EmptyState
                title={
                  securityRolesQuery.dataSource === "api-error"
                    ? "Role catalog request failed"
                    : "No backend role data"
                }
              />
            )
          ) : (
            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
              {[
                {
                  name: "Admin",
                  desc: "Full cluster control, including security policy",
                  scopes: ["*"],
                },
                {
                  name: "Operator",
                  desc: "Manage zones and records (subject to approval)",
                  scopes: ["zones:*", "records:*"],
                },
                {
                  name: "Auditor",
                  desc: "Read-only access to audit and configuration",
                  scopes: ["audit:read", "config:read"],
                },
                {
                  name: "Viewer",
                  desc: "Read-only zone and record visibility",
                  scopes: ["zones:read", "records:read"],
                },
              ].map((r) => (
                <div key={r.name} className="surface p-5">
                  <div className="text-sm font-semibold">{r.name}</div>
                  <div className="mt-1 text-xs text-muted-foreground">{r.desc}</div>
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {r.scopes.map((s) => (
                      <span
                        key={s}
                        className="rounded border bg-[color:var(--sand-soft)] px-1.5 py-0.5 font-mono text-[10px]"
                      >
                        {s}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </TabsContent>

        <TabsContent value="tokens" className="mt-4">
          {canIssueToken && (
            <div className="mb-3 flex justify-end">
              <Button onClick={() => setTokenDialogOpen(true)}>
                <KeyRound className="h-4 w-4" /> Issue token
              </Button>
            </div>
          )}
          {apiMode && actor?.type === "api_token" && canManageSecurity && (
            <div className="mb-3 text-xs text-muted-foreground">
              API-token principals cannot issue additional API tokens. Sign in as an authorized
              user.
            </div>
          )}
          <DataTable
            rows={apiTokens}
            empty={
              apiMode && !canReadSecurity
                ? "The current credential cannot read API token inventory."
                : apiTokensQuery.dataSource === "api-error"
                  ? "Manager API token request failed."
                  : "No API tokens returned by Manager API."
            }
            getKey={(t) => t.id}
            columns={[
              {
                key: "name",
                header: "Name",
                cell: (t) => (
                  <div>
                    <span className="font-medium">{t.name}</span>
                    {t.revokedAt ? (
                      <div className="mt-1 text-[11px] text-muted-foreground">
                        revoked {fmtRelative(t.revokedAt)}
                      </div>
                    ) : null}
                  </div>
                ),
              },
              { key: "owner", header: "Owner", cell: (t) => <Mono>{t.owner}</Mono> },
              {
                key: "scopes",
                header: "Scopes",
                cell: (t) => (
                  <div className="flex flex-wrap gap-1">
                    {t.scopes.map((s) => (
                      <span
                        key={s}
                        className="rounded border bg-[color:var(--sand-soft)] px-1.5 py-0.5 font-mono text-[10px]"
                      >
                        {s}
                      </span>
                    ))}
                  </div>
                ),
              },
              {
                key: "last",
                header: "Last used",
                cell: (t) => (
                  <span className="text-xs text-muted-foreground">
                    {t.lastUsed ? fmtRelative(t.lastUsed) : "Never"}
                  </span>
                ),
              },
              {
                key: "exp",
                header: "Expires",
                cell: (t) => (
                  <span className="text-xs">
                    {t.expiresAt
                      ? new Date(t.expiresAt).toLocaleDateString()
                      : "No expiry reported"}
                  </span>
                ),
              },
              ...(canAdminTokens
                ? [
                    {
                      key: "actions",
                      header: "Actions",
                      cell: (t: ApiToken) => (
                        <div className="flex flex-wrap justify-end gap-2">
                          <Button
                            size="sm"
                            variant="outline"
                            data-testid={`action-api-token-rotate-${t.id}`}
                            disabled={tokenActionBusy !== "" || Boolean(t.revokedAt)}
                            onClick={() => setTokenAction({ action: "rotate", token: t })}
                          >
                            <RefreshCw className="h-3.5 w-3.5" /> Rotate
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            data-testid={`action-api-token-revoke-${t.id}`}
                            disabled={tokenActionBusy !== "" || Boolean(t.revokedAt)}
                            onClick={() => setTokenAction({ action: "revoke", token: t })}
                          >
                            <ShieldX className="h-3.5 w-3.5" /> Revoke
                          </Button>
                        </div>
                      ),
                    },
                  ]
                : []),
            ]}
          />
        </TabsContent>

        <TabsContent value="certs" className="mt-4">
          {apiMode ? (
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" />}
              title="Certificate inventory unavailable"
              description="Manager API does not currently expose management CA certificate metadata."
            />
          ) : (
            <div className="surface p-5 text-sm">
              <div className="text-sm font-semibold">Local certificate authority</div>
              <div className="mt-2 grid grid-cols-2 gap-4 text-xs">
                <div>
                  <div className="text-muted-foreground">Subject</div>
                  <Mono>CN=corp-internal-ca</Mono>
                </div>
                <div>
                  <div className="text-muted-foreground">Expires</div>2031-04-12
                </div>
                <div>
                  <div className="text-muted-foreground">Algorithm</div>
                  <Mono>ECDSA P-384</Mono>
                </div>
                <div>
                  <div className="text-muted-foreground">CRL distribution</div>
                  <Mono>file:///etc/hexdns/ca/crl.pem</Mono>
                </div>
              </div>
              <div className="mt-4 rounded-md border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
                This walkthrough fixture cannot issue node certificates or download CA material.
                Agent certificate renewal is node-initiated; retained overlap retirement is exposed
                on Node Detail in Manager API mode.
              </div>
              <div className="mt-4 flex gap-2">
                <Button variant="outline" disabled title="No operator certificate-issuance API">
                  Issue unavailable
                </Button>
                <Button variant="ghost" disabled title="No CA bundle download API">
                  Bundle unavailable
                </Button>
              </div>
            </div>
          )}
        </TabsContent>

        {canReadTSIG && (
          <TabsContent value="tsig" className="mt-4">
            <DataTable
              rows={tsigKeys}
              empty={
                tsigKeysQuery.dataSource === "api-error"
                  ? "Manager API TSIG key request failed."
                  : "No TSIG keys returned by Manager API."
              }
              getKey={(k) => k.id}
              columns={[
                { key: "name", header: "Name", cell: (k) => <Mono>{k.name}</Mono> },
                { key: "alg", header: "Algorithm", cell: (k) => <Mono>{k.algorithm}</Mono> },
                {
                  key: "created",
                  header: "Created",
                  cell: (k) => (
                    <span className="text-xs text-muted-foreground">
                      {k.createdAt ? fmtRelative(k.createdAt) : "Not reported"}
                    </span>
                  ),
                },
              ]}
            />
          </TabsContent>
        )}

        <TabsContent value="harden" className="mt-4">
          <PreflightChecklist
            items={apiMode ? complianceChecklist(compliance) : mockHardeningChecklist}
          />
        </TabsContent>
      </Tabs>

      <SecurityUserDialog
        open={userDialogOpen}
        editingUser={editingUser}
        form={userForm}
        roles={securityRoles}
        saving={savingUser}
        onOpenChange={(open) => {
          if (!open) closeUserDialog();
          else setUserDialogOpen(true);
        }}
        onFormChange={setUserForm}
        onSubmit={submitUserForm}
      />
      <ConfirmDangerDialog
        open={pendingRoleElevation !== null}
        onOpenChange={(open) => {
          if (!open) setPendingRoleElevation(null);
        }}
        title="Grant Platform Admin?"
        description="This grants full HexDNS platform and security administration. Confirm only after the access request has been approved."
        confirmText="Grant role"
        requirePhrase="GRANT PLATFORM ADMIN"
        onConfirm={async () => {
          if (!pendingRoleElevation) return;
          const pending = pendingRoleElevation;
          setPendingRoleElevation(null);
          await saveUserWithRoles(pending.form, pending.roles, pending.user);
        }}
      />
      <ConfirmDangerDialog
        open={userStatusAction !== null}
        onOpenChange={(open) => {
          if (!open) setUserStatusAction(null);
        }}
        title={`Disable ${userStatusAction?.displayName ?? "user"}?`}
        description="Manager will disable this user and revoke active sessions where supported. The final active Platform Admin cannot be disabled."
        confirmText="Disable user"
        requirePhrase={`DISABLE ${userStatusAction?.username ?? "USER"}`}
        onConfirm={async () => {
          if (userStatusAction) await toggleUserStatus(userStatusAction);
        }}
      />
      <Dialog open={canIssueToken && tokenDialogOpen} onOpenChange={updateTokenDialog}>
        <DialogContent>
          {issuedToken ? (
            <>
              <DialogHeader>
                <DialogTitle>Copy this token now</DialogTitle>
                <DialogDescription>
                  Manager returns the raw token only once. Store it in the approved secret custody
                  system before closing this dialog.
                </DialogDescription>
              </DialogHeader>
              <div className="rounded-lg border bg-muted/40 p-3">
                <Mono className="break-all text-xs">{issuedToken}</Mono>
              </div>
              <DialogFooter>
                <Button
                  variant="outline"
                  onClick={() => {
                    void navigator.clipboard.writeText(issuedToken);
                    toast.success("Token copied");
                  }}
                >
                  Copy token
                </Button>
                <Button onClick={() => updateTokenDialog(false)}>I stored it</Button>
              </DialogFooter>
            </>
          ) : (
            <form
              className="space-y-4"
              onSubmit={async (event) => {
                event.preventDefault();
                const displayName = tokenForm.displayName.trim();
                const scopes = Array.from(
                  new Set(
                    tokenForm.scopes
                      .split(/[\s,]+/)
                      .map((scope) => scope.trim())
                      .filter(Boolean),
                  ),
                );
                if (!displayName || scopes.length === 0) {
                  toast.error("Display name and at least one scope are required");
                  return;
                }
                setIssuingToken(true);
                try {
                  const result = await apiRequest<{
                    token: string;
                    apiToken?: Record<string, unknown>;
                  }>("/api/v1/auth/api-tokens", {
                    method: "POST",
                    body: { displayName, scopes },
                    idempotencyKey: true,
                  });
                  if (!result.token) {
                    throw new Error("Manager did not return the one-time token value");
                  }
                  setIssuedToken(result.token);
                  await apiTokensQuery.refetch();
                  toast.success("API token issued");
                } catch (error) {
                  toast.error(apiErrorMessage(error));
                } finally {
                  setIssuingToken(false);
                }
              }}
            >
              <DialogHeader>
                <DialogTitle>Issue API token</DialogTitle>
                <DialogDescription>
                  Choose the least set of Manager permission scopes. The configured default expiry
                  policy applies.
                </DialogDescription>
              </DialogHeader>
              <div className="grid gap-1.5">
                <Label htmlFor="token-template">Template</Label>
                <select
                  id="token-template"
                  value={tokenTemplate}
                  onChange={(event) => setTokenTemplate(event.target.value as APITokenTemplate)}
                  className="h-10 rounded-md border bg-background px-3 text-sm"
                >
                  <option value="manual">Manual scopes</option>
                  <option value="hexshield-dns01">HexShield DNS-01</option>
                  <option value="hexshield-application-record">HexShield application record</option>
                </select>
              </div>
              {tokenTemplate === "hexshield-dns01" && (
                <div className="grid gap-3 rounded-md border bg-muted/30 p-3">
                  <div className="grid gap-1.5">
                    <Label htmlFor="token-template-zone">Zone</Label>
                    <Input
                      id="token-template-zone"
                      value={tokenTemplateForm.zone}
                      onChange={(event) =>
                        setTokenTemplateForm((current) => ({
                          ...current,
                          zone: event.target.value,
                        }))
                      }
                      placeholder="hexmon.internal."
                      autoComplete="off"
                    />
                  </div>
                  <Button type="button" variant="outline" onClick={applyTokenTemplate}>
                    Apply template
                  </Button>
                </div>
              )}
              {tokenTemplate === "hexshield-application-record" && (
                <div className="grid gap-3 rounded-md border bg-muted/30 p-3">
                  <div className="grid gap-3 sm:grid-cols-2">
                    <TokenTemplateInput
                      id="token-template-app-zone"
                      label="Zone"
                      value={tokenTemplateForm.zone}
                      placeholder="hexmon.internal."
                      onChange={(zone) => setTokenTemplateForm((current) => ({ ...current, zone }))}
                    />
                    <TokenTemplateInput
                      id="token-template-environment"
                      label="Environment"
                      value={tokenTemplateForm.environment}
                      placeholder="lab"
                      onChange={(environment) =>
                        setTokenTemplateForm((current) => ({ ...current, environment }))
                      }
                    />
                    <TokenTemplateInput
                      id="token-template-site"
                      label="Site"
                      value={tokenTemplateForm.site}
                      placeholder="local-lab"
                      onChange={(site) => setTokenTemplateForm((current) => ({ ...current, site }))}
                    />
                    <TokenTemplateInput
                      id="token-template-application-id"
                      label="Application ID"
                      value={tokenTemplateForm.applicationId}
                      placeholder="a5550aff-79b3-45ea-b6ac-633de91cf432"
                      onChange={(applicationId) =>
                        setTokenTemplateForm((current) => ({ ...current, applicationId }))
                      }
                    />
                    <TokenTemplateInput
                      id="token-template-fqdn"
                      label="FQDN"
                      value={tokenTemplateForm.fqdn}
                      placeholder="dns.hexmon.internal"
                      onChange={(fqdn) => setTokenTemplateForm((current) => ({ ...current, fqdn }))}
                    />
                    <TokenTemplateInput
                      id="token-template-record-type"
                      label="Record type"
                      value={tokenTemplateForm.recordType}
                      placeholder="A"
                      onChange={(recordType) =>
                        setTokenTemplateForm((current) => ({ ...current, recordType }))
                      }
                    />
                    <TokenTemplateInput
                      id="token-template-gateway-id"
                      label="Gateway"
                      value={tokenTemplateForm.gatewayId}
                      placeholder="gateway-a"
                      onChange={(gatewayId) =>
                        setTokenTemplateForm((current) => ({ ...current, gatewayId }))
                      }
                    />
                    <TokenTemplateInput
                      id="token-template-gateway-value"
                      label="Gateway value"
                      value={tokenTemplateForm.gatewayValue}
                      placeholder="A:192.168.1.124"
                      onChange={(gatewayValue) =>
                        setTokenTemplateForm((current) => ({ ...current, gatewayValue }))
                      }
                    />
                    <TokenTemplateInput
                      id="token-template-max-ttl"
                      label="Max TTL"
                      value={tokenTemplateForm.maxTtl}
                      placeholder="60"
                      onChange={(maxTtl) =>
                        setTokenTemplateForm((current) => ({ ...current, maxTtl }))
                      }
                    />
                  </div>
                  <Button type="button" variant="outline" onClick={applyTokenTemplate}>
                    Apply template
                  </Button>
                </div>
              )}
              <div className="grid gap-1.5">
                <Label htmlFor="token-display-name">Display name</Label>
                <Input
                  id="token-display-name"
                  value={tokenForm.displayName}
                  onChange={(event) =>
                    setTokenForm((current) => ({
                      ...current,
                      displayName: event.target.value,
                    }))
                  }
                  placeholder="Automation reader"
                  autoComplete="off"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="token-scopes">Scopes</Label>
                <Textarea
                  id="token-scopes"
                  value={tokenForm.scopes}
                  onChange={(event) =>
                    setTokenForm((current) => ({ ...current, scopes: event.target.value }))
                  }
                  placeholder="zones:read, records:read"
                  className="font-mono"
                  autoComplete="off"
                />
                <p className="text-xs text-muted-foreground">
                  Separate scopes with commas or whitespace. Manager validates them against your
                  effective permissions.
                </p>
              </div>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => updateTokenDialog(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={issuingToken}>
                  {issuingToken ? "Creating…" : "Create token"}
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>
      <ConfirmDangerDialog
        open={tokenAction !== null}
        onOpenChange={(open) => {
          if (!open) setTokenAction(null);
        }}
        title={
          tokenAction?.action === "rotate"
            ? `Rotate API token ${tokenAction.token.name}?`
            : `Revoke API token ${tokenAction?.token.name ?? ""}?`
        }
        description={
          tokenAction?.action === "rotate"
            ? "Manager will replace this API token credential and return the new raw token value once. Existing clients must be updated before they use the old token again."
            : "Manager will revoke this API token credential. The token cannot be used for future API requests after revocation."
        }
        confirmText={tokenAction?.action === "rotate" ? "Rotate token" : "Revoke token"}
        requirePhrase={apiTokenActionPhrase(
          tokenAction?.action ?? "revoke",
          tokenAction?.token.name ?? "",
        )}
        onConfirm={async () => {
          if (tokenAction) await handleTokenAction(tokenAction.action, tokenAction.token);
        }}
      />
    </>
  );
}

function initialSecurityTab() {
  if (typeof window === "undefined") return "users";
  const requested = new URLSearchParams(window.location.search).get("tab");
  return ["users", "mfa", "roles", "tokens", "certs", "tsig", "harden"].includes(requested ?? "")
    ? (requested ?? "users")
    : "users";
}

function emptyAPITokenTemplateForm() {
  return {
    zone: "hexmon.internal.",
    environment: "lab",
    site: "local-lab",
    applicationId: "",
    fqdn: "",
    recordType: "A",
    gatewayId: "gateway-a",
    gatewayValue: "A:192.168.1.124",
    maxTtl: "60",
  };
}

function TokenTemplateInput({
  id,
  label,
  value,
  placeholder,
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  placeholder: string;
  onChange: (value: string) => void;
}) {
  return (
    <div className="grid gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        value={value}
        placeholder={placeholder}
        onChange={(event) => onChange(event.target.value)}
        autoComplete="off"
      />
    </div>
  );
}

interface TOTPEnrollResult {
  credential: MFACredential;
  secret: string;
  uri: string;
}

function MFAWorkflowPanel({
  apiMode,
  actorType,
  canManageSecurity,
  credentials,
  dataSource,
  queryError,
  policyStatus,
  policyWarning,
  externalMethods,
  externalMethodsNote,
  onChanged,
}: {
  apiMode: boolean;
  actorType?: string;
  canManageSecurity: boolean;
  credentials: MFACredential[];
  dataSource: string;
  queryError: unknown;
  policyStatus: string;
  policyWarning: string;
  externalMethods: string[];
  externalMethodsNote: string;
  onChanged: () => Promise<void>;
}) {
  const [displayName, setDisplayName] = useState("Primary authenticator");
  const [code, setCode] = useState("");
  const [pendingEnrollment, setPendingEnrollment] = useState<TOTPEnrollResult | null>(null);
  const [busy, setBusy] = useState<"" | "enroll" | "verify">("");
  const activeCredentials = credentials.filter((credential) => credential.status === "active");
  const storedPendingCredential = credentials.find((credential) => credential.status === "pending");
  const verificationCredentialId =
    pendingEnrollment?.credential.id ??
    (activeCredentials.length > 0 ? "" : (storedPendingCredential?.id ?? ""));
  const enrollmentState = mfaEnrollmentState(credentials);
  const canVerify =
    canManageSecurity &&
    busy === "" &&
    /^\d{6}$/.test(code) &&
    (activeCredentials.length > 0 || verificationCredentialId !== "");

  if (!apiMode) {
    return (
      <EmptyState
        icon={<Fingerprint className="h-5 w-5" />}
        title="Manager MFA workflow unavailable"
        description="Enable API mode to enroll and verify TOTP credentials against Manager state."
      />
    );
  }

  if (actorType !== "user") {
    return (
      <EmptyState
        icon={<ShieldAlert className="h-5 w-5" />}
        title="Human user session required"
        description="API-token and node principals cannot enroll or verify human MFA credentials."
      />
    );
  }

  if (dataSource === "api-loading") {
    return (
      <div className="surface flex items-center gap-2 p-5 text-sm text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading MFA credentials
      </div>
    );
  }

  if (dataSource === "api-error") {
    return (
      <EmptyState
        icon={<ShieldAlert className="h-5 w-5" />}
        title="MFA credentials unavailable"
        description={apiErrorMessage(queryError)}
      />
    );
  }

  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(360px,440px)]">
      <section className="surface p-5">
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="text-sm font-semibold">Current user's TOTP credentials</div>
            <div className="mt-1 text-xs text-muted-foreground">
              Manager policy: {policyStatus}
              {policyWarning ? ` · ${policyWarning}` : ""}
            </div>
            {externalMethods.length > 0 && (
              <div className="mt-1 text-xs text-muted-foreground">
                External MFA: {externalMethods.join(", ")}
                {externalMethodsNote ? ` · ${externalMethodsNote}` : ""}
              </div>
            )}
          </div>
          <span className="rounded border bg-[color:var(--sand-soft)] px-2 py-1 text-xs">
            {enrollmentState.replace("_", " ")}
          </span>
        </div>
        <DataTable
          rows={credentials}
          empty="No TOTP credentials returned by Manager API."
          getKey={(credential) => credential.id}
          columns={[
            {
              key: "name",
              header: "Name",
              cell: (credential) => (
                <span className="text-sm font-medium">{credential.displayName}</span>
              ),
            },
            {
              key: "status",
              header: "Status",
              cell: (credential) => <span className="text-xs">{credential.status}</span>,
            },
            {
              key: "created",
              header: "Created",
              cell: (credential) => (
                <span className="text-xs text-muted-foreground">
                  {credential.createdAt ? fmtRelative(credential.createdAt) : "Not reported"}
                </span>
              ),
            },
            {
              key: "last-used",
              header: "Last used",
              cell: (credential) => (
                <span className="text-xs text-muted-foreground">
                  {credential.lastUsedAt ? fmtRelative(credential.lastUsedAt) : "Never"}
                </span>
              ),
            },
          ]}
        />
      </section>

      <section className="surface p-5">
        <div className="mb-4 flex items-center gap-2">
          <Fingerprint className="h-4 w-4 text-[color:var(--copper-600)]" />
          <h2 className="text-sm font-semibold">TOTP enrollment and step-up</h2>
        </div>
        <form
          className="space-y-4"
          onSubmit={async (event) => {
            event.preventDefault();
            const name = displayName.trim() || "Primary authenticator";
            setBusy("enroll");
            try {
              const result = await apiRequest<TOTPEnrollResult>(
                "/api/v1/security/mfa/totp/enroll",
                {
                  method: "POST",
                  body: { displayName: name },
                  idempotencyKey: true,
                },
              );
              setPendingEnrollment(result);
              setCode("");
              await onChanged();
              toast.success("TOTP enrollment created");
            } catch (error) {
              toast.error(apiErrorMessage(error));
            } finally {
              setBusy("");
            }
          }}
        >
          <div className="grid gap-1.5">
            <Label htmlFor="totp-display-name">Display name</Label>
            <Input
              id="totp-display-name"
              value={displayName}
              onChange={(event) => setDisplayName(event.target.value)}
              autoComplete="off"
              disabled={!canManageSecurity || busy !== ""}
            />
          </div>
          <Button type="submit" disabled={!canManageSecurity || busy !== ""}>
            {busy === "enroll" ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <KeyRound className="h-4 w-4" />
            )}
            Begin enrollment
          </Button>
        </form>

        {pendingEnrollment && (
          <div className="mt-4 space-y-3 rounded-lg border bg-muted/30 p-3">
            <div>
              <div className="text-xs font-medium">Authenticator secret</div>
              <div className="mt-1 flex items-start gap-2">
                <Mono className="break-all text-xs">{pendingEnrollment.secret}</Mono>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={async () => {
                    await navigator.clipboard.writeText(pendingEnrollment.secret);
                    toast.success("Secret copied");
                  }}
                >
                  <Copy className="h-4 w-4" />
                </Button>
              </div>
            </div>
            <div>
              <div className="text-xs font-medium">otpauth URI</div>
              <Mono className="mt-1 block break-all text-xs">{pendingEnrollment.uri}</Mono>
            </div>
          </div>
        )}

        <form
          className="mt-4 space-y-4"
          onSubmit={async (event) => {
            event.preventDefault();
            if (!canVerify) return;
            setBusy("verify");
            try {
              await apiRequest("/api/v1/security/mfa/totp/verify", {
                method: "POST",
                body: { credentialId: verificationCredentialId, code },
                idempotencyKey: true,
              });
              setPendingEnrollment(null);
              setCode("");
              await onChanged();
              toast.success("TOTP code verified");
            } catch (error) {
              toast.error(apiErrorMessage(error));
            } finally {
              setBusy("");
            }
          }}
        >
          <div className="grid gap-1.5">
            <Label htmlFor="totp-code">Code</Label>
            <InputOTP
              id="totp-code"
              maxLength={6}
              value={code}
              onChange={(value) => setCode(value.replace(/\D/g, "").slice(0, 6))}
              disabled={!canManageSecurity || busy !== ""}
            >
              <InputOTPGroup>
                {[0, 1, 2, 3, 4, 5].map((index) => (
                  <InputOTPSlot key={index} index={index} />
                ))}
              </InputOTPGroup>
            </InputOTP>
          </div>
          <Button type="submit" disabled={!canVerify}>
            {busy === "verify" ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <CheckCircle2 className="h-4 w-4" />
            )}
            Verify code
          </Button>
        </form>

        {!canManageSecurity && (
          <p className="mt-4 text-xs text-muted-foreground">
            The current role can read security state but cannot mutate MFA credentials.
          </p>
        )}
      </section>
    </div>
  );
}

function SecurityUserDialog({
  open,
  editingUser,
  form,
  roles,
  saving,
  onOpenChange,
  onFormChange,
  onSubmit,
}: {
  open: boolean;
  editingUser: SecurityUser | null;
  form: ReturnType<typeof emptySecurityUserForm>;
  roles: SecurityRole[];
  saving: boolean;
  onOpenChange: (open: boolean) => void;
  onFormChange: (form: ReturnType<typeof emptySecurityUserForm>) => void;
  onSubmit: () => void | Promise<void>;
}) {
  const updateField = (
    field: keyof ReturnType<typeof emptySecurityUserForm>,
    value: string | boolean | string[],
  ) => {
    onFormChange({ ...form, [field]: value });
  };
  const toggleRole = (role: string) => {
    const next = form.roles.includes(role)
      ? form.roles.filter((current) => current !== role)
      : [...form.roles, role];
    updateField("roles", next);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{editingUser ? "Edit user" : "Add user"}</DialogTitle>
          <DialogDescription>
            Assign canonical HexDNS roles. Provider roles are not exposed in V1.
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            void onSubmit();
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="security-user-username">Username</Label>
              <Input
                id="security-user-username"
                value={form.username}
                disabled={Boolean(editingUser)}
                onChange={(event) => updateField("username", event.target.value)}
                autoComplete="off"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="security-user-display">Display name</Label>
              <Input
                id="security-user-display"
                value={form.displayName}
                onChange={(event) => updateField("displayName", event.target.value)}
                autoComplete="off"
              />
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="security-user-email">Email</Label>
              <Input
                id="security-user-email"
                value={form.email}
                onChange={(event) => updateField("email", event.target.value)}
                autoComplete="off"
              />
            </div>
            {!editingUser && (
              <div className="grid gap-1.5">
                <Label htmlFor="security-user-password">Temporary password</Label>
                <Input
                  id="security-user-password"
                  value={form.temporaryPassword}
                  type="password"
                  onChange={(event) => updateField("temporaryPassword", event.target.value)}
                  autoComplete="new-password"
                />
              </div>
            )}
          </div>
          {!editingUser && (
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={(event) => updateField("enabled", event.target.checked)}
              />
              Enabled
            </label>
          )}
          <div className="grid gap-2">
            <Label>Roles</Label>
            <div className="grid gap-2 sm:grid-cols-2">
              {roles.map((role) => (
                <label
                  key={role.id}
                  className="flex min-h-10 items-start gap-2 rounded border px-3 py-2 text-sm"
                >
                  <input
                    type="checkbox"
                    checked={form.roles.includes(role.name)}
                    onChange={() => toggleRole(role.name)}
                  />
                  <span>
                    <span className="font-medium">{role.name}</span>
                    {role.highPrivilege && (
                      <span className="ml-2 text-[11px] text-amber-700">elevated</span>
                    )}
                    <span className="block text-xs text-muted-foreground">{role.description}</span>
                  </span>
                </label>
              ))}
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? "Saving..." : editingUser ? "Save user" : "Create user"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function emptySecurityUserForm() {
  return {
    username: "",
    displayName: "",
    email: "",
    temporaryPassword: "",
    enabled: true,
    roles: [] as string[],
  };
}

function sameStringSet(left: string[], right: string[]) {
  if (left.length !== right.length) return false;
  const normalizedLeft = [...left].sort();
  const normalizedRight = [...right].sort();
  return normalizedLeft.every((value, index) => value === normalizedRight[index]);
}

const mockHardeningChecklist: Array<{
  label: string;
  status: "ok" | "warn" | "pending";
  detail?: string;
}> = [
  {
    label: "TOTP MFA walkthrough fixture",
    status: "warn",
    detail: "Use Manager API mode for enforcement and enrollment state.",
  },
  { label: "Management plane bound to mgmt VLAN only", status: "ok" },
  {
    label: "All API tokens scoped to least privilege",
    status: "warn",
    detail: "1 token has zones:write without an expiry under 90 days",
  },
  { label: "TSIG keys rotated within 90 days", status: "ok" },
  { label: "Audit log shipped to SIEM (syslog/RFC5424)", status: "ok" },
  { label: "Backups encrypted at rest", status: "ok" },
  { label: "Offline update channel verified", status: "ok" },
  {
    label: "DNSSEC for internal zones",
    status: "pending",
    detail: "Scheduled for the 1.9 release",
  },
];

function asObject(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.map((item) => String(item).trim()).filter((item) => item !== "")
    : [];
}

function complianceChecklist(value: Record<string, unknown>) {
  if (Object.keys(value).length === 0) {
    return [
      {
        label: "Compliance summary",
        status: "pending" as const,
        detail: "Manager API returned no compliance summary.",
      },
    ];
  }
  const password = asObject(value.passwordPolicy);
  const mfa = asObject(value.mfa);
  const audit = asObject(value.auditIntegrity);
  const backup = asObject(value.backupEncryption);
  const tsig = asObject(value.tsigCustody);
  const signing = asObject(value.desiredStateSigning);
  const redaction = asObject(value.supportBundleRedaction);
  return [
    {
      label: "Password policy enforced",
      status: password.effectiveEnforce === true ? ("ok" as const) : ("warn" as const),
      detail: `mode: ${String(password.mode ?? "not reported")}`,
    },
    {
      label: "MFA required for administrators",
      status: mfaChecklistStatus(mfa),
      detail: String(mfa.warning ?? mfa.status ?? "not reported"),
    },
    {
      label: "Audit hash chain verified",
      status: audit.status === "verified" ? ("ok" as const) : ("warn" as const),
      detail: String(audit.message ?? audit.status ?? "not reported"),
    },
    {
      label: "Backups encrypted at rest",
      status: backup.status === "ok" ? ("ok" as const) : ("warn" as const),
      detail: String(backup.warning ?? backup.status ?? "not reported"),
    },
    {
      label: "TSIG secrets encrypted",
      status: Number(tsig.unencryptedSecrets ?? 0) === 0 ? ("ok" as const) : ("warn" as const),
      detail: `${Number(tsig.totalKeys ?? 0)} key(s), ${Number(tsig.unencryptedSecrets ?? 0)} unencrypted`,
    },
    {
      label: "Desired state signing enabled",
      status: signing.enabled === true ? ("ok" as const) : ("warn" as const),
    },
    {
      label: "Support bundle redaction enabled",
      status: redaction.enabled === true ? ("ok" as const) : ("warn" as const),
      detail: String(redaction.mode ?? "not reported"),
    },
  ];
}
